/**
 * TrustAgentAI Cloud — witness co-sign hash-chain (Delta #3)
 *
 * The witness owns its own SQLite database, independent of both banks and of
 * their key-encryption-keys. Every co-signature is persisted as one row in an
 * append-only chain built on the SHARED hash-chain module (`hash-chain.ts`,
 * Delta #2): each row carries a monotonic `seq` and a `prev_hash` linking it to
 * the prior row's content hash. Deleting a row leaves a `seq` gap; editing a
 * row breaks its successor's `prev_hash`. This makes the witness itself
 * verifiable — even it cannot silently rewrite history.
 */

import Database from "better-sqlite3";
import {
  GENESIS_PREV_HASH,
  computeEnvelopeHash,
  computeRowHash,
  verifyChain,
  type AcceptanceReceipt,
  type ChainRow,
  type ChainVerifyResult,
  type CoSignReceipt,
  type IntentEnvelope,
  type SerializedKeyEpoch,
  type SignerRole,
} from "@trustagentai/a2a-core";

let db: Database.Database;

export type EvidenceType =
  | "MANDATE"
  | "INTENT"
  | "ACCEPTANCE"
  | "COSIGN"
  | "EXECUTION"
  | "EXTERNAL_CONFIRMATION";

/** Thrown when an append-only evidence row already exists with different content. */
export class ConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConflictError";
  }
}

/** A co-sign row rehydrated for callers: the receipt plus its chain position. */
export interface StoredCoSign {
  receipt: CoSignReceipt;
  seq: number;
  prev_hash: string;
}

/** Any hash-chained evidence row rehydrated with its witness receipt timestamp. */
export interface StoredEvidenceRow {
  id: string;
  type: EvidenceType;
  trace_id: string;
  payload: Record<string, unknown>;
  created_at: string;
  seq: number;
  prev_hash: string;
}

export interface AppendEvidenceResult {
  seq: number;
  prev_hash: string;
  created: boolean;
  conflict: boolean;
}

export function initDb(path: string): void {
  db = new Database(path, { timeout: 5000 });
  db.pragma("journal_mode = WAL");
  db.pragma("busy_timeout = 5000");
  db.exec(`
    CREATE TABLE IF NOT EXISTS cosigns (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL,
      trace_id TEXT NOT NULL,
      raw_payload TEXT NOT NULL,
      signature TEXT NOT NULL,
      created_at TEXT NOT NULL,
      seq INTEGER,
      prev_hash TEXT
    );
    CREATE TABLE IF NOT EXISTS key_epochs (
      did TEXT NOT NULL,
      kid TEXT PRIMARY KEY,
      public_key_hex TEXT NOT NULL,
      role TEXT NOT NULL,
      valid_from TEXT NOT NULL,
      valid_until TEXT
    );
  `);
}

/** Persist key-transparency epochs durably (upsert valid_until only while open). */
export function saveKeyEpochs(epochs: readonly SerializedKeyEpoch[]): void {
  const stmt = db.prepare(`
    INSERT INTO key_epochs (did, kid, public_key_hex, role, valid_from, valid_until)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(kid) DO UPDATE SET valid_until = excluded.valid_until
    WHERE key_epochs.valid_until IS NULL
  `);
  const tx = db.transaction((rows: readonly SerializedKeyEpoch[]) => {
    for (const e of rows) {
      stmt.run(e.did, e.kid, e.publicKeyHex, e.role, e.validFrom, e.validUntil);
    }
  });
  tx(epochs);
}

/** Load persisted key-transparency epochs in append order. */
export function loadKeyEpochs(): SerializedKeyEpoch[] {
  const rows = db
    .prepare("SELECT did, kid, public_key_hex, role, valid_from, valid_until FROM key_epochs ORDER BY rowid ASC")
    .all() as Array<{
    did: string;
    kid: string;
    public_key_hex: string;
    role: string;
    valid_from: string;
    valid_until: string | null;
  }>;
  return rows.map((r) => ({
    did: r.did,
    kid: r.kid,
    publicKeyHex: r.public_key_hex,
    role: r.role as SignerRole,
    validFrom: r.valid_from,
    validUntil: r.valid_until,
  }));
}

/** Map a raw DB row to the shared ChainRow shape (field names already align). */
function toChainRow(r: any): ChainRow {
  return {
    seq: r.seq,
    prev_hash: r.prev_hash,
    id: r.id,
    type: r.type,
    trace_id: r.trace_id,
    raw_payload: r.raw_payload,
    signature: r.signature,
    created_at: r.created_at,
  };
}

function toStoredEvidence(r: any): StoredEvidenceRow {
  return {
    id: r.id,
    type: r.type as EvidenceType,
    trace_id: r.trace_id,
    payload: JSON.parse(r.raw_payload) as Record<string, unknown>,
    created_at: r.created_at,
    seq: r.seq,
    prev_hash: r.prev_hash,
  };
}

/** Deterministic row id for a trace's evidence item (idempotency key). */
function evidenceRowId(traceId: string, type: EvidenceType): string {
  return `${traceId}:${type.toLowerCase()}`;
}

function sigFingerprint(sigs: unknown): string {
  if (!Array.isArray(sigs)) return `invalid:${JSON.stringify(sigs)}`;
  return sigs
    .map((s) => {
      if (!s || typeof s !== "object" || Array.isArray(s)) return `invalid:${JSON.stringify(s)}`;
      const b = s as { kid?: unknown; role?: unknown; value?: unknown };
      return `${String(b.kid)}:${String(b.role)}:${String(b.value)}`;
    })
    .sort()
    .join("|");
}

function appendEvidenceInTx(
  traceId: string,
  type: EvidenceType,
  payload: Record<string, unknown>,
  signatures: readonly unknown[]
): AppendEvidenceResult {
  const id = evidenceRowId(traceId, type);
  const existing = db
    .prepare("SELECT seq, prev_hash, raw_payload, signature FROM cosigns WHERE id = ?")
    .get(id) as
    | { seq: number; prev_hash: string; raw_payload: string; signature: string }
    | undefined;

  if (existing) {
    const existingPayload = JSON.parse(existing.raw_payload) as Record<string, unknown>;
    const sameHash = computeEnvelopeHash(existingPayload) === computeEnvelopeHash(payload);
    const sameSigs =
      type !== "EXECUTION" ||
      sigFingerprint(JSON.parse(existing.signature) as unknown[]) === sigFingerprint(signatures);
    return {
      seq: existing.seq,
      prev_hash: existing.prev_hash,
      created: false,
      conflict: !(sameHash && sameSigs),
    };
  }

  const head = db.prepare("SELECT * FROM cosigns ORDER BY seq DESC LIMIT 1").get() as any;
  const seq = head ? head.seq + 1 : 0;
  const prevHash = head ? computeRowHash(toChainRow(head)) : GENESIS_PREV_HASH;
  const now = new Date().toISOString();
  db.prepare(
    "INSERT INTO cosigns (id, type, trace_id, raw_payload, signature, created_at, seq, prev_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
  ).run(id, type, traceId, JSON.stringify(payload), JSON.stringify(signatures), now, seq, prevHash);
  return { seq, prev_hash: prevHash, created: true, conflict: false };
}

/** Append one evidence row to the hash-chain with idempotency and conflict detection. */
export function appendEvidence(
  traceId: string,
  type: EvidenceType,
  payload: Record<string, unknown>,
  signatures: readonly unknown[]
): AppendEvidenceResult {
  const tx = db.transaction(() => appendEvidenceInTx(traceId, type, payload, signatures));
  return tx();
}

/**
 * Append INTENT, ACCEPTANCE, and COSIGN in one atomic SQLite transaction.
 * Throws ConflictError (rolling back all three) if any row collides with different content.
 */
export function appendCoSignAtomic(
  intent: IntentEnvelope,
  acceptance: AcceptanceReceipt,
  receipt: CoSignReceipt
): { seq: number; prev_hash: string; created: boolean } {
  const tx = db.transaction(() => {
    const rIntent = appendEvidenceInTx(
      intent.trace_id,
      "INTENT",
      intent as unknown as Record<string, unknown>,
      intent.signatures
    );
    if (rIntent.conflict) throw new ConflictError(`conflicting INTENT already stored for ${intent.trace_id}`);

    const rAccept = appendEvidenceInTx(
      intent.trace_id,
      "ACCEPTANCE",
      acceptance as unknown as Record<string, unknown>,
      acceptance.signatures
    );
    if (rAccept.conflict) throw new ConflictError(`conflicting ACCEPTANCE already stored for ${intent.trace_id}`);

    const rCosign = appendEvidenceInTx(
      intent.trace_id,
      "COSIGN",
      receipt as unknown as Record<string, unknown>,
      receipt.signatures
    );
    if (rCosign.conflict) throw new ConflictError(`conflicting COSIGN already stored for ${intent.trace_id}`);

    return { seq: rCosign.seq, prev_hash: rCosign.prev_hash, created: rCosign.created };
  });
  return tx();
}

/**
 * Append a co-sign receipt to the chain, atomically. Idempotent on `trace_id`:
 * a second call with identical content returns the existing chain position;
 * conflicting content throws ConflictError.
 */
export function appendCoSign(
  traceId: string,
  receipt: CoSignReceipt
): { seq: number; prev_hash: string; created: boolean } {
  const res = appendEvidence(traceId, "COSIGN", receipt as unknown as Record<string, unknown>, receipt.signatures);
  if (res.conflict) throw new ConflictError(`conflicting COSIGN already stored for ${traceId}`);
  return { seq: res.seq, prev_hash: res.prev_hash, created: res.created };
}

/** Look up the co-sign already recorded for a trace, if any. */
export function getCoSignByTrace(traceId: string): StoredCoSign | null {
  const row = db.prepare("SELECT * FROM cosigns WHERE id = ?").get(evidenceRowId(traceId, "COSIGN")) as any;
  if (!row) return null;
  return {
    receipt: JSON.parse(row.raw_payload) as CoSignReceipt,
    seq: row.seq,
    prev_hash: row.prev_hash,
  };
}

/** All non-MANDATE evidence rows for a trace in chain order (prevents trace_id === mandate_hash collision). */
export function getEvidenceByTrace(traceId: string): StoredEvidenceRow[] {
  return (
    db
      .prepare("SELECT * FROM cosigns WHERE trace_id = ? AND type != 'MANDATE' ORDER BY seq ASC")
      .all(traceId) as any[]
  ).map(toStoredEvidence);
}

/** Look up a stored MandateEnvelope by its envelope hash. */
export function getMandateByHash(mandateHash: string): StoredEvidenceRow | null {
  const row = db
    .prepare("SELECT * FROM cosigns WHERE trace_id = ? AND type = 'MANDATE' LIMIT 1")
    .get(mandateHash) as any;
  return row ? toStoredEvidence(row) : null;
}

/** Return the earliest trace_id that bound this mandate_hash in an INTENT row, if any. */
export function getFirstTraceForMandate(mandateHash: string): string | null {
  const row = db
    .prepare(
      "SELECT trace_id FROM cosigns WHERE type = 'INTENT' AND json_extract(raw_payload, '$.mandate_hash') = ? ORDER BY seq ASC LIMIT 1"
    )
    .get(mandateHash) as { trace_id: string } | undefined;
  return row?.trace_id ?? null;
}

/** All co-sign rows as an ordered chain (seq ascending). */
export function getCoSignChain(): ChainRow[] {
  return (db.prepare("SELECT * FROM cosigns ORDER BY seq ASC").all() as any[]).map(toChainRow);
}

/** Verify the witness chain: no seq gaps, prev_hash links intact. */
export function verifyCoSignChain(): ChainVerifyResult {
  return verifyChain(getCoSignChain());
}

/** Drop all evidence rows (demo /reset and tests). Preserves key_epochs. */
export function clearCoSigns(): void {
  db.exec("DELETE FROM cosigns");
}
