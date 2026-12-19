/**
 * TrustAgentAI Cloud — CoSignService (Delta #3)
 *
 * Orchestrates the inline witness path: verify both proxy signatures against
 * the witness's OWN key registry, co-sign the transaction, and append the
 * receipt to the witness hash-chain. The pure crypto lives in the shared
 * `co-sign.ts` module; SQL/chain storage lives in `db.ts`. This class wires
 * them and enforces idempotency.
 */

import {
  verifyHandshake,
  buildCoSignReceipt,
  computeEnvelopeHash,
  verifySignature,
  reconcileChain,
  validateMandateScope,
  validatePaymentTerms,
  VALID_SETTLEMENT_STATUSES,
  didFromKid,
  KeyRegistry,
  VALID_SIGNER_ROLES,
  type KeyEpoch,
  type SignerRole,
  type SettlementStatus,
  type MandateEnvelope,
  type IntentEnvelope,
  type AcceptanceReceipt,
  type CoSignReceipt,
  type ExecutionEnvelope,
  type ExternalConfirmationEnvelope,
  type ReconciliationReport,
  type KeyPair,
  type SignatureBlock,
} from "@trustagentai/a2a-core";
import {
  ConflictError,
  appendCoSignAtomic,
  appendEvidence,
  getCoSignByTrace,
  getEvidenceByTrace,
  getFirstTraceForMandate,
  getMandateByHash,
  loadKeyEpochs,
  saveKeyEpochs,
  type EvidenceType,
} from "./db.js";

const MAX_TIMESTAMP_SKEW_MS = 5 * 60_000;
const ENVELOPE_TYPE_MAP = new Map<string, EvidenceType>([
  ["MandateEnvelope", "MANDATE"],
  ["IntentEnvelope", "INTENT"],
  ["AcceptanceReceipt", "ACCEPTANCE"],
  ["ExecutionEnvelope", "EXECUTION"],
  ["ExternalConfirmationEnvelope", "EXTERNAL_CONFIRMATION"],
]);

export class EvidenceHttpError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message);
    this.name = "EvidenceHttpError";
  }
}

export interface CoSignOutcome {
  receipt: CoSignReceipt;
  seq: number;
  prev_hash: string;
  idempotent: boolean;
}

export interface IngestEvidenceOutcome {
  ok: true;
  type: EvidenceType;
  trace_id: string;
  seq: number;
  prev_hash: string;
  idempotent: boolean;
}

function assertFreshTimestamp(ts: string, label: string): void {
  const ms = Date.parse(ts);
  if (!Number.isFinite(ms)) {
    throw new EvidenceHttpError(400, `invalid ${label} timestamp`);
  }
  if (Math.abs(ms - Date.now()) > MAX_TIMESTAMP_SKEW_MS) {
    throw new EvidenceHttpError(400, `${label} timestamp outside ±5 minute window`);
  }
}

function assertNonEmptyString(v: unknown, field: string): string {
  if (typeof v !== "string" || v.trim().length === 0) {
    throw new EvidenceHttpError(400, `${field} is required`);
  }
  return v;
}

export class CoSignService {
  /** Append-only key-transparency registry (Delta #6), backed by SQLite key_epochs. */
  private registry = new KeyRegistry();

  constructor(
    private readonly witnessKey: KeyPair,
    private readonly trustedExternalExecutorDids: ReadonlySet<string> = new Set([
      "did:bank:external-clearing",
    ])
  ) {
    this.registry.loadEpochs(loadKeyEpochs());
  }

  private persistEpochs(): void {
    try {
      saveKeyEpochs(this.registry.exportEpochs());
    } catch (err) {
      const fresh = new KeyRegistry();
      fresh.loadEpochs(loadKeyEpochs());
      this.registry = fresh;
      throw err;
    }
  }

  /**
   * Register a key so the witness can verify its signatures. First registration
   * for a DID is TOFU (stamped with server clock); rotations require an
   * endorsement signed over `timestamp` within ±5 minutes of server time.
   */
  async registerKey(
    kid: string,
    publicKeyHex: string,
    endorsement?: SignatureBlock,
    timestamp?: string,
    role: SignerRole = "proxy"
  ): Promise<void> {
    if (!VALID_SIGNER_ROLES.has(role)) {
      throw new EvidenceHttpError(400, `invalid signer role: ${String(role)}`);
    }
    const serverNow = new Date().toISOString();
    let effectiveTimestamp = serverNow;
    if (endorsement) {
      if (!timestamp) {
        throw new EvidenceHttpError(400, "timestamp is required alongside endorsement");
      }
      assertFreshTimestamp(timestamp, "rotation");
      effectiveTimestamp = timestamp;
    }
    try {
      await this.registry.registerByKid(kid, publicKeyHex, endorsement, effectiveTimestamp, role);
    } catch (err) {
      const status = String(err).includes("cannot rotate revoked DID") ? 403 : 400;
      throw new EvidenceHttpError(status, String(err));
    }
    this.persistEpochs();
  }

  /**
   * Revoke the currently active key for a DID (identified by any of its kids).
   * `timestamp` must match the signed attestation and be within ±5 minutes of server time.
   */
  async revokeKey(
    kid: string,
    endorsement: SignatureBlock,
    timestamp: string = new Date().toISOString()
  ): Promise<void> {
    assertFreshTimestamp(timestamp, "revocation");
    try {
      await this.registry.revokeByKid(kid, endorsement, timestamp);
    } catch (err) {
      throw new EvidenceHttpError(400, String(err));
    }
    this.persistEpochs();
  }

  /** Full key-epoch history for a DID (identified by any of its kids) — the transparency log. */
  getKeyHistory(kid: string): readonly KeyEpoch[] {
    return this.registry.historyByKid(kid);
  }

  /**
   * Co-sign a transaction inline and atomically record INTENT, ACCEPTANCE, and COSIGN.
   * Identical repeats return idempotent: true; conflicting content throws 409.
   */
  async coSign(intent: IntentEnvelope, acceptance: AcceptanceReceipt): Promise<CoSignOutcome> {
    const existing = getCoSignByTrace(intent.trace_id);
    if (existing) {
      const sameIntent =
        computeEnvelopeHash(intent as unknown as Record<string, unknown>) === existing.receipt.intent_hash;
      const sameAcceptance =
        computeEnvelopeHash(acceptance as unknown as Record<string, unknown>) === existing.receipt.acceptance_hash;
      if (!sameIntent || !sameAcceptance) {
        throw new EvidenceHttpError(409, `conflicting co-sign already stored for ${intent.trace_id}`);
      }
      return { ...existing, idempotent: true };
    }

    const nowIso = new Date().toISOString();
    try {
      await verifyHandshake(intent, acceptance, (kid) =>
        this.registry.resolveActiveByKid(kid, nowIso, "proxy")
      );
    } catch (err) {
      throw new EvidenceHttpError(400, String(err));
    }
    const receipt = await buildCoSignReceipt(intent, acceptance, this.witnessKey);
    try {
      const { seq, prev_hash } = appendCoSignAtomic(intent, acceptance, receipt);
      return { receipt, seq, prev_hash, idempotent: false };
    } catch (err) {
      if (err instanceof ConflictError) {
        throw new EvidenceHttpError(409, err.message);
      }
      throw err;
    }
  }

  private async verifyRoleSig(
    env: Record<string, unknown>,
    sig: SignatureBlock | undefined,
    expectedRole: SignerRole,
    nowIso: string,
    expectedDid?: string
  ): Promise<string> {
    if (!sig || sig.role !== expectedRole || typeof sig.kid !== "string" || typeof sig.value !== "string") {
      throw new EvidenceHttpError(403, `missing valid ${expectedRole} signature`);
    }
    const signerDid = didFromKid(sig.kid);
    if (expectedDid !== undefined && signerDid !== expectedDid) {
      throw new EvidenceHttpError(403, `signer DID ${signerDid} does not match expected ${expectedDid}`);
    }
    const pub = this.registry.resolveActiveByKid(sig.kid, nowIso, expectedRole);
    if (!pub) {
      throw new EvidenceHttpError(403, `unknown, revoked, or wrong-role key: ${sig.kid}`);
    }
    try {
      await verifySignature(env, sig, pub);
    } catch {
      throw new EvidenceHttpError(403, `invalid ${expectedRole} signature for ${sig.kid}`);
    }
    return signerDid;
  }

  /** Verify and append an evidence envelope into the witness hash-chain. */
  async ingestEvidence(envelope: unknown): Promise<IngestEvidenceOutcome> {
    if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
      throw new EvidenceHttpError(400, "envelope must be an object");
    }
    const env = envelope as Record<string, unknown>;
    const type = typeof env.envelope_type === "string" ? ENVELOPE_TYPE_MAP.get(env.envelope_type) : undefined;
    if (!type) {
      throw new EvidenceHttpError(400, `unsupported envelope_type: ${String(env.envelope_type)}`);
    }

    const signatures = Array.isArray(env.signatures) ? (env.signatures as SignatureBlock[]) : [];
    const nowIso = new Date().toISOString();
    let traceId: string;

    if (type === "MANDATE") {
      try {
        validateMandateScope(env.scope);
      } catch (err) {
        throw new EvidenceHttpError(400, String(err));
      }
      const principalDid = assertNonEmptyString((env.principal as { did?: unknown } | undefined)?.did, "principal.did");
      const sig = signatures.find((s) => s?.role === "principal");
      await this.verifyRoleSig(env, sig, "principal", nowIso, principalDid);
      traceId = computeEnvelopeHash(env);
    } else if (type === "INTENT") {
      traceId = assertNonEmptyString(env.trace_id, "trace_id");
      const sig = signatures.find((s) => s?.role === "proxy");
      await this.verifyRoleSig(env, sig, "proxy", nowIso);
    } else if (type === "ACCEPTANCE") {
      traceId = assertNonEmptyString(env.trace_id, "trace_id");
      const sig = signatures.find((s) => s?.role === "proxy");
      const signerDid = await this.verifyRoleSig(env, sig, "proxy", nowIso);
      const intentRow = getEvidenceByTrace(traceId).find((r) => r.type === "INTENT");
      if (!intentRow) {
        throw new EvidenceHttpError(400, "INTENT must be recorded before ACCEPTANCE");
      }
      const intentSigs = Array.isArray(intentRow.payload.signatures)
        ? (intentRow.payload.signatures as SignatureBlock[])
        : [];
      const intentSig = intentSigs.find((s) => s?.role === "proxy");
      const targetDid = (intentRow.payload.target as { did?: string } | undefined)?.did;
      if (targetDid && signerDid !== targetDid) {
        throw new EvidenceHttpError(403, `acceptance signer DID ${signerDid} does not match intent.target.did`);
      }
      if (intentSig?.kid && signerDid === didFromKid(intentSig.kid)) {
        throw new EvidenceHttpError(403, "acceptance cannot be signed by the intent signer DID");
      }
    } else if (type === "EXECUTION") {
      traceId = assertNonEmptyString(env.trace_id, "trace_id");
      const proxySigs = signatures.filter((s) => s?.role === "proxy");
      const verifiedDids = new Set<string>();
      for (const sig of proxySigs) {
        verifiedDids.add(await this.verifyRoleSig(env, sig, "proxy", nowIso));
      }
      if (verifiedDids.size < 2) {
        throw new EvidenceHttpError(403, "ExecutionEnvelope requires valid proxy signatures from two distinct DIDs");
      }
      const intentRow = getEvidenceByTrace(traceId).find((r) => r.type === "INTENT");
      if (!intentRow) {
        throw new EvidenceHttpError(400, "INTENT must be recorded before EXECUTION");
      }
      const intentSigs = Array.isArray(intentRow.payload.signatures)
        ? (intentRow.payload.signatures as SignatureBlock[])
        : [];
      const intentSig = intentSigs.find((s) => s?.role === "proxy");
      const targetDid = (intentRow.payload.target as { did?: string } | undefined)?.did;
      if (intentSig?.kid && !verifiedDids.has(didFromKid(intentSig.kid))) {
        throw new EvidenceHttpError(403, "ExecutionEnvelope missing intent proxy DID signature");
      }
      if (targetDid && !verifiedDids.has(targetDid)) {
        throw new EvidenceHttpError(403, "ExecutionEnvelope missing intent.target.did proxy signature");
      }
    } else {
      traceId = assertNonEmptyString(env.trace_id, "trace_id");
      const executorDid = assertNonEmptyString(env.executor_did, "executor_did");
      if (
        typeof env.settlement_status !== "string" ||
        !VALID_SETTLEMENT_STATUSES.has(env.settlement_status as SettlementStatus)
      ) {
        throw new EvidenceHttpError(400, `invalid settlement_status: ${String(env.settlement_status)}`);
      }
      try {
        validatePaymentTerms(env.settled);
      } catch (err) {
        throw new EvidenceHttpError(400, String(err));
      }
      if (!this.trustedExternalExecutorDids.has(executorDid)) {
        throw new EvidenceHttpError(403, `untrusted external executor DID: ${executorDid}`);
      }
      const sig = signatures.find((s) => s?.role === "external_executor");
      await this.verifyRoleSig(env, sig, "external_executor", nowIso, executorDid);
    }

    const res = appendEvidence(traceId, type, env, signatures);
    if (res.conflict) {
      throw new EvidenceHttpError(409, `conflicting ${type} evidence already stored for ${traceId}`);
    }
    return { ok: true, type, trace_id: traceId, seq: res.seq, prev_hash: res.prev_hash, idempotent: !res.created };
  }

  /** Reconcile all stored evidence for a trace across the 5 causal stages. */
  async getReconciliationReport(traceId: string): Promise<ReconciliationReport | null> {
    const rows = getEvidenceByTrace(traceId);
    if (rows.length === 0) return null;

    const byType = new Map(rows.map((r) => [r.type, r]));
    const intentRow = byType.get("INTENT");
    const acceptanceRow = byType.get("ACCEPTANCE");
    const cosignRow = byType.get("COSIGN");
    const executionRow = byType.get("EXECUTION");
    const externalRow = byType.get("EXTERNAL_CONFIRMATION");

    const intent = intentRow?.payload as unknown as IntentEnvelope | undefined;
    const mandateHash = typeof intent?.mandate_hash === "string" ? intent.mandate_hash : null;
    const mandateRow = mandateHash ? getMandateByHash(mandateHash) : null;
    const firstTrace = mandateHash ? getFirstTraceForMandate(mandateHash) : null;

    return reconcileChain({
      traceId,
      mandate: mandateRow?.payload as unknown as MandateEnvelope | undefined,
      intent,
      acceptance: acceptanceRow?.payload as unknown as AcceptanceReceipt | undefined,
      cosign: cosignRow?.payload as unknown as CoSignReceipt | undefined,
      execution: executionRow?.payload as unknown as ExecutionEnvelope | undefined,
      externalConfirmation: externalRow?.payload as unknown as ExternalConfirmationEnvelope | undefined,
      resolveKey: (kid, at, role) => this.registry.resolveActiveByKid(kid, at, role),
      trustedExternalExecutorDids: this.trustedExternalExecutorDids,
      observedAt: {
        mandate: mandateRow?.created_at,
        intent: intentRow?.created_at,
        acceptance: acceptanceRow?.created_at,
        execution: executionRow?.created_at,
        external: externalRow?.created_at,
      },
      mandateConsumedByTrace: firstTrace,
    });
  }
}
