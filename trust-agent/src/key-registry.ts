/**
 * TrustAgentAI — Append-only key-transparency registry (Delta #6)
 *
 * Replaces the mutable "last write wins" key registration (`Map.set(kid,
 * pubkey)`) used through Delta #5. A party (DID) may hold at most one
 * *currently valid* key epoch at a time:
 *  - The FIRST registration for a DID is trust-on-first-use (no prior key
 *    exists to vouch for it — same trust assumption `register-peer-key`
 *    always had).
 *  - Every SUBSEQUENT registration for that DID is a rotation and MUST be
 *    endorsed: signed by the party's current (or last-known) key over a
 *    `RotationAttestation` binding old -> new. This is what closes
 *    "whose key" repudiation (DISPUTE_HARDENING Decision #10) — an attacker
 *    without the prior private key cannot hijack someone else's identity.
 *  - Revocation closes the active epoch's validity window rather than
 *    deleting it (revocation-as-append): a revoked key's past signatures
 *    remain verifiable, but it can no longer authorize a further rotation.
 *
 * Recovering an identity after its last key is lost/revoked (with no prior
 * key available to endorse a replacement) is an explicit, out-of-scope
 * bootstrap problem for this MVP — see docs/execution_plan.md §5 Delta #6.
 */

import { signEnvelope, verifySignature } from "./crypto.js";
import type { KeyPair, SignatureBlock, SignerRole } from "./crypto.js";

export const VALID_SIGNER_ROLES: ReadonlySet<SignerRole> = new Set([
  "proxy",
  "agent",
  "witness",
  "principal",
  "external_executor",
]);

/** One key's validity window for a given DID. */
export interface KeyEpoch {
  kid: string;
  publicKey: Uint8Array;
  role: SignerRole;
  validFrom: string;
  validUntil: string | null;
}

/** JSON-safe representation of a KeyEpoch for persistence and replay. */
export interface SerializedKeyEpoch {
  did: string;
  kid: string;
  publicKeyHex: string;
  role: SignerRole;
  validFrom: string;
  validUntil: string | null;
}

function parseIsoMs(ts: string): number {
  const ms = Date.parse(ts);
  return Number.isFinite(ms) ? ms : Number.NaN;
}

/** What the prior key signs to authorize its own replacement. */
export interface RotationAttestation {
  did: string;
  new_kid: string;
  new_public_key_hex: string;
  timestamp: string;
}

/** A kid is always `did:workload:X#key-N` — the DID is everything before `#`. */
export function didFromKid(kid: string): string {
  return kid.split("#")[0];
}

export function buildRotationAttestation(
  did: string,
  newKid: string,
  newPublicKeyHex: string,
  timestamp: string
): RotationAttestation {
  return { did, new_kid: newKid, new_public_key_hex: newPublicKeyHex, timestamp };
}

/** Convenience for callers who hold the prior KeyPair directly. */
export async function signRotation(
  attestation: RotationAttestation,
  priorKey: KeyPair
): Promise<SignatureBlock> {
  return signEnvelope(attestation as unknown as Record<string, unknown>, priorKey, "proxy");
}

export class KeyRegistry {
  private readonly epochsByDid = new Map<string, KeyEpoch[]>();
  private readonly epochMetaByKid = new Map<string, KeyEpoch>();

  /**
   * Register a new key for `did`. First-ever call for a DID needs no
   * `endorsement`. Every later call MUST carry a signature (from the DID's
   * active key) over `buildRotationAttestation(did, kid, publicKeyHex, now)` —
   * verified before the new epoch is accepted.
   */
  async register(
    did: string,
    kid: string,
    publicKeyHex: string,
    now: string,
    endorsement?: SignatureBlock,
    role: SignerRole = "proxy"
  ): Promise<void> {
    if (!VALID_SIGNER_ROLES.has(role)) {
      throw new Error(`invalid signer role: ${String(role)}`);
    }
    const nowMs = parseIsoMs(now);
    if (!Number.isFinite(nowMs)) {
      throw new Error(`invalid timestamp: ${now}`);
    }

    const publicKey = new Uint8Array(Buffer.from(publicKeyHex, "hex"));
    const existing = this.epochMetaByKid.get(kid);
    if (existing) {
      if (!Buffer.from(existing.publicKey).equals(Buffer.from(publicKey))) {
        throw new Error(`kid already registered with a different key: ${kid}`);
      }
      if (existing.role !== role) {
        throw new Error(`kid already registered with a different role: ${kid}`);
      }
      return; // idempotent resubmit
    }

    const epochs = this.epochsByDid.get(did) ?? [];
    const last = epochs[epochs.length - 1];

    if (last) {
      if (last.validUntil !== null) {
        throw new Error(`cannot rotate revoked DID: ${did}`);
      }
      if (last.role !== role) {
        throw new Error(`cannot change signer role for ${did} from ${last.role} to ${role}`);
      }
      if (nowMs < parseIsoMs(last.validFrom)) {
        throw new Error(`rotation timestamp ${now} precedes prior epoch start ${last.validFrom}`);
      }
      if (!endorsement) {
        throw new Error(`registration for ${did} requires endorsement from the prior key (${last.kid})`);
      }
      const attestation = buildRotationAttestation(did, kid, publicKeyHex, now);
      await verifySignature(attestation as unknown as Record<string, unknown>, endorsement, last.publicKey);
      last.validUntil = now;
    }

    const epoch: KeyEpoch = { kid, publicKey, role, validFrom: now, validUntil: null };
    this.epochsByDid.set(did, [...epochs, epoch]);
    this.epochMetaByKid.set(kid, epoch);
  }

  /**
   * Close the currently active epoch for `did` without replacing it.
   * `endorsement` must be signed by that same active key, over
   * `{ did, revoke_kid, timestamp }` — proving the caller still controls it.
   */
  async revoke(did: string, now: string, endorsement: SignatureBlock): Promise<void> {
    const nowMs = parseIsoMs(now);
    if (!Number.isFinite(nowMs)) {
      throw new Error(`invalid timestamp: ${now}`);
    }

    const epochs = this.epochsByDid.get(did) ?? [];
    const current = epochs.find((e) => e.validUntil === null);
    if (!current) throw new Error(`no active key to revoke for ${did}`);
    if (nowMs < parseIsoMs(current.validFrom)) {
      throw new Error(`revocation timestamp ${now} precedes epoch start ${current.validFrom}`);
    }

    const attestation = { did, revoke_kid: current.kid, timestamp: now };
    await verifySignature(attestation as unknown as Record<string, unknown>, endorsement, current.publicKey);
    current.validUntil = now;
  }

  /** Raw lookup by kid, regardless of current validity (history is kept). */
  resolveByKid(kid: string): Uint8Array | undefined {
    return this.epochMetaByKid.get(kid)?.publicKey;
  }

  /** Lookup a kid only if it matches `expectedRole` (when given) and was not yet closed at `atTimestamp`. */
  resolveActiveByKid(
    kid: string,
    atTimestamp: string,
    expectedRole?: SignerRole
  ): Uint8Array | undefined {
    const epoch = this.epochMetaByKid.get(kid);
    if (!epoch) return undefined;
    if (expectedRole && epoch.role !== expectedRole) return undefined;
    const t = parseIsoMs(atTimestamp);
    if (!Number.isFinite(t)) return undefined;
    if (epoch.validUntil !== null && t >= parseIsoMs(epoch.validUntil)) return undefined;
    return epoch.publicKey;
  }

  /** Alias for {@link resolveByKid} — makes KeyRegistry a drop-in for any
   *  call site that used to hold a plain `Map<string, Uint8Array>`. */
  get(kid: string): Uint8Array | undefined {
    return this.resolveByKid(kid);
  }

  /** The key that was valid for `did` at `timestamp` (or undefined). */
  resolveAt(did: string, timestamp: string): Uint8Array | undefined {
    const t = parseIsoMs(timestamp);
    if (!Number.isFinite(t)) return undefined;
    const epochs = this.epochsByDid.get(did) ?? [];
    const epoch = epochs.find(
      (e) => parseIsoMs(e.validFrom) <= t && (e.validUntil === null || t < parseIsoMs(e.validUntil))
    );
    return epoch?.publicKey;
  }

  /** Full epoch history for a DID, oldest first — the transparency log. */
  getHistory(did: string): readonly KeyEpoch[] {
    return this.epochsByDid.get(did) ?? [];
  }

  exportEpochs(): SerializedKeyEpoch[] {
    const out: SerializedKeyEpoch[] = [];
    for (const [did, epochs] of this.epochsByDid.entries()) {
      for (const e of epochs) {
        out.push({
          did,
          kid: e.kid,
          publicKeyHex: Buffer.from(e.publicKey).toString("hex"),
          role: e.role,
          validFrom: e.validFrom,
          validUntil: e.validUntil,
        });
      }
    }
    return out;
  }

  loadEpochs(epochs: readonly SerializedKeyEpoch[]): void {
    for (const row of epochs) {
      if (!VALID_SIGNER_ROLES.has(row.role)) {
        throw new Error(`invalid signer role: ${String(row.role)}`);
      }
      if (!Number.isFinite(parseIsoMs(row.validFrom))) {
        throw new Error(`invalid validFrom timestamp: ${row.validFrom}`);
      }
      if (row.validUntil !== null && !Number.isFinite(parseIsoMs(row.validUntil))) {
        throw new Error(`invalid validUntil timestamp: ${row.validUntil}`);
      }
      const publicKey = new Uint8Array(Buffer.from(row.publicKeyHex, "hex"));
      const epoch: KeyEpoch = {
        kid: row.kid,
        publicKey,
        role: row.role,
        validFrom: row.validFrom,
        validUntil: row.validUntil,
      };
      const list = this.epochsByDid.get(row.did) ?? [];
      this.epochsByDid.set(row.did, [...list, epoch]);
      this.epochMetaByKid.set(row.kid, epoch);
    }
  }

  // ─── kid-keyed convenience wrappers ────────────────────────────────────────
  // A caller with an HTTP request usually only has a kid, not its DID — these
  // derive it via didFromKid so every call site doesn't have to.

  registerByKid(
    kid: string,
    publicKeyHex: string,
    endorsement?: SignatureBlock,
    now: string = new Date().toISOString(),
    role: SignerRole = "proxy"
  ): Promise<void> {
    return this.register(didFromKid(kid), kid, publicKeyHex, now, endorsement, role);
  }

  revokeByKid(kid: string, endorsement: SignatureBlock, now: string = new Date().toISOString()): Promise<void> {
    return this.revoke(didFromKid(kid), now, endorsement);
  }

  historyByKid(kid: string): readonly KeyEpoch[] {
    return this.getHistory(didFromKid(kid));
  }
}
