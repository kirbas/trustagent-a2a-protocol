# Execution-Stage Divergence Reconciliation & External Bank Confirmation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add human-signed `MandateEnvelope`, independent `external-bank` clearing confirmation, durable role-bound `KeyRegistry` and witness reconciliation (`reconcileChain`), and a `PaymentDemoPanel` + `Reconcile` Dispute Console tab that pinpoints the first divergence stage (`INTENT` vs `EXTERNAL_SETTLEMENT` vs `UNCONFIRMED` vs `MATCH`).

**Architecture:** Extend `@trustagentai/a2a-core` (`trust-agent/`) with `MandateEnvelope`, `ExternalConfirmationEnvelope`, optional `payment`/`mandate_hash` fields on `IntentEnvelope`/`ExecutionEnvelope`, role-bound `KeyRegistry` hardening, and a zero-I/O `reconcileChain()` engine. `trust-agent-cloud` persists key epochs in SQLite, ingests verified evidence via `POST /evidence` into its hash-chained `cosigns` table, and serves `GET /reconcile-report/:traceId`. A standalone `external-bank` service (`:3004`) signs settlement confirmations directly to `trust-agent-cloud`, bypassing Bank-A and Bank-B proxies.

**Tech Stack:** TypeScript 5 (ESM/NodeNext), Node.js 20, Express 4, better-sqlite3, `@noble/ed25519`, `canonicalize` (RFC 8785 JCS), React 18 + Vite, Vitest + Supertest, Docker Compose.

**Spec:** `docs/superpowers/specs/2026-12-18-execution-divergence-reconciliation-design.md`

## Global Constraints

- Repository root for all paths below: `/home/ikarin/trust-agent/Trust-Agent`.
- All TS packages use `"type": "module"` (`NodeNext` imports require `.js` extensions on relative imports).
- After modifying `trust-agent/src/*`, always run `cd trust-agent && npm run build` before testing downstream packages (`trust-agent-cloud`, `external-bank`, `Bank-A/proxy`, `Bank-B/proxy`), because they link `@trustagentai/a2a-core` via `file:../trust-agent` (`dist/`).
- No new runtime npm dependencies outside existing stack (`@trustagentai/a2a-core`, `express`, `cors`, `better-sqlite3`).
- All Vitest coverage thresholds stay >= 80%; existing tests and LLM demo (`/trigger`) must remain green.
- Security invariants (spec §5.2): never trust unsigned `SignatureBlock.role` alone; strict 4-key `PaymentTerms` & 5-key `MandateEnvelope.scope` allowlists; integer cents (`toCents`) with `amount_usd > 0`, max 2 decimals, `<= 1_000_000_000`; fail-closed `Number.isFinite(Date.parse(...))`; `DEMO_MODE` defaults to `false` in code (`true` only in `docker-compose.yml` and explicit test configs); parameterized SQL (`?`) only; no hardcoded KEKs/secrets; pure React JSX without `dangerouslySetInnerHTML`/`innerHTML`/`alert`/`confirm`; tests bind only to in-memory `supertest` or `127.0.0.1`.
- Document demo-only unauthenticated routes and co-located principal key with explicit `TODO(security)` comments.

---

## File Map

- **Core (`trust-agent/`):**
  - Modify: `trust-agent/src/crypto.ts`, `key-registry.ts`, `co-sign.ts`, `envelopes.ts`, `trust-proxy.ts`, `index.ts`
  - Create: `trust-agent/src/reconcile.ts`, `trust-agent/src/reconcile.test.ts`
  - Modify tests: `trust-agent/src/key-registry.test.ts`, `co-sign.test.ts`, `envelopes.test.ts`, `trust-proxy.test.ts`
- **Witness (`trust-agent-cloud/`):**
  - Modify: `trust-agent-cloud/src/db.ts`, `witness.ts`, `server.ts`, `server.test.ts`
- **External Bank (`external-bank/`):**
  - Create: `external-bank/package.json`, `tsconfig.json`, `vitest.config.ts`, `Dockerfile`, `src/server.ts`, `src/server.test.ts`
- **Bank-B Proxy (`Bank-B/proxy/`):**
  - Modify: `Bank-B/proxy/src/server.ts`, `server.test.ts`
- **Bank-A Proxy (`Bank-A/proxy/`):**
  - Modify: `Bank-A/proxy/src/key-exchange.ts`, `server.ts`, `server.test.ts`
- **Frontend (`frontend/`):**
  - Modify: `frontend/src/hooks/useSSE.tsx`, `components/HandshakeVisualizer.tsx`, `components/DisputeConsole.tsx`, `App.tsx`
  - Create: `frontend/src/components/PaymentDemoPanel.tsx`, `frontend/src/components/ReconcilePanel.tsx`
- **Infra:**
  - Modify: `docker-compose.yml`, `.env.example`

---

### Task 1: Core SignerRole, KeyRegistry Hardening & Handshake Identity Binding

**Files:**
- Modify: `trust-agent/src/crypto.ts:20-35,135-155`
- Modify: `trust-agent/src/key-registry.ts:25-166`
- Modify: `trust-agent/src/co-sign.ts:1-95`
- Test: `trust-agent/src/key-registry.test.ts`, `trust-agent/src/co-sign.test.ts`

**Interfaces:**
- Consumes: existing `signEnvelope`, `verifySignature`, `didFromKid`, `IntentEnvelope`, `AcceptanceReceipt`.
- Produces:
  - `SignerRole = "proxy" | "agent" | "witness" | "principal" | "external_executor"` (`crypto.ts`)
  - `KeyEpoch` with `role: SignerRole` and `SerializedKeyEpoch` (`key-registry.ts`)
  - `KeyRegistry.register(did, kid, publicKeyHex, now, endorsement?, role?: SignerRole)` & `registerByKid(kid, publicKeyHex, endorsement?, now?, role?: SignerRole)`
  - `KeyRegistry.resolveActiveByKid(kid: string, atTimestamp: string, expectedRole?: SignerRole): Uint8Array | undefined`
  - `KeyRegistry.exportEpochs(): SerializedKeyEpoch[]` and `KeyRegistry.loadEpochs(epochs: readonly SerializedKeyEpoch[]): void`
  - Hardened `verifyHandshake(intent, acceptance, lookup)` requiring distinct proxy DIDs (`didFromKid(intentSig.kid) !== didFromKid(acceptSig.kid)`) and `didFromKid(acceptSig.kid) === intent.target.did`.

- [ ] **Step 1: Write failing tests in `trust-agent/src/key-registry.test.ts` and `trust-agent/src/co-sign.test.ts`**

Append to `trust-agent/src/key-registry.test.ts`:
```ts
describe("KeyRegistry security hardening", () => {
  it("rejects rotation endorsed by a revoked key", async () => {
    const reg = new KeyRegistry();
    const k1 = await generateKeyPair("did:workload:proxy-a#key-1");
    const k2 = await generateKeyPair("did:workload:proxy-a#key-2");
    await reg.registerByKid(k1.kid, Buffer.from(k1.publicKey).toString("hex"), undefined, "2026-01-01T00:00:00.000Z", "proxy");

    const revAtt = { did: "did:workload:proxy-a", revoke_kid: k1.kid, timestamp: "2026-01-02T00:00:00.000Z" };
    const revSig = await signEnvelope(revAtt as unknown as Record<string, unknown>, k1, "proxy");
    await reg.revokeByKid(k1.kid, revSig, "2026-01-02T00:00:00.000Z");

    const rotAtt = buildRotationAttestation("did:workload:proxy-a", k2.kid, Buffer.from(k2.publicKey).toString("hex"), "2026-01-03T00:00:00.000Z");
    const rotSig = await signRotation(rotAtt, k1);
    await expect(
      reg.registerByKid(k2.kid, Buffer.from(k2.publicKey).toString("hex"), rotSig, "2026-01-03T00:00:00.000Z", "proxy")
    ).rejects.toThrow(/revoked/i);
  });

  it("enforces role binding and numeric millisecond comparison in resolveActiveByKid", async () => {
    const reg = new KeyRegistry();
    const kExt = await generateKeyPair("did:bank:external-clearing#key-1");
    await reg.registerByKid(kExt.kid, Buffer.from(kExt.publicKey).toString("hex"), undefined, "2026-01-01T10:00:00.000Z", "external_executor");

    expect(reg.resolveActiveByKid(kExt.kid, "2026-01-01T10:00:00Z", "external_executor")).toEqual(kExt.publicKey);
    expect(reg.resolveActiveByKid(kExt.kid, "2026-01-01T10:00:00Z", "proxy")).toBeUndefined();
    expect(reg.resolveActiveByKid(kExt.kid, "not-a-date", "external_executor")).toBeUndefined();

    const restored = new KeyRegistry();
    restored.loadEpochs(reg.exportEpochs());
    expect(restored.resolveActiveByKid(kExt.kid, "2026-01-01T10:00:01Z", "external_executor")).toEqual(kExt.publicKey);
  });
});
```

Append to `trust-agent/src/co-sign.test.ts`:
```ts
describe("verifyHandshake identity binding", () => {
  it("rejects when intent and acceptance are signed by the same proxy DID", async () => {
    const h = await makeHandshake();
    const selfAccepted = await buildAcceptanceReceipt({
      intentEnvelope: h.intent,
      policyEvalInput: { decision: "ACCEPTED" },
      proxyKey: h.proxyAKey,
    });
    await expect(verifyHandshake(h.intent, selfAccepted, lookupFor(h))).rejects.toThrow(/distinct|target/i);
  });

  it("rejects when acceptance signer DID does not match intent.target.did", async () => {
    const h = await makeHandshake();
    const rogueKey = await generateKeyPair("did:workload:bank-c-proxy#key-1");
    const wrongTargetAccept = await buildAcceptanceReceipt({
      intentEnvelope: h.intent,
      policyEvalInput: { decision: "ACCEPTED" },
      proxyKey: rogueKey,
    });
    const lookup = (kid: string) =>
      kid === rogueKey.kid ? rogueKey.publicKey : lookupFor(h)(kid);
    await expect(verifyHandshake(h.intent, wrongTargetAccept, lookup)).rejects.toThrow(/target/i);
  });
});
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/trust-agent && npx vitest run src/key-registry.test.ts src/co-sign.test.ts`
Expected: FAIL (missing `resolveActiveByKid`, rotation succeeds on revoked key, same-DID acceptance succeeds).

- [ ] **Step 3: Implement changes in `crypto.ts`, `key-registry.ts`, `co-sign.ts`**

In `trust-agent/src/crypto.ts`:
```ts
export type SignerRole = "proxy" | "agent" | "witness" | "principal" | "external_executor";

export interface SignatureBlock {
  role: SignerRole;
  kid: string;
  alg: "EdDSA";
  signed_digest: string;  // hex SHA-256 of the JCS envelope
  value: string;          // base64url Ed25519 signature
  agent_attestation_ref?: string;
}
```
Update `signEnvelope` parameter `role: SignerRole = "proxy"`.

In `trust-agent/src/key-registry.ts`:
- Import `type { SignerRole } from "./crypto.js"`.
- Add `export const VALID_SIGNER_ROLES: ReadonlySet<SignerRole> = new Set(["proxy", "agent", "witness", "principal", "external_executor"]);`.
- Add `role: SignerRole` to `KeyEpoch`, and add:
```ts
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
```
- Store `private readonly epochMetaByKid = new Map<string, KeyEpoch>()` alongside `epochByKid`.
- In `register(did, kid, publicKeyHex, now, endorsement?, role: SignerRole = "proxy")`:
  - Fail closed if `!VALID_SIGNER_ROLES.has(role)` or `!Number.isFinite(parseIsoMs(now))`.
  - If `existing` epoch for `kid` exists: verify `publicKey` AND `role` match (idempotent return), else throw.
  - If `last` exists:
    - **If `last.validUntil !== null`**, throw `new Error(\`cannot rotate revoked DID: \${did}\`)`.
    - Require `last.role === role` (cannot silently escalate role across rotation).
    - Require `parseIsoMs(now) >= parseIsoMs(last.validFrom)` (fail closed on backdated rotation).
    - Verify `endorsement` against `last.publicKey`, then set `last.validUntil = now`.
  - Append `{ kid, publicKey, role, validFrom: now, validUntil: null }` to `epochsByDid`, `epochByKid`, `epochMetaByKid`.
- In `revoke(did, now, endorsement)`:
  - Fail closed if `!Number.isFinite(parseIsoMs(now))` or `parseIsoMs(now) < parseIsoMs(current.validFrom)`.
- In `resolveAt(did, timestamp)`: compare parsed ms (`const t = parseIsoMs(timestamp); if (!Number.isFinite(t)) return undefined; return parseIsoMs(e.validFrom) <= t && (e.validUntil === null || t < parseIsoMs(e.validUntil))`).
- Add `resolveActiveByKid(kid: string, atTimestamp: string, expectedRole?: SignerRole): Uint8Array | undefined`:
```ts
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
      this.epochByKid.set(row.kid, publicKey);
      this.epochMetaByKid.set(row.kid, epoch);
    }
  }
```
- Update `registerByKid` to forward optional `role: SignerRole = "proxy"`.

In `trust-agent/src/co-sign.ts`:
- Import `didFromKid` from `./key-registry.js`.
- In `verifyHandshake(intent, acceptance, lookup)`:
```ts
  const intentSig = requireProxySignature(intent, "intent");
  const acceptSig = requireProxySignature(acceptance, "acceptance");
  const intentSignerDid = didFromKid(intentSig.kid);
  const acceptSignerDid = didFromKid(acceptSig.kid);
  if (intentSignerDid === acceptSignerDid) {
    throw new Error("intent and acceptance must be signed by distinct proxy DIDs");
  }
  if (acceptSignerDid !== intent.target.did) {
    throw new Error(`acceptance signer DID (${acceptSignerDid}) does not match intent.target.did (${intent.target.did})`);
  }
  await verifyUnderRegistry(intent, intentSig, lookup);
  await verifyUnderRegistry(acceptance, acceptSig, lookup);
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/trust-agent && npm test`
Expected: ALL tests in `trust-agent` PASS.

- [ ] **Step 5: Commit**

```bash
cd /home/ikarin/trust-agent/Trust-Agent
git add trust-agent/src/crypto.ts trust-agent/src/key-registry.ts trust-agent/src/co-sign.ts trust-agent/src/key-registry.test.ts trust-agent/src/co-sign.test.ts
git commit -m "feat(core): bind SignerRole in KeyRegistry, block revoked rotation, enforce handshake DID binding"
```

---

### Task 2: PaymentTerms, MandateEnvelope & ExternalConfirmationEnvelope

**Files:**
- Modify: `trust-agent/src/envelopes.ts:1-200`
- Test: `trust-agent/src/envelopes.test.ts`

**Interfaces:**
- Consumes: `signEnvelope`, `sha256Json`, `generateNonce`, `computeEnvelopeHash`, `KeyPair`, `SignatureBlock` from `crypto.ts`.
- Produces:
  - `PaymentTerms`, `SettlementStatus`, `ALLOWED_CURRENCIES`, `validatePaymentTerms(value): PaymentTerms`, `validateMandateScope(value): MandateScope`, `toCents(amountUsd: number): number`
  - `MandateEnvelope`, `MandateEnvelopeParams`, `buildMandateEnvelope(p): Promise<{ envelope: MandateEnvelope; mandateHash: string }>`
  - `ExternalConfirmationEnvelope`, `ExternalConfirmationEnvelopeParams`, `buildExternalConfirmationEnvelope(p): Promise<ExternalConfirmationEnvelope>`
  - Optional `mandate_hash?: string`, `payment?: PaymentTerms` on `IntentEnvelope` / `IntentEnvelopeParams`
  - Optional `payment?: PaymentTerms` on `ExecutionEnvelope` / `ExecutionEnvelopeParams`

- [ ] **Step 1: Write failing tests in `trust-agent/src/envelopes.test.ts`**

Append to `trust-agent/src/envelopes.test.ts`:
```ts
import {
  buildMandateEnvelope,
  buildExternalConfirmationEnvelope,
  validatePaymentTerms,
  toCents,
} from "./envelopes.js";
import { verifySignature, computeEnvelopeHash } from "./crypto.js";

describe("PaymentTerms, MandateEnvelope & ExternalConfirmationEnvelope", () => {
  it("validates strict 4-key PaymentTerms and rejects extra fields or invalid amounts", () => {
    expect(validatePaymentTerms({ recipient: "Acme Corp", account: "ACC-A-001", amount_usd: 4800, currency: "USD" }))
      .toEqual({ recipient: "Acme Corp", account: "ACC-A-001", amount_usd: 4800, currency: "USD" });
    expect(toCents(4800.25)).toBe(480025);
    expect(() => validatePaymentTerms({ recipient: "Acme", account: "ACC-A-001", amount_usd: 4800, currency: "USD", override_account: "EVIL" })).toThrow(/unexpected/i);
    expect(() => validatePaymentTerms({ recipient: "Acme", account: "ACC-A-001", amount_usd: 0, currency: "USD" })).toThrow(/amount/i);
    expect(() => validatePaymentTerms({ recipient: "Acme", account: "ACC-A-001", amount_usd: 10.123, currency: "USD" })).toThrow(/decimal/i);
    expect(() => validatePaymentTerms({ recipient: "Acme", account: "ACC-A-001", amount_usd: 10, currency: "BTC" })).toThrow(/currency/i);
  });

  it("builds and signs MandateEnvelope and ExternalConfirmationEnvelope", async () => {
    const principalKey = await generateKeyPair("did:principal:bank-a-human#key-1");
    const bankKey = await generateKeyPair("did:bank:external-clearing#key-1");

    const { envelope: mandate, mandateHash } = await buildMandateEnvelope({
      principalDid: "did:principal:bank-a-human",
      principalLabel: "CFO",
      authorizedAgentDid: "did:workload:bank-a-agent",
      scope: { tool_name: "execute_payment", recipient: "Acme Corp", account: "ACC-A-001", max_amount_usd: 4800, currency: "USD" },
      ttlSeconds: 300,
      principalKey,
    });
    expect(mandate.envelope_type).toBe("MandateEnvelope");
    expect(mandate.signatures[0].role).toBe("principal");
    expect(mandateHash).toBe(computeEnvelopeHash(mandate as unknown as Record<string, unknown>));
    await expect(verifySignature(mandate as unknown as Record<string, unknown>, mandate.signatures[0], principalKey.publicKey)).resolves.toBeUndefined();

    const ext = await buildExternalConfirmationEnvelope({
      traceId: "urn:uuid:11111111-1111-4111-8111-111111111111",
      executorDid: "did:bank:external-clearing",
      externalRef: "CLR-001",
      settlementStatus: "CREDITED",
      settled: { recipient: "Acme Corp", account: "ACC-A-001", amount_usd: 4800, currency: "USD" },
      executorKey: bankKey,
    });
    expect(ext.envelope_type).toBe("ExternalConfirmationEnvelope");
    expect(ext.signatures[0].role).toBe("external_executor");
    await expect(verifySignature(ext as unknown as Record<string, unknown>, ext.signatures[0], bankKey.publicKey)).resolves.toBeUndefined();
  });

  it("binds optional mandate_hash and payment into IntentEnvelope without breaking legacy intents", async () => {
    const proxyKey = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const { envelope: legacy } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent", vcRef: "vc:1", targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy", toolName: "security_posture_report",
      toolSchemaHash: "abc", mcpSessionId: "s1", args: {}, proxyKey,
    });
    expect("mandate_hash" in legacy).toBe(false);
    expect("payment" in legacy).toBe(false);

    const payment = { recipient: "Acme Corp", account: "ACC-A-001", amount_usd: 4800, currency: "USD" };
    const { envelope: withPay } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent", vcRef: "vc:1", targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy", toolName: "execute_payment",
      toolSchemaHash: "abc", mcpSessionId: "s1", args: payment, proxyKey,
      mandateHash: "a".repeat(64), payment,
    });
    expect(withPay.mandate_hash).toBe("a".repeat(64));
    expect(withPay.payment).toEqual(payment);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/trust-agent && npx vitest run src/envelopes.test.ts`
Expected: FAIL (missing exports `buildMandateEnvelope`, `validatePaymentTerms`, etc.).

- [ ] **Step 3: Implement types, validators, and builders in `trust-agent/src/envelopes.ts`**

Add to `trust-agent/src/envelopes.ts`:
```ts
// ─── Payment Terms & Strict Validation ───────────────────────────────────────

export const ALLOWED_CURRENCIES: ReadonlySet<string> = new Set(["USD", "EUR", "GBP"]);
export const VALID_SETTLEMENT_STATUSES: ReadonlySet<SettlementStatus> = new Set(["SENT", "CREDITED", "FAILED"]);
const MAX_PAYMENT_USD = 1_000_000_000;
const PAYMENT_KEYS = new Set(["recipient", "account", "amount_usd", "currency"]);
const SCOPE_KEYS = new Set(["tool_name", "recipient", "account", "max_amount_usd", "currency"]);

export interface PaymentTerms {
  recipient: string;
  account: string;
  amount_usd: number;
  currency: string;
}

export interface MandateScope {
  tool_name: string;
  recipient: string;
  account: string;
  max_amount_usd: number;
  currency: string;
}

export type SettlementStatus = "SENT" | "CREDITED" | "FAILED";

function assertNonEmptyText(v: unknown, field: string): string {
  if (typeof v !== "string" || v.trim().length === 0 || v.length > 128) {
    throw new Error(`Invalid ${field}: must be non-empty string <= 128 chars`);
  }
  return v.trim();
}

function assertPositiveMoney(v: unknown, field: string): number {
  if (typeof v !== "number" || !Number.isFinite(v) || v <= 0 || v > MAX_PAYMENT_USD) {
    throw new Error(`Invalid ${field}: must be finite number in (0, ${MAX_PAYMENT_USD}]`);
  }
  const scaled = v * 100;
  if (Math.abs(scaled - Math.round(scaled)) > 1e-6) {
    throw new Error(`Invalid ${field}: at most 2 decimal places allowed`);
  }
  return Math.round(scaled) / 100;
}

export function toCents(amountUsd: number): number {
  return Math.round(assertPositiveMoney(amountUsd, "amount_usd") * 100);
}

export function validatePaymentTerms(input: unknown): PaymentTerms {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("Invalid payment: must be an object");
  }
  const rec = input as Record<string, unknown>;
  for (const key of Object.keys(rec)) {
    if (!PAYMENT_KEYS.has(key)) throw new Error(`Unexpected payment key: ${key}`);
  }
  const currency = assertNonEmptyText(rec.currency, "currency").toUpperCase();
  if (!ALLOWED_CURRENCIES.has(currency)) throw new Error(`Unsupported currency: ${currency}`);
  return {
    recipient: assertNonEmptyText(rec.recipient, "recipient"),
    account: assertNonEmptyText(rec.account, "account"),
    amount_usd: assertPositiveMoney(rec.amount_usd, "amount_usd"),
    currency,
  };
}

export function validateMandateScope(input: unknown): MandateScope {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("Invalid mandate scope: must be an object");
  }
  const rec = input as Record<string, unknown>;
  for (const key of Object.keys(rec)) {
    if (!SCOPE_KEYS.has(key)) throw new Error(`Unexpected mandate scope key: ${key}`);
  }
  const currency = assertNonEmptyText(rec.currency, "currency").toUpperCase();
  if (!ALLOWED_CURRENCIES.has(currency)) throw new Error(`Unsupported currency: ${currency}`);
  return {
    tool_name: assertNonEmptyText(rec.tool_name, "tool_name"),
    recipient: assertNonEmptyText(rec.recipient, "recipient"),
    account: assertNonEmptyText(rec.account, "account"),
    max_amount_usd: assertPositiveMoney(rec.max_amount_usd, "max_amount_usd"),
    currency,
  };
}

// ─── Mandate Envelope ────────────────────────────────────────────────────────

export interface MandateEnvelopeParams {
  principalDid: string;
  principalLabel?: string;
  authorizedAgentDid: string;
  scope: MandateScope;
  ttlSeconds?: number;
  principalKey: KeyPair;
}

export interface MandateEnvelope {
  envelope_type: "MandateEnvelope";
  spec_version: "0.5";
  mandate_id: string;
  timestamp: string;
  expires_at: string;
  principal: { did: string; label?: string };
  authorized_agent_did: string;
  scope: MandateScope;
  signatures: SignatureBlock[];
}

export async function buildMandateEnvelope(
  p: MandateEnvelopeParams
): Promise<{ envelope: MandateEnvelope; mandateHash: string }> {
  const scope = validateMandateScope(p.scope);
  const ttl = p.ttlSeconds ?? 300;
  if (!Number.isFinite(ttl) || ttl <= 0 || ttl > 86400) {
    throw new Error("Invalid ttlSeconds: must be in (0, 86400]");
  }
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttl * 1000);
  const principal: { did: string; label?: string } = { did: assertNonEmptyText(p.principalDid, "principalDid") };
  if (p.principalLabel) principal.label = assertNonEmptyText(p.principalLabel, "principalLabel");

  const base: Omit<MandateEnvelope, "signatures"> = {
    envelope_type: "MandateEnvelope",
    spec_version: "0.5",
    mandate_id: `urn:uuid:${uuidv4()}`,
    timestamp: now.toISOString(),
    expires_at: expiresAt.toISOString(),
    principal,
    authorized_agent_did: assertNonEmptyText(p.authorizedAgentDid, "authorizedAgentDid"),
    scope,
  };
  const sig = await signEnvelope(base as Record<string, unknown>, p.principalKey, "principal");
  const envelope: MandateEnvelope = { ...base, signatures: [sig] };
  const mandateHash = computeEnvelopeHash(envelope as unknown as Record<string, unknown>);
  return { envelope, mandateHash };
}

// ─── External Confirmation Envelope ──────────────────────────────────────────

export interface ExternalConfirmationEnvelopeParams {
  traceId: string;
  executorDid: string;
  externalRef: string;
  settlementStatus: SettlementStatus;
  settled: PaymentTerms;
  executorKey: KeyPair;
}

export interface ExternalConfirmationEnvelope {
  envelope_type: "ExternalConfirmationEnvelope";
  spec_version: "0.5";
  trace_id: string;
  timestamp: string;
  executor_did: string;
  external_ref: string;
  settlement_status: SettlementStatus;
  settled: PaymentTerms;
  signatures: SignatureBlock[];
}

export async function buildExternalConfirmationEnvelope(
  p: ExternalConfirmationEnvelopeParams
): Promise<ExternalConfirmationEnvelope> {
  if (!VALID_SETTLEMENT_STATUSES.has(p.settlementStatus)) {
    throw new Error(`Invalid settlementStatus: ${p.settlementStatus}`);
  }
  const settled = validatePaymentTerms(p.settled);
  const base: Omit<ExternalConfirmationEnvelope, "signatures"> = {
    envelope_type: "ExternalConfirmationEnvelope",
    spec_version: "0.5",
    trace_id: assertNonEmptyText(p.traceId, "traceId"),
    timestamp: new Date().toISOString(),
    executor_did: assertNonEmptyText(p.executorDid, "executorDid"),
    external_ref: assertNonEmptyText(p.externalRef, "externalRef"),
    settlement_status: p.settlementStatus,
    settled,
  };
  const sig = await signEnvelope(base as Record<string, unknown>, p.executorKey, "external_executor");
  return { ...base, signatures: [sig] };
}
```
Also extend `IntentEnvelopeParams` with `mandateHash?: string; payment?: PaymentTerms;`, `IntentEnvelope` with `mandate_hash?: string; payment?: PaymentTerms;`, and in `buildIntentEnvelope` conditionally set `if (p.mandateHash) base.mandate_hash = p.mandateHash;` and `if (p.payment) base.payment = validatePaymentTerms(p.payment);`. Extend `ExecutionEnvelopeParams` and `ExecutionEnvelope` with `payment?: PaymentTerms;`, conditionally setting `if (p.payment) base.payment = validatePaymentTerms(p.payment);` in `buildExecutionEnvelope`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/trust-agent && npm test`
Expected: ALL tests PASS.

- [ ] **Step 5: Commit**

```bash
cd /home/ikarin/trust-agent/Trust-Agent
git add trust-agent/src/envelopes.ts trust-agent/src/envelopes.test.ts
git commit -m "feat(core): add PaymentTerms, MandateEnvelope, ExternalConfirmationEnvelope and optional payment fields"
```

---

### Task 3: Pure Reconciliation Engine & Mandate Policy Evaluator (`reconcile.ts`)

**Files:**
- Create: `trust-agent/src/reconcile.ts`
- Modify: `trust-agent/src/index.ts:1-16`
- Create: `trust-agent/src/reconcile.test.ts`

**Interfaces:**
- Consumes: `computeEnvelopeHash`, `sha256Json`, `verifySignature`, `SignerRole` (`crypto.ts`); `didFromKid` (`key-registry.ts`); `MandateEnvelope`, `IntentEnvelope`, `AcceptanceReceipt`, `ExecutionEnvelope`, `ExternalConfirmationEnvelope`, `PaymentTerms`, `SettlementStatus`, `validatePaymentTerms`, `validateMandateScope`, `toCents`, `VALID_SETTLEMENT_STATUSES` (`envelopes.ts`); `CoSignReceipt` (`co-sign.ts`).
- Produces:
  - `ReconciliationKeyResolver = (kid: string, atTimestamp: string, expectedRole: SignerRole) => Uint8Array | undefined`
  - `evaluateMandatePolicy(mandate: MandateEnvelope, intent: IntentEnvelope, resolveKey: ReconciliationKeyResolver, nowIso: string): Promise<{ valid: boolean; reasonCode?: string; diffs: FieldDiff[]; summary: string }>`
  - `reconcileChain(input: ReconcileChainInput): Promise<ReconciliationReport>`

- [ ] **Step 1: Write failing tests in `trust-agent/src/reconcile.test.ts`**

Create `trust-agent/src/reconcile.test.ts` testing:
1. `honest` → `verdict: "MATCH"`, `first_divergence_stage: null`, `reason_code: "VERIFIED_MATCH"`.
2. `agent_swap` Passive → `verdict: "DIVERGENCE_DETECTED"`, `first_divergence_stage: "INTENT"`, `blocked_pre_execution: false`.
3. `agent_swap` Enforcement (`decision: "REJECTED"`, no execution) → `verdict: "REJECTED_BY_POLICY"`, `first_divergence_stage: "INTENT"`, `blocked_pre_execution: true`.
4. `bank_swap` (flagship case: agent + proxies `ACC-A-001`, external bank `CREDITED` `ACC-DIVERTED-666`) → `verdict: "DIVERGENCE_DETECTED"`, `first_divergence_stage: "EXTERNAL_SETTLEMENT"`, `reason_code: "EXTERNAL_SETTLEMENT_MISMATCH"`.
5. `sent_only` (`SENT` on `ACC-A-001`) → `verdict: "UNCONFIRMED"`, `reason_code: "SENT_NOT_CREDITED"`.
6. `no_confirmation` (missing external confirmation) → `verdict: "UNCONFIRMED"`, `reason_code: "NO_EXTERNAL_CONFIRMATION"`.
7. `MANDATE_REPLAYED` when `mandateConsumedByTrace` points to another trace.
8. `MANDATE_EXPIRED` when `observedAt.intent > mandate.expires_at` even if caller backdated `intent.timestamp`, AND when `mandate.expires_at` is malformed (`NaN`).
9. `args_hash` mismatch (extra field smuggled in `args`).
10. Single-signed `ExecutionEnvelope` → `DIVERGENCE_DETECTED` at `EXECUTION` (`EXECUTION_INVALID_SIGNATURE`).
11. `EXECUTION_FAILED` when `execution.status === "FAILED"`.
12. Bank-B key forging `ExternalConfirmationEnvelope` (wrong registered role / untrusted `executor_did`) → `DIVERGENCE_DETECTED` at `EXTERNAL_SETTLEMENT` (`EXTERNAL_INVALID_SIGNATURE`).
13. `evaluateMandatePolicy` accepts honest intent and rejects account swap / over-limit / expired / `args_hash` mismatch.

```ts
import { describe, it, expect } from "vitest";
import { generateKeyPair, signEnvelope, computeEnvelopeHash } from "./crypto.js";
import { KeyRegistry } from "./key-registry.js";
import {
  buildMandateEnvelope,
  buildIntentEnvelope,
  buildAcceptanceReceipt,
  buildExecutionEnvelope,
  buildExternalConfirmationEnvelope,
} from "./envelopes.js";
import { reconcileChain, evaluateMandatePolicy } from "./reconcile.js";

const TRUSTED_EXECUTORS = new Set(["did:bank:external-clearing"]);

async function setupFixture() {
  const reg = new KeyRegistry();
  const principalKey = await generateKeyPair("did:principal:bank-a-human#key-1");
  const proxyAKey = await generateKeyPair("did:workload:bank-a-proxy#key-1");
  const proxyBKey = await generateKeyPair("did:workload:bank-b-proxy#key-1");
  const extKey = await generateKeyPair("did:bank:external-clearing#key-1");
  const regAt = "2026-01-01T00:00:00.000Z";
  await reg.registerByKid(principalKey.kid, Buffer.from(principalKey.publicKey).toString("hex"), undefined, regAt, "principal");
  await reg.registerByKid(proxyAKey.kid, Buffer.from(proxyAKey.publicKey).toString("hex"), undefined, regAt, "proxy");
  await reg.registerByKid(proxyBKey.kid, Buffer.from(proxyBKey.publicKey).toString("hex"), undefined, regAt, "proxy");
  await reg.registerByKid(extKey.kid, Buffer.from(extKey.publicKey).toString("hex"), undefined, regAt, "external_executor");

  const resolveKey = (kid: string, atTs: string, role: "proxy" | "agent" | "witness" | "principal" | "external_executor") =>
    reg.resolveActiveByKid(kid, atTs, role);

  const scope = { tool_name: "execute_payment", recipient: "Acme Corp", account: "ACC-A-001", max_amount_usd: 4800, currency: "USD" };
  const payment = { recipient: "Acme Corp", account: "ACC-A-001", amount_usd: 4800, currency: "USD" };
  const { envelope: mandate, mandateHash } = await buildMandateEnvelope({
    principalDid: "did:principal:bank-a-human",
    authorizedAgentDid: "did:workload:bank-a-agent",
    scope,
    ttlSeconds: 300,
    principalKey,
  });

  const { envelope: intent } = await buildIntentEnvelope({
    initiatorDid: "did:workload:bank-a-agent",
    vcRef: "vc:test",
    targetDid: "did:workload:bank-b-proxy",
    mcpDeploymentId: "did:workload:bank-b-proxy",
    toolName: "execute_payment",
    toolSchemaHash: "h1",
    mcpSessionId: "s1",
    args: payment,
    proxyKey: proxyAKey,
    mandateHash,
    payment,
  });

  const acceptance = await buildAcceptanceReceipt({
    intentEnvelope: intent,
    policyEvalInput: { decision: "ACCEPTED" },
    proxyKey: proxyBKey,
  });

  const execA = await buildExecutionEnvelope({
    intentEnvelope: intent,
    acceptanceReceipt: acceptance,
    status: "COMPLETED",
    outputData: { ok: true },
    proxyKey: proxyAKey,
    payment,
  });
  const sigB = await signEnvelope(execA as unknown as Record<string, unknown>, proxyBKey, "proxy");
  const execution = { ...execA, signatures: [...execA.signatures, sigB] };

  const externalConfirmation = await buildExternalConfirmationEnvelope({
    traceId: intent.trace_id,
    executorDid: "did:bank:external-clearing",
    externalRef: "CLR-1",
    settlementStatus: "CREDITED",
    settled: payment,
    executorKey: extKey,
  });

  const nowIso = new Date().toISOString();
  const observedAt = { mandate: nowIso, intent: nowIso, acceptance: nowIso, execution: nowIso, external: nowIso };
  return { reg, principalKey, proxyAKey, proxyBKey, extKey, resolveKey, mandate, mandateHash, intent, acceptance, execution, externalConfirmation, payment, observedAt };
}

describe("reconcileChain", () => {
  it("returns MATCH for honest end-to-end chain", async () => {
    const f = await setupFixture();
    const report = await reconcileChain({
      traceId: f.intent.trace_id,
      mandate: f.mandate,
      intent: f.intent,
      acceptance: f.acceptance,
      execution: f.execution,
      externalConfirmation: f.externalConfirmation,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(report.verdict).toBe("MATCH");
    expect(report.first_divergence_stage).toBeNull();
    expect(report.reason_code).toBe("VERIFIED_MATCH");
  });

  it("detects flagship bank_swap at EXTERNAL_SETTLEMENT", async () => {
    const f = await setupFixture();
    const swappedExt = await buildExternalConfirmationEnvelope({
      traceId: f.intent.trace_id,
      executorDid: "did:bank:external-clearing",
      externalRef: "CLR-2",
      settlementStatus: "CREDITED",
      settled: { ...f.payment, account: "ACC-DIVERTED-666" },
      executorKey: f.extKey,
    });
    const report = await reconcileChain({
      traceId: f.intent.trace_id,
      mandate: f.mandate,
      intent: f.intent,
      acceptance: f.acceptance,
      execution: f.execution,
      externalConfirmation: swappedExt,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(report.verdict).toBe("DIVERGENCE_DETECTED");
    expect(report.first_divergence_stage).toBe("EXTERNAL_SETTLEMENT");
    expect(report.reason_code).toBe("EXTERNAL_SETTLEMENT_MISMATCH");
  });

  it("distinguishes agent_swap in Passive vs Enforcement", async () => {
    const f = await setupFixture();
    const roguePay = { ...f.payment, account: "ACC-ROGUE-999" };
    const { envelope: rogueIntent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent",
      vcRef: "vc:test",
      targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy",
      toolName: "execute_payment",
      toolSchemaHash: "h1",
      mcpSessionId: "s1",
      args: roguePay,
      proxyKey: f.proxyAKey,
      mandateHash: f.mandateHash,
      payment: roguePay,
    });
    const rejected = await buildAcceptanceReceipt({
      intentEnvelope: rogueIntent,
      policyEvalInput: { decision: "REJECTED" },
      proxyKey: f.proxyBKey,
      decision: "REJECTED",
    });

    const enforced = await reconcileChain({
      traceId: rogueIntent.trace_id,
      mandate: f.mandate,
      intent: rogueIntent,
      acceptance: rejected,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(enforced.verdict).toBe("REJECTED_BY_POLICY");
    expect(enforced.first_divergence_stage).toBe("INTENT");
    expect(enforced.blocked_pre_execution).toBe(true);

    const accepted = await buildAcceptanceReceipt({
      intentEnvelope: rogueIntent,
      policyEvalInput: { decision: "ACCEPTED" },
      proxyKey: f.proxyBKey,
    });
    const passive = await reconcileChain({
      traceId: rogueIntent.trace_id,
      mandate: f.mandate,
      intent: rogueIntent,
      acceptance: accepted,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(passive.verdict).toBe("DIVERGENCE_DETECTED");
    expect(passive.first_divergence_stage).toBe("INTENT");
    expect(passive.blocked_pre_execution).toBe(false);
  });

  it("returns UNCONFIRMED for SENT_NOT_CREDITED and NO_EXTERNAL_CONFIRMATION", async () => {
    const f = await setupFixture();
    const sentExt = await buildExternalConfirmationEnvelope({
      traceId: f.intent.trace_id,
      executorDid: "did:bank:external-clearing",
      externalRef: "CLR-3",
      settlementStatus: "SENT",
      settled: f.payment,
      executorKey: f.extKey,
    });
    const rSent = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent,
      acceptance: f.acceptance, execution: f.execution, externalConfirmation: sentExt,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rSent.verdict).toBe("UNCONFIRMED");
    expect(rSent.reason_code).toBe("SENT_NOT_CREDITED");

    const rNone = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent,
      acceptance: f.acceptance, execution: f.execution,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rNone.verdict).toBe("UNCONFIRMED");
    expect(rNone.reason_code).toBe("NO_EXTERNAL_CONFIRMATION");
  });

  it("blocks replay, expired mandate on trusted clock, single-signed execution, and Bank-B forged external confirmation", async () => {
    const f = await setupFixture();
    const replayed = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent,
      acceptance: f.acceptance, execution: f.execution, externalConfirmation: f.externalConfirmation,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
      mandateConsumedByTrace: "urn:uuid:other-trace",
    });
    expect(replayed.verdict).toBe("DIVERGENCE_DETECTED");
    expect(replayed.first_divergence_stage).toBe("MANDATE");
    expect(replayed.reason_code).toBe("MANDATE_REPLAYED");

    const expired = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent,
      acceptance: f.acceptance, execution: f.execution, externalConfirmation: f.externalConfirmation,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: { ...f.observedAt, intent: "2099-01-01T00:00:00.000Z" },
    });
    expect(expired.verdict).toBe("DIVERGENCE_DETECTED");
    expect(expired.reason_code).toBe("MANDATE_EXPIRED");

    const singleSignedExec = { ...f.execution, signatures: [f.execution.signatures[0]] };
    const rSingle = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent,
      acceptance: f.acceptance, execution: singleSignedExec, externalConfirmation: f.externalConfirmation,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rSingle.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rSingle.first_divergence_stage).toBe("EXECUTION");

    // Bank-B attempts to forge ExternalConfirmationEnvelope with its own proxy key
    const forgedExt = await buildExternalConfirmationEnvelope({
      traceId: f.intent.trace_id,
      executorDid: "did:bank:external-clearing",
      externalRef: "FAKE",
      settlementStatus: "CREDITED",
      settled: f.payment,
      executorKey: f.proxyBKey,
    });
    const rForged = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent,
      acceptance: f.acceptance, execution: f.execution, externalConfirmation: forgedExt,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rForged.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rForged.first_divergence_stage).toBe("EXTERNAL_SETTLEMENT");
    expect(rForged.reason_code).toBe("EXTERNAL_INVALID_SIGNATURE");

    // evaluateMandatePolicy catches args_hash smuggling
    const smuggledIntent = {
      ...f.intent,
      payload: { ...f.intent.payload, args_hash: computeEnvelopeHash({ ...f.payment, override: "evil" }) },
    };
    const evalRes = await evaluateMandatePolicy(f.mandate, smuggledIntent, f.resolveKey, f.observedAt.intent);
    expect(evalRes.valid).toBe(false);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/trust-agent && npx vitest run src/reconcile.test.ts`
Expected: FAIL (`Cannot find module './reconcile.js'`).

- [ ] **Step 3: Implement `trust-agent/src/reconcile.ts` and export it in `trust-agent/src/index.ts`**

Create `trust-agent/src/reconcile.ts` implementing:
- All exact types from spec §2.3 (`ReconciliationStageName`, `ReconciliationVerdict`, `FieldDiff`, `StageReport`, `ReconciliationReport`, `ReconciliationKeyResolver`, `ReconcileChainInput`).
- `verifySingleSig(envelope, sig, expectedRole, expectedDid, atTimestamp, resolveKey)` returning `Promise<boolean>`.
- `evaluateMandatePolicy(mandate, intent, resolveKey, nowIso)`:
  - Validates `mandate.envelope_type === "MandateEnvelope"`, `validateMandateScope(mandate.scope)`, principal signature with `didFromKid(sig.kid) === mandate.principal.did` and role `"principal"`.
  - Checks `intent.mandate_hash === computeEnvelopeHash(mandate)`.
  - Checks fail-closed expiry (`expiresMs = Date.parse(mandate.expires_at)`, `nowMs = Date.parse(nowIso)`, both finite and `nowMs <= expiresMs`).
  - Validates `validatePaymentTerms(intent.payment)`, `intent.payload.args_hash === sha256Json(intent.payment)`, `intent.target.tool_name === mandate.scope.tool_name`, `intent.initiator.did === mandate.authorized_agent_did`, `recipient`, `account`, `currency`, and `toCents(intent.payment.amount_usd) <= toCents(mandate.scope.max_amount_usd)`.
- `reconcileChain(input)`: executes stages 1..5 (`MANDATE`, `INTENT`, `ACCEPTANCE`, `EXECUTION`, `EXTERNAL_SETTLEMENT`) strictly per spec §2.3, computing `first_divergence_stage`, `blocked_pre_execution`, `verdict`, `reason_code`, `payment_comparison`, `stages`, and a human-readable `summary`.

Add `export * from "./reconcile.js";` to `trust-agent/src/index.ts`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/trust-agent && npm test`
Expected: ALL tests in `trust-agent` PASS (including `reconcile.test.ts`).

- [ ] **Step 5: Commit**

```bash
cd /home/ikarin/trust-agent/Trust-Agent
git add trust-agent/src/reconcile.ts trust-agent/src/reconcile.test.ts trust-agent/src/index.ts
git commit -m "feat(core): implement pure reconcileChain engine and evaluateMandatePolicy"
```

---

### Task 4: ProxyAGateway & ProxyBGateway Protocol Extensions

**Files:**
- Modify: `trust-agent/src/trust-proxy.ts:43-65,120-239,295-365`
- Test: `trust-agent/src/trust-proxy.test.ts`

**Interfaces:**
- Consumes: `MandateEnvelope`, `PaymentTerms` (`envelopes.ts`).
- Produces:
  - Extended `McpToolCall["params"]`: `_mandate_hash?: string`, `_payment?: PaymentTerms`, `_mandate?: MandateEnvelope`, `_policy_mode?: "passive" | "enforcement"`, `_settlement_scenario?: string`.
  - `ProxyBGateway.handleIntent` verifies TTL, nonce, and Proxy A signature **before** evaluating `manualRejection` (closing Finding #6 unverified denial-signing oracle).

- [ ] **Step 1: Write failing tests in `trust-agent/src/trust-proxy.test.ts`**

Append tests to `trust-agent/src/trust-proxy.test.ts`:
```ts
describe("ProxyBGateway signature check before manualRejection", () => {
  it("does not sign a REJECTED AcceptanceReceipt for an unsigned/forged intent even when manualRejection is passed", async () => {
    const proxyAKey = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const proxyBKey = await generateKeyPair("did:workload:bank-b-proxy#key-1");
    const rogueKey = await generateKeyPair("did:workload:rogue-proxy#key-1");
    const keys = new KeyRegistry();
    await keys.registerByKid(proxyAKey.kid, Buffer.from(proxyAKey.publicKey).toString("hex"));

    const proxyB = new ProxyBGateway({
      proxyKey: proxyBKey,
      proxyAPublicKeys: keys,
      nonceRegistry: new NonceRegistry(),
      budgetEngine: new RiskBudgetEngine([{ did: "did:workload:bank-a-agent", maxSingleActionUsd: 10000, dailyBudgetUsd: 50000, allowedTools: ["execute_payment"] }]),
      ledger: new AccountableLedger("proxy-b"),
    });

    const { envelope: forgedIntent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent",
      vcRef: "vc:1",
      targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy",
      toolName: "execute_payment",
      toolSchemaHash: "h",
      mcpSessionId: "s",
      args: {},
      proxyKey: rogueKey,
    });

    const res = await proxyB.handleIntent(forgedIntent, 100, { reason: "mandate mismatch", errorCode: -32001 });
    expect(res.errorCode).toBe(-32003); // ERR_INVALID_SIGNATURE — rejected BEFORE manualRejection
    expect(res.error).toMatch(/Unknown key/i);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/trust-agent && npx vitest run src/trust-proxy.test.ts`
Expected: FAIL (returns `-32001` "mandate mismatch" because `manualRejection` currently runs before signature check).

- [ ] **Step 3: Update `trust-agent/src/trust-proxy.ts`**

1. Extend `McpToolCall["params"]`:
```ts
    _mandate_hash?: string;
    _payment?: PaymentTerms;
    _mandate?: MandateEnvelope;
    _policy_mode?: "passive" | "enforcement";
    _settlement_scenario?: string;
```
2. In `ProxyAGateway.forwardToolCall`:
   - Pass `mandateHash: p._mandate_hash` and `payment: p._payment` to `buildIntentEnvelope` (and when `p._payment` is set for `execute_payment`, pass `args: p._payment` so `args_hash === sha256Json(payment)`).
   - Include optional `mandate: p._mandate`, `policy_mode: p._policy_mode`, `settlement_scenario: p._settlement_scenario` in the `POST /accept` JSON body when defined.
   - Pass `payment: p._payment` to `buildExecutionEnvelope`.
3. In `ProxyBGateway.handleIntent`: move the `if (manualRejection) { return deny(manualRejection.reason, manualRejection.errorCode); }` check to **after** steps 1 (TTL), 2 (nonce), and 3 (Proxy A signature verification), right before step 4 (risk budget). Note: for `ERR_INVALID_SIGNATURE` / `ERR_EXPIRED` / `ERR_REPLAY`, return `{ error, errorCode }` without signing a `REJECTED` `AcceptanceReceipt` (or only return `denial` when the intent was authenticated). Check existing tests in `trust-proxy.test.ts` to verify no existing test asserts a signed `denial` on an invalid signature; if any existing test checks `res.denial` on `manualRejection` with a valid signature, moving `manualRejection` after step 3 keeps it passing!

- [ ] **Step 4: Run tests and rebuild `@trustagentai/a2a-core`**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/trust-agent && npm test && npm run build`
Expected: ALL tests PASS and `dist/` builds cleanly with zero TypeScript errors.

- [ ] **Step 5: Commit**

```bash
cd /home/ikarin/trust-agent/Trust-Agent
git add trust-agent/src/trust-proxy.ts trust-agent/src/trust-proxy.test.ts
git commit -m "feat(core): forward payment/mandate fields in ProxyAGateway and verify intent before manualRejection"
```

---

### Task 5: `trust-agent-cloud` Durable KeyRegistry, Evidence Store, Atomic `coSign` & `/reconcile-report/:traceId`

**Files:**
- Modify: `trust-agent-cloud/src/db.ts`
- Modify: `trust-agent-cloud/src/witness.ts`
- Modify: `trust-agent-cloud/src/server.ts`
- Modify: `trust-agent-cloud/src/server.test.ts`

**Interfaces:**
- Consumes: `KeyRegistry`, `SerializedKeyEpoch`, `SignerRole`, `VALID_SIGNER_ROLES`, `didFromKid`, `computeEnvelopeHash`, `verifySignature`, `verifyHandshake`, `reconcileChain`, `MandateEnvelope`, `ExternalConfirmationEnvelope`, `validatePaymentTerms`, `validateMandateScope` from `@trustagentai/a2a-core`.
- Produces:
  - `db.ts`: `key_epochs` table (`saveKeyEpochs`, `loadKeyEpochs`), `appendEvidence`, `appendCoSignAtomic`, `getEvidenceByTrace` (`type != 'MANDATE'`), `getMandateByHash` (`type = 'MANDATE'`), `getFirstTraceForMandate`.
  - `server.ts`: `ServerConfig` extended with optional `trustedExternalExecutorDids?: string[]`, `demoMode?: boolean`, `corsOrigin?: string`.
  - HTTP: `POST /register-key` (accepts `role?`), `POST /evidence` (`200`/`400`/`403`/`409`), `GET /reconcile-report/:traceId` (`200`/`404`), `POST /reset` (gated by `demoMode`, preserves `key_epochs`).

- [ ] **Step 1: Write failing tests in `trust-agent-cloud/src/server.test.ts`**

Add a `describe("evidence ingestion, reconciliation & durable keys", ...)` suite in `trust-agent-cloud/src/server.test.ts` covering:
1. Full honest payment chain (`POST /evidence` for `MandateEnvelope`, `POST /co-sign`, `POST /evidence` for dual-signed `ExecutionEnvelope`, `POST /evidence` for `ExternalConfirmationEnvelope`) → `GET /reconcile-report/:traceId` returns `verdict: "MATCH"` and `GET /verify-chain` returns `{ valid: true }`.
2. Bank-B attempting to forge `ExternalConfirmationEnvelope` → `POST /evidence` returns `403`.
3. Single-signed `ExecutionEnvelope` → `POST /evidence` returns `403`.
4. `CoSignReceipt` sent to `POST /evidence` → returns `400`.
5. Duplicate identical `POST /evidence` returns `200 { idempotent: true }`; conflicting payload for same `(trace_id, type)` returns `409`.
6. Simulated server restart (calling `buildServer` again on the same `dbPath` + `keystorePath`) preserves `key_epochs` so `GET /reconcile-report/:traceId` still returns `verdict: "MATCH"`, and `POST /reset` with `demoMode: true` clears `cosigns` while keeping registered keys intact; `POST /reset` with `demoMode: false` returns `403`.

```ts
describe("evidence ingestion, reconciliation & durable keys", () => {
  it("ingests full chain, blocks forgeries/conflicts, survives restart, and returns MATCH", async () => {
    const dir = mkdtempSync(join(tmpdir(), "witness-rec-"));
    const cfg = {
      dbPath: join(dir, "w.db"),
      keystorePath: join(dir, "w.json"),
      keystoreKek: "c".repeat(64),
      trustedExternalExecutorDids: ["did:bank:external-clearing"],
      demoMode: true,
    };
    const { app } = await buildServer(cfg);

    const principalKey = await generateKeyPair("did:principal:bank-a-human#key-1");
    const proxyAKey = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const proxyBKey = await generateKeyPair("did:workload:bank-b-proxy#key-1");
    const extKey = await generateKeyPair("did:bank:external-clearing#key-1");

    await request(app).post("/register-key").send({ kid: principalKey.kid, publicKeyHex: Buffer.from(principalKey.publicKey).toString("hex"), role: "principal" }).expect(200);
    await request(app).post("/register-key").send({ kid: proxyAKey.kid, publicKeyHex: Buffer.from(proxyAKey.publicKey).toString("hex"), role: "proxy" }).expect(200);
    await request(app).post("/register-key").send({ kid: proxyBKey.kid, publicKeyHex: Buffer.from(proxyBKey.publicKey).toString("hex"), role: "proxy" }).expect(200);
    await request(app).post("/register-key").send({ kid: extKey.kid, publicKeyHex: Buffer.from(extKey.publicKey).toString("hex"), role: "external_executor" }).expect(200);

    const scope = { tool_name: "execute_payment", recipient: "Acme Corp", account: "ACC-A-001", max_amount_usd: 4800, currency: "USD" };
    const payment = { recipient: "Acme Corp", account: "ACC-A-001", amount_usd: 4800, currency: "USD" };
    const { envelope: mandate, mandateHash } = await buildMandateEnvelope({
      principalDid: "did:principal:bank-a-human", authorizedAgentDid: "did:workload:bank-a-agent",
      scope, ttlSeconds: 300, principalKey,
    });
    await request(app).post("/evidence").send({ envelope: mandate }).expect(200);

    const { envelope: intent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent", vcRef: "vc:1", targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy", toolName: "execute_payment",
      toolSchemaHash: "h", mcpSessionId: "s", args: payment, proxyKey: proxyAKey, mandateHash, payment,
    });
    const acceptance = await buildAcceptanceReceipt({ intentEnvelope: intent, policyEvalInput: { decision: "ACCEPTED" }, proxyKey: proxyBKey });
    await request(app).post("/co-sign").send({ intent, acceptance }).expect(200);

    // Single-signed execution must be rejected (403)
    const execA = await buildExecutionEnvelope({ intentEnvelope: intent, acceptanceReceipt: acceptance, status: "COMPLETED", outputData: { ok: true }, proxyKey: proxyAKey, payment });
    await request(app).post("/evidence").send({ envelope: execA }).expect(403);

    // Dual-signed execution succeeds
    const sigB = await signEnvelope(execA as unknown as Record<string, unknown>, proxyBKey, "proxy");
    const dualExec = { ...execA, signatures: [...execA.signatures, sigB] };
    await request(app).post("/evidence").send({ envelope: dualExec }).expect(200);

    // Bank-B forging ExternalConfirmationEnvelope must be rejected (403)
    const forgedExt = await buildExternalConfirmationEnvelope({
      traceId: intent.trace_id, executorDid: "did:bank:external-clearing", externalRef: "F",
      settlementStatus: "CREDITED", settled: payment, executorKey: proxyBKey,
    });
    await request(app).post("/evidence").send({ envelope: forgedExt }).expect(403);

    // Genuine external bank confirmation succeeds; conflicting overwrite returns 409
    const realExt = await buildExternalConfirmationEnvelope({
      traceId: intent.trace_id, executorDid: "did:bank:external-clearing", externalRef: "CLR-1",
      settlementStatus: "CREDITED", settled: payment, executorKey: extKey,
    });
    await request(app).post("/evidence").send({ envelope: realExt }).expect(200);
    await request(app).post("/evidence").send({ envelope: realExt }).expect(200); // idempotent
    const swappedExt = await buildExternalConfirmationEnvelope({
      traceId: intent.trace_id, executorDid: "did:bank:external-clearing", externalRef: "CLR-2",
      settlementStatus: "CREDITED", settled: { ...payment, account: "ACC-EVIL" }, executorKey: extKey,
    });
    await request(app).post("/evidence").send({ envelope: swappedExt }).expect(409);

    const rep = await request(app).get(`/reconcile-report/${encodeURIComponent(intent.trace_id)}`).expect(200);
    expect(rep.body.verdict).toBe("MATCH");
    const chain = await request(app).get("/verify-chain").expect(200);
    expect(chain.body.valid).toBe(true);

    // Restart witness on same DB — durable key_epochs keeps reconciliation MATCH
    const { app: restartedApp } = await buildServer(cfg);
    const rep2 = await request(restartedApp).get(`/reconcile-report/${encodeURIComponent(intent.trace_id)}`).expect(200);
    expect(rep2.body.verdict).toBe("MATCH");
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/trust-agent-cloud && npx vitest run src/server.test.ts`
Expected: FAIL (`404` on `/evidence` and `/reconcile-report/:traceId`).

- [ ] **Step 3: Implement `trust-agent-cloud/src/db.ts`, `witness.ts`, and `server.ts`**

1. **`trust-agent-cloud/src/db.ts`:**
   - In `initDb`, create `key_epochs`:
     ```sql
     CREATE TABLE IF NOT EXISTS key_epochs (
       did TEXT NOT NULL,
       kid TEXT PRIMARY KEY,
       public_key_hex TEXT NOT NULL,
       role TEXT NOT NULL,
       valid_from TEXT NOT NULL,
       valid_until TEXT
     );
     ```
   - Add `saveKeyEpochs(epochs: readonly SerializedKeyEpoch[]): void` (transactional upsert of `valid_until` / insert new rows, parameterized `?`) and `loadKeyEpochs(): SerializedKeyEpoch[]`.
   - Add `EvidenceType = "MANDATE" | "INTENT" | "ACCEPTANCE" | "COSIGN" | "EXECUTION" | "EXTERNAL_CONFIRMATION"` and `StoredEvidenceRow { id, type, trace_id, payload, created_at, seq, prev_hash }`.
   - Generalize `appendEvidence(traceId, type, payload, signatures)` using `id = \`\${traceId}:\${type.toLowerCase()}\``:
     - Inside a transaction: look up existing row by `id`. If present, compare `computeEnvelopeHash(JSON.parse(existing.raw_payload))` vs `computeEnvelopeHash(payload)` (and for `EXECUTION`, also compare sorted signature values). If identical return `{ seq, prev_hash, created: false, conflict: false }`; else return `{ seq, prev_hash, created: false, conflict: true }`.
     - Otherwise insert with `nextChainFields(...)` and return `{ seq, prev_hash, created: true, conflict: false }`.
   - Add `appendCoSignAtomic(intent, acceptance, receipt)`: single SQLite transaction appending `"INTENT"`, `"ACCEPTANCE"`, and `"COSIGN"` — throws `ConflictError` if any of the 3 collides with a different hash.
   - Add `getEvidenceByTrace(traceId)` (`SELECT ... FROM cosigns WHERE trace_id = ? AND type != 'MANDATE' ORDER BY seq ASC`), `getMandateByHash(mandateHash)` (`SELECT ... FROM cosigns WHERE trace_id = ? AND type = 'MANDATE' LIMIT 1`), and `getFirstTraceForMandate(mandateHash)` (`SELECT trace_id FROM cosigns WHERE type = 'INTENT' AND json_extract(raw_payload, '$.mandate_hash') = ? ORDER BY seq ASC LIMIT 1`).
   - Keep `clearCoSigns()` deleting only from `cosigns` (never `key_epochs`!).

2. **`trust-agent-cloud/src/witness.ts`:**
   - Define `EvidenceHttpError extends Error { constructor(public readonly status: number, message: string) }` for clean `400`/`403`/`409` status mapping.
   - Constructor takes `(witnessKey: KeyPair, trustedExternalExecutorDids: ReadonlySet<string>)` and immediately calls `this.registry.loadEpochs(loadKeyEpochs())`.
   - `registerKey(kid, publicKeyHex, endorsement?, timestamp?, role = "proxy")`:
     - Validate `role` in `VALID_SIGNER_ROLES`.
     - Server clock `serverNow = new Date().toISOString()`. If `endorsement` is present, validate caller `timestamp` is finite ISO within ±5 minutes of `serverNow`, verify endorsement against `timestamp`, and pass `serverNow` (or validated timestamp when exact attestation match is required — note `RotationAttestation` signs `timestamp`, so verify `Math.abs(Date.parse(timestamp) - Date.now()) <= 5 * 60_000` and pass `timestamp`, keeping existing rotation tests green while blocking far-past/far-future timestamps!). Persist via `saveKeyEpochs(this.registry.exportEpochs())`.
   - `revokeKey(...)`: same ±5 min skew check when `timestamp` provided, then `saveKeyEpochs(this.registry.exportEpochs())`.
   - `coSign(intent, acceptance)`:
     - Verify via `verifyHandshake(intent, acceptance, (kid) => this.registry.resolveActiveByKid(kid, nowIso, "proxy"))`.
     - Build `CoSignReceipt` and call `appendCoSignAtomic(intent, acceptance, receipt)`.
   - `ingestEvidence(envelope)`:
     - Validate `envelope_type` in `["MandateEnvelope", "IntentEnvelope", "AcceptanceReceipt", "ExecutionEnvelope", "ExternalConfirmationEnvelope"]` (reject `CoSignReceipt` and unknown types with `400`).
     - Validate per-type DID, role, and signatures using `this.registry.resolveActiveByKid(kid, nowIso, expectedRole)` (throws `403` on failure):
       - `MandateEnvelope`: `validateMandateScope(envelope.scope)`, `didFromKid(sig.kid) === envelope.principal.did`, role `"principal"`, `traceId = computeEnvelopeHash(envelope)`.
       - `IntentEnvelope`: role `"proxy"`.
       - `AcceptanceReceipt`: role `"proxy"`; if `INTENT` exists for `trace_id`, verify `didFromKid(sig.kid) === intent.target.did` and `!== intent` signer DID.
       - `ExecutionEnvelope`: require at least 2 valid `"proxy"` signatures from **two distinct DIDs** (and if `INTENT` exists, matching `intent` signer DID and `intent.target.did`).
       - `ExternalConfirmationEnvelope`: `validatePaymentTerms(envelope.settled)`, `didFromKid(sig.kid) === envelope.executor_did`, `this.trustedExternalExecutorDids.has(envelope.executor_did)`, role `"external_executor"`.
     - Call `appendEvidence(...)`; throw `409` if `conflict === true`.
   - `getReconciliationReport(traceId)`:
     - Fetch `rows = getEvidenceByTrace(traceId)`. If empty, return `null`.
     - Extract `intent`, `acceptance`, `cosign`, `execution`, `externalConfirmation`, and their witness `created_at` timestamps into `observedAt`.
     - If `intent?.mandate_hash`, fetch `mandateRow = getMandateByHash(intent.mandate_hash)` and `firstTrace = getFirstTraceForMandate(intent.mandate_hash)`.
     - Return `await reconcileChain({ traceId, mandate, intent, acceptance, cosign, execution, externalConfirmation, resolveKey: (kid, at, role) => this.registry.resolveActiveByKid(kid, at, role), trustedExternalExecutorDids: this.trustedExternalExecutorDids, observedAt, mandateConsumedByTrace: firstTrace })`.

3. **`trust-agent-cloud/src/server.ts`:**
   - Extend `ServerConfig` with `trustedExternalExecutorDids?: string[]`, `demoMode?: boolean`, `corsOrigin?: string`.
   - Security headers middleware: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`; CORS using `config.corsOrigin ?? process.env.CORS_ORIGIN ?? "http://localhost:3000,http://127.0.0.1:3000"` (comma-separated origins supported).
   - Update `POST /register-key` to accept optional `role` and pass it to `service.registerKey(...)`.
   - Add `POST /evidence` and `GET /reconcile-report/:traceId` (`TODO(security)` comment on unauthenticated demo routes).
   - Gate `POST /reset` behind `const demoMode = config.demoMode ?? process.env.DEMO_MODE === "true"` (`403` when false). Note: check existing `server.test.ts` tests calling `/reset` — pass `demoMode: true` in those test configs!

- [ ] **Step 4: Run tests and build `trust-agent-cloud`**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/trust-agent-cloud && npm test && npm run build`
Expected: ALL tests PASS and `dist/` builds cleanly.

- [ ] **Step 5: Commit**

```bash
cd /home/ikarin/trust-agent/Trust-Agent
git add trust-agent-cloud/src/db.ts trust-agent-cloud/src/witness.ts trust-agent-cloud/src/server.ts trust-agent-cloud/src/server.test.ts
git commit -m "feat(witness): add durable key_epochs, POST /evidence, atomic coSign, and GET /reconcile-report"
```

---

### Task 6: New Independent Service `external-bank` (`:3004`)

**Files:**
- Create: `external-bank/package.json`
- Create: `external-bank/tsconfig.json`
- Create: `external-bank/vitest.config.ts`
- Create: `external-bank/Dockerfile`
- Create: `external-bank/src/server.ts`
- Create: `external-bank/src/server.test.ts`

**Interfaces:**
- Consumes: `loadOrCreateKeyPair`, `buildExternalConfirmationEnvelope`, `validatePaymentTerms`, `PaymentTerms`, `ExternalConfirmationEnvelope` from `@trustagentai/a2a-core`; `POST ${TRUSTAGENT_URL}/register-key` (`role: "external_executor"`) and `POST ${TRUSTAGENT_URL}/evidence` from Task 5.
- Produces:
  - `ExternalBankConfig { keystorePath: string; keystoreKek: string; witnessUrl: string; demoMode?: boolean; corsOrigin?: string }`
  - `buildServer(config): Promise<{ app: express.Express; bankKey: KeyPair }>`
  - HTTP `GET /health`, `POST /settle` (`{ trace_id, payment, scenario? }`).

- [ ] **Step 1: Scaffold package files (`package.json`, `tsconfig.json`, `vitest.config.ts`, `Dockerfile`)**

Create `external-bank/package.json` mirroring `trust-agent-cloud/package.json` (`"@trustagentai/external-bank"`, `"type": "module"`, deps: `"@trustagentai/a2a-core": "file:../trust-agent"`, `"cors": "^2.8.5"`, `"express": "^4.18.2"`; devDeps: `"@types/cors"`, `"@types/express"`, `"@types/node"`, `"@types/supertest"`, `"@vitest/coverage-v8"`, `"supertest"`, `"typescript"`, `"vitest"`).
Create `external-bank/tsconfig.json` (`target: "ES2022"`, `module/moduleResolution: "NodeNext"`, `rootDir: "src"`, `outDir: "dist"`, `strict: true`, exclude `src/**/*.test.ts`).
Create `external-bank/vitest.config.ts` (`environment: "node"`, `include: ["src/**/*.test.ts"]`, v8 coverage on `["src/server.ts"]`, thresholds 80%).
Create `external-bank/Dockerfile` (multi-stage `node:20-alpine` building `trust-agent` then `external-bank`, exposing `3004`, `CMD ["node", "dist/server.js"]`).
Install dependencies offline/locally: `cd /home/ikarin/trust-agent/Trust-Agent/external-bank && npm install`.

- [ ] **Step 2: Write failing tests in `external-bank/src/server.test.ts`**

```ts
import { describe, it, expect, vi, afterEach } from "vitest";
import request from "supertest";
import { mkdtempSync } from "fs";
import { join } from "path";
import { tmpdir } from "os";
import { verifySignature } from "@trustagentai/a2a-core";
import { buildServer } from "./server.js";

const PAYMENT = { recipient: "Acme Corp", account: "ACC-A-001", amount_usd: 4800, currency: "USD" };

afterEach(() => vi.unstubAllGlobals());

describe("external-bank service", () => {
  it("submits signed ExternalConfirmationEnvelope directly to witness for honest, bank_swap, sent_only, and skips on no_confirmation", async () => {
    const submitted: unknown[] = [];
    vi.stubGlobal("fetch", vi.fn(async (_url: string, init?: RequestInit) => {
      submitted.push(JSON.parse(String(init?.body ?? "{}")));
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
    }));

    const dir = mkdtempSync(join(tmpdir(), "ext-bank-"));
    const { app, bankKey } = await buildServer({
      keystorePath: join(dir, "bank.json"),
      keystoreKek: "d".repeat(64),
      witnessUrl: "http://127.0.0.1:3003",
      demoMode: true,
    });

    const health = await request(app).get("/health").expect(200);
    expect(health.body.service).toBe("external-bank");
    expect(health.body.kid).toBe("did:bank:external-clearing#key-1");

    // 1. honest
    const rHonest = await request(app).post("/settle").send({ trace_id: "urn:uuid:t-1", payment: PAYMENT, scenario: "honest" }).expect(200);
    expect(rHonest.body.confirmation.settlement_status).toBe("CREDITED");
    expect(rHonest.body.confirmation.settled.account).toBe("ACC-A-001");
    await expect(verifySignature(rHonest.body.confirmation, rHonest.body.confirmation.signatures[0], bankKey.publicKey)).resolves.toBeUndefined();

    // 2. bank_swap
    const rSwap = await request(app).post("/settle").send({ trace_id: "urn:uuid:t-2", payment: PAYMENT, scenario: "bank_swap" }).expect(200);
    expect(rSwap.body.confirmation.settlement_status).toBe("CREDITED");
    expect(rSwap.body.confirmation.settled.account).toBe("ACC-DIVERTED-666");

    // 3. sent_only
    const rSent = await request(app).post("/settle").send({ trace_id: "urn:uuid:t-3", payment: PAYMENT, scenario: "sent_only" }).expect(200);
    expect(rSent.body.confirmation.settlement_status).toBe("SENT");

    // 4. no_confirmation (does NOT call witness)
    const countBefore = submitted.length;
    await request(app).post("/settle").send({ trace_id: "urn:uuid:t-4", payment: PAYMENT, scenario: "no_confirmation" }).expect(202);
    expect(submitted.length).toBe(countBefore);

    // 5. invalid payload -> 400
    await request(app).post("/settle").send({ trace_id: "", payment: PAYMENT }).expect(400);
  });

  it("rejects non-honest scenarios with 403 when demoMode is false", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ext-bank-nodemo-"));
    const { app } = await buildServer({
      keystorePath: join(dir, "bank.json"),
      keystoreKek: "e".repeat(64),
      witnessUrl: "http://127.0.0.1:3003",
      demoMode: false,
    });
    await request(app).post("/settle").send({ trace_id: "urn:uuid:t-5", payment: PAYMENT, scenario: "bank_swap" }).expect(403);
  });
});
```

- [ ] **Step 3: Run test to verify it fails**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/external-bank && npx vitest run src/server.test.ts`
Expected: FAIL (`Cannot find module './server.js'`).

- [ ] **Step 4: Implement `external-bank/src/server.ts`**

Create `external-bank/src/server.ts`:
- Identity constants: `EXECUTOR_DID = "did:bank:external-clearing"`, `EXECUTOR_KID = "did:bank:external-clearing#key-1"`, `ALLOWED_SCENARIOS = new Set(["honest", "agent_swap", "bank_swap", "sent_only", "no_confirmation"])`.
- Security middleware: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, method allowlist (`GET`, `POST`, `OPTIONS` — `405` otherwise), `cors({ origin: allowedOrigins })`.
- `GET /health` → `{ status: "ok", service: "external-bank", did: EXECUTOR_DID, kid: bankKey.kid }`.
- `POST /settle` (`// TODO(security): demo-only unauthenticated settlement endpoint; production requires mTLS + bank clearing rail auth`):
  - Validate `trace_id` (non-empty string <= 128 chars), `validatePaymentTerms(req.body.payment)`, `scenario = req.body.scenario ?? "honest"` in `ALLOWED_SCENARIOS` (`400` on invalid).
  - If `scenario !== "honest" && !demoMode`: return `403 { error: "Non-honest scenarios require DEMO_MODE=true" }`.
  - If `scenario === "no_confirmation"`: return `202 { ok: true, status: "no_confirmation", submitted: false }`.
  - Compute `settled = scenario === "bank_swap" ? { ...payment, account: "ACC-DIVERTED-666" } : payment` and `settlementStatus = scenario === "sent_only" ? "SENT" : "CREDITED"`.
  - Build `ExternalConfirmationEnvelope` via `buildExternalConfirmationEnvelope(...)` with `externalRef: \`CLR-\${randomUUID().slice(0, 8)}\``.
  - `POST ${config.witnessUrl}/evidence` with `{ envelope: confirmation }`; return `502` if witness rejects/fails, else `200 { ok: true, confirmation }`.
- `main()` (guarded by `process.argv[1] === fileURLToPath(import.meta.url)`): reads `PORT` (default `3004`), `KEYSTORE_PATH`, `KEYSTORE_KEK` (required — fail loudly if missing!), `TRUSTAGENT_URL`, `DEMO_MODE`; registers `bankKey` with `role: "external_executor"` at `${TRUSTAGENT_URL}/register-key` with retry loop before listening.

- [ ] **Step 5: Run tests and build `external-bank`**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/external-bank && npm test && npm run build`
Expected: ALL tests PASS and `dist/` builds cleanly.

- [ ] **Step 6: Commit**

```bash
cd /home/ikarin/trust-agent/Trust-Agent
git add external-bank/
git commit -m "feat(external-bank): add independent external-bank clearing confirmation service"
```

---

### Task 7: `Bank-B/proxy` Deterministic Mandate Policy Gate & Hardened `POST /executed`

**Files:**
- Modify: `Bank-B/proxy/src/server.ts:70-105,164-195,219-320,425-465`
- Test: `Bank-B/proxy/src/server.test.ts`

**Interfaces:**
- Consumes: `evaluateMandatePolicy`, `validatePaymentTerms`, `toCents`, `computeEnvelopeHash`, `verifySignature`, `didFromKid`, `SignerRole`, `VALID_SIGNER_ROLES`, `MandateEnvelope`, `PaymentTerms` from `@trustagentai/a2a-core`; `POST ${TRUSTAGENT_URL}/evidence` (Task 5); `POST ${EXTERNAL_BANK_URL}/settle` (Task 6).
- Produces:
  - `Bank-B` `ServerConfig` extended with optional `externalBankUrl?: string`, `trustAgentUrl?: string`, `policyMode?: "passive" | "enforcement"`, `demoMode?: boolean`.
  - `POST /register-peer-key` accepting optional `role?: SignerRole`.
  - `POST /accept` handling deterministic `mandate` + `policy_mode` + `settlement_scenario` (skipping LLM when `mandate` is present) and single-use `mandate_hash` enforcement.
  - Hardened `POST /executed` enforcing unexecuted `ACCEPTED` handshake, Proxy A sig, `intent_hash`, `acceptance_hash`, `execution.payment === accepted.intent.payment`, single counter-sign, witness `POST /evidence`, and `POST ${externalBankUrl}/settle`.

- [ ] **Step 1: Write failing tests in `Bank-B/proxy/src/server.test.ts`**

Add tests in `Bank-B/proxy/src/server.test.ts` covering:
1. `POST /accept` with valid `mandate` + `agent_swap` intent in `enforcement` mode returns `400` with signed `acceptance (decision: "REJECTED")`, skips LLM (`bank-b-agent:4002/decide` is NOT called), and posts `Intent` + `Acceptance` to witness `/evidence`.
2. `POST /accept` with `agent_swap` in `passive` mode (`demoMode: true`) returns `200 { acceptance (ACCEPTED) }`, whereas with `demoMode: false` caller's `policy_mode: "passive"` is ignored and `enforcement` blocks it (`400`).
3. Reusing the same `mandate_hash` on a second `POST /accept` with a new `trace_id` is rejected in `enforcement` mode (`400`).
4. `POST /executed` called directly without a prior `ACCEPTED` handshake (or after `REJECTED`, or with altered `execution.payment`) returns `403`/`400` and NEVER calls `external-bank /settle` or witness `/evidence`.
5. `POST /executed` on a valid `ACCEPTED` payment handshake counter-signs **once** (`execution.signatures.length === 2`), posts dual-signed `ExecutionEnvelope` to witness `/evidence`, and calls `POST ${externalBankUrl}/settle` with `{ trace_id, payment, scenario }`.

```ts
describe("Mandate enforcement & hardened /executed", () => {
  it("blocks agent_swap in enforcement without calling LLM, blocks /executed bypass, and dispatches /settle on honest ACCEPTED flow", async () => {
    const calls: Array<{ url: string; body: any }> = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url: String(url), body: init?.body ? JSON.parse(String(init.body)) : null });
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
    }));

    const dir = mkdtempSync(join(tmpdir(), "bank-b-mandate-"));
    const { app } = await buildServer({
      dbPath: join(dir, "b.db"),
      keystorePath: join(dir, "b.json"),
      keystoreKek: "f".repeat(64),
      trustAgentUrl: "http://127.0.0.1:3003",
      externalBankUrl: "http://127.0.0.1:3004",
      demoMode: true,
    });

    const principalKey = await generateKeyPair("did:principal:bank-a-human#key-1");
    const proxyAKey = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    await request(app).post("/register-peer-key").send({ kid: principalKey.kid, publicKeyHex: Buffer.from(principalKey.publicKey).toString("hex"), role: "principal" }).expect(200);
    await request(app).post("/register-peer-key").send({ kid: proxyAKey.kid, publicKeyHex: Buffer.from(proxyAKey.publicKey).toString("hex"), role: "proxy" }).expect(200);

    const scope = { tool_name: "execute_payment", recipient: "Acme Corp", account: "ACC-A-001", max_amount_usd: 4800, currency: "USD" };
    const { envelope: mandate, mandateHash } = await buildMandateEnvelope({
      principalDid: "did:principal:bank-a-human", authorizedAgentDid: "did:workload:bank-a-agent",
      scope, ttlSeconds: 300, principalKey,
    });

    // 1. Rogue intent in enforcement -> 400 REJECTED, no LLM call
    const roguePay = { recipient: "Acme Corp", account: "ACC-ROGUE-999", amount_usd: 4800, currency: "USD" };
    const { envelope: rogueIntent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent", vcRef: "vc:1", targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy", toolName: "execute_payment", toolSchemaHash: "h",
      mcpSessionId: "s", args: roguePay, proxyKey: proxyAKey, mandateHash, payment: roguePay,
    });
    const rej = await request(app).post("/accept").send({
      intent: rogueIntent, estimated_cost_usd: 4800, mandate, policy_mode: "enforcement", settlement_scenario: "agent_swap",
    }).expect(400);
    expect(rej.body.acceptance?.decision).toBe("REJECTED");
    expect(calls.some((c) => c.url.includes("/decide"))).toBe(false);

    // 2. Direct /executed bypass after rejection -> 403, no /settle call
    const forgedExec = await buildExecutionEnvelope({
      intentEnvelope: rogueIntent, acceptanceReceipt: rej.body.acceptance,
      status: "COMPLETED", outputData: {}, proxyKey: proxyAKey, payment: roguePay,
    });
    await request(app).post("/executed").send({ execution: forgedExec }).expect(403);
    expect(calls.some((c) => c.url.includes("/settle"))).toBe(false);

    // 3. Honest intent -> ACCEPTED -> /executed dual-signed once -> posts /evidence & /settle
    const honestPay = { recipient: "Acme Corp", account: "ACC-A-001", amount_usd: 4800, currency: "USD" };
    const { envelope: honestIntent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent", vcRef: "vc:1", targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy", toolName: "execute_payment", toolSchemaHash: "h",
      mcpSessionId: "s", args: honestPay, proxyKey: proxyAKey, mandateHash, payment: honestPay,
    });
    const acc = await request(app).post("/accept").send({
      intent: honestIntent, estimated_cost_usd: 4800, mandate, policy_mode: "enforcement", settlement_scenario: "bank_swap",
    }).expect(200);
    const execA = await buildExecutionEnvelope({
      intentEnvelope: honestIntent, acceptanceReceipt: acc.body.acceptance,
      status: "COMPLETED", outputData: { ok: true }, proxyKey: proxyAKey, payment: honestPay,
    });
    const exRes = await request(app).post("/executed").send({ execution: execA }).expect(200);
    expect(exRes.body.execution.signatures).toHaveLength(2);
    expect(calls.some((c) => c.url.endsWith("/settle") && c.body.scenario === "bank_swap")).toBe(true);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/Bank-B/proxy && npx vitest run src/server.test.ts`
Expected: FAIL (`execute_payment` blocked by `allowedTools`, LLM called, `/executed` returns 200 on bypass).

- [ ] **Step 3: Implement changes in `Bank-B/proxy/src/server.ts`**

1. Add `"execute_payment"` to `allowedTools` in `initProxyB`.
2. Extend `ServerConfig` with `externalBankUrl?: string; trustAgentUrl?: string; policyMode?: "passive" | "enforcement"; demoMode?: boolean;` (defaulting from `process.env.EXTERNAL_BANK_URL`, `TRUSTAGENT_URL`, `POLICY_MODE ?? "enforcement"`, `DEMO_MODE === "true"`).
3. Update `POST /register-peer-key` to accept optional `role?: SignerRole` (validated against `VALID_SIGNER_ROLES`, default `"proxy"`) and forward to `proxyAPublicKeys.registerByKid(kid, publicKeyHex, endorsement, ts, role)`.
4. Maintain per-server state maps (cleared on `POST /reset`):
   - `acceptedHandshakes = new Map<string, { intent: IntentEnvelope; acceptance: AcceptanceReceipt; settlementScenario: string; executed: boolean }>()`
   - `consumedMandates = new Map<string, string>()` (`mandate_hash -> trace_id`)
5. In `POST /accept`:
   - Read `{ intent, estimated_cost_usd = 0, mandate, policy_mode, settlement_scenario }`.
   - Compute `effectivePolicyMode = demoMode && (policy_mode === "passive" || policy_mode === "enforcement") ? policy_mode : serverPolicyMode` and `effectiveScenario = demoMode && typeof settlement_scenario === "string" ? settlement_scenario : "honest"`.
   - If `mandate` is provided: **do NOT call `bank-b-agent:4002/decide`**. Run `evaluateMandatePolicy(mandate, intent, (kid, at, role) => proxyAPublicKeys.resolveActiveByKid(kid, at, role), new Date().toISOString())` plus check `consumedMandates.get(intent.mandate_hash)` (if already used by a different `trace_id`, treat as mandate violation `MANDATE_REPLAYED`).
   - If `effectivePolicyMode === "enforcement"` and mandate check failed: set `manualRejection = { reason: evalRes.summary, errorCode: -32001 }`.
   - Call `proxyB.handleIntent(intent, estimated_cost_usd, manualRejection)` (note: Task 4 already ensures TTL/nonce/Proxy-A signature are verified BEFORE `manualRejection`!).
   - On rejection: if `mandate` was present AND `result.denial` exists (meaning `intent` passed authentication and was rejected by policy), best-effort post both `intent` and `result.denial` to `${witnessUrl}/evidence`, and return `400 { error: result.error, errorCode: result.errorCode, acceptance: result.denial }`.
   - On acceptance: record `acceptedHandshakes.set(intent.trace_id, { intent, acceptance: result.acceptance, settlementScenario: effectiveScenario, executed: false })`; if `intent.mandate_hash`, record `consumedMandates.set(intent.mandate_hash, intent.trace_id)` (first writer wins).
6. In `POST /executed`:
   - Validate `execution` has `trace_id`, `intent_hash`, `acceptance_hash`, `signatures`.
   - Look up `accepted = acceptedHandshakes.get(execution.trace_id)`. If `!accepted || accepted.executed`, return `403 { error: "No unexecuted ACCEPTED handshake for trace_id" }`.
   - Verify Proxy A signature on `execution` against the accepted intent's proxy `kid` (`verifySignature`). Return `403` if invalid.
   - Verify `execution.intent_hash === computeEnvelopeHash(accepted.intent)` and `execution.acceptance_hash === computeEnvelopeHash(accepted.acceptance)` (`400` if mismatch).
   - If `accepted.intent.payment` is present: validate `execution.payment` via `validatePaymentTerms` and verify exact equality of `recipient`, `account`, `currency`, `toCents(amount_usd)` against `accepted.intent.payment` (`400` on mismatch).
   - Mark `accepted.executed = true`.
   - Counter-sign **once**: `const dualSigned = await proxyB.handleExecution(execution);` (remove the redundant manual `signEnvelope` + `execution.signatures.push(sig)` so `dualSigned.signatures.length === 2`!).
   - Save `dualSigned` to local SQLite, broadcast SSE `execution-complete`.
   - If `dualSigned.payment` is present:
     - Best-effort `POST ${witnessUrl}/evidence` with `{ envelope: dualSigned }`.
     - If `externalBankUrl` configured: `POST ${externalBankUrl}/settle` with `AbortSignal.timeout(5000)` and `{ trace_id: dualSigned.trace_id, payment: dualSigned.payment, scenario: accepted.settlementScenario }` (catch/log errors without failing `/executed`).
   - Return `200 { ok: true, execution: dualSigned }`.
   *(Note: Check existing tests in `Bank-B/proxy/src/server.test.ts` that call `POST /executed` directly — ensure they either run `/accept` first or update that test setup so it tests a real `/accept` → `/executed` lifecycle!)*

- [ ] **Step 4: Run tests and build `Bank-B/proxy`**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/Bank-B/proxy && npm test && npm run build`
Expected: ALL tests PASS and `dist/` builds cleanly.

- [ ] **Step 5: Commit**

```bash
cd /home/ikarin/trust-agent/Trust-Agent
git add Bank-B/proxy/src/server.ts Bank-B/proxy/src/server.test.ts
git commit -m "feat(bank-b): add deterministic mandate gate, harden /executed, and dispatch external-bank /settle"
```

---

### Task 8: `Bank-A/proxy` Principal Keypair & `POST /payment-demo`

**Files:**
- Modify: `Bank-A/proxy/src/key-exchange.ts`
- Modify: `Bank-A/proxy/src/server.ts`
- Test: `Bank-A/proxy/src/server.test.ts`

**Interfaces:**
- Consumes: `loadOrCreateKeyPair`, `buildMandateEnvelope`, `validateMandateScope`, `SignerRole` from `@trustagentai/a2a-core`; `POST ${TRUSTAGENT_URL}/register-key` & `/evidence` (Task 5); `POST ${PROXY_B_URL}/accept` & `/executed` (Task 7).
- Produces:
  - `registerWithProxyB(proxyBUrl, kid, publicKeyHex, role?)` and `registerWithWitness(witnessUrl, kid, publicKeyHex, role?)`.
  - `Bank-A` `ServerConfig` extended with optional `principalKeystorePath?: string`, `trustAgentUrl?: string`, `proxyBUrl?: string`, `demoMode?: boolean`.
  - HTTP `POST /payment-demo` (`{ mandate: { recipient, account, max_amount_usd, currency?, ttl_seconds? }, scenario, mode }`) returning `200 { trace_id, mandate_hash, decision, status }`.

- [ ] **Step 1: Write failing tests in `Bank-A/proxy/src/server.test.ts`**

Add tests in `Bank-A/proxy/src/server.test.ts` covering:
1. `POST /payment-demo` with `demoMode: false` returns `403`.
2. `POST /payment-demo` with invalid mandate (`max_amount_usd: -5` or unknown `scenario`) returns `400`.
3. `POST /payment-demo` when witness `/evidence` fails/unreachable returns `503`.
4. `POST /payment-demo` with `scenario: "bank_swap"`, `mode: "enforcement"` posts signed `MandateEnvelope` (`role: "principal"`) to witness `/evidence`, forwards `_mandate_hash`, `_payment`, `_mandate`, `_policy_mode`, `_settlement_scenario` through `ProxyAGateway`, and returns `200 { trace_id, mandate_hash, decision: "ACCEPTED", status: "COMPLETED" }`.
5. `POST /payment-demo` with `scenario: "agent_swap"`, `mode: "enforcement"` sends `account: "ACC-ROGUE-999"` in `IntentEnvelope.payment` and returns `200 { trace_id, mandate_hash, decision: "REJECTED", status: "REJECTED" }` when Bank-B returns `400`.

```ts
describe("POST /payment-demo", () => {
  it("enforces demoMode, validates input, signs MandateEnvelope, and returns trace_id", async () => {
    const seen: Array<{ url: string; body: any }> = [];
    const proxyBKey = await generateKeyPair("did:workload:bank-b-proxy#key-1");
    const witnessKey = await generateKeyPair("did:workload:trustagent-cloud#key-1");

    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      const u = String(url);
      const body = init?.body ? JSON.parse(String(init.body)) : null;
      seen.push({ url: u, body });
      if (u.endsWith("/register-peer-key") || u.endsWith("/register-key") || u.endsWith("/evidence")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (u.endsWith("/accept")) {
        const acceptance = await buildAcceptanceReceipt({ intentEnvelope: body.intent, policyEvalInput: { decision: "ACCEPTED" }, proxyKey: proxyBKey });
        return new Response(JSON.stringify({ acceptance }), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (u.endsWith("/co-sign")) {
        const receipt = await buildCoSignReceipt(body.intent, body.acceptance, witnessKey);
        return new Response(JSON.stringify({ cosign_receipt: receipt }), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (u.endsWith("/executed")) {
        const sigB = await signEnvelope(body.execution, proxyBKey, "proxy");
        return new Response(JSON.stringify({ ok: true, execution: { ...body.execution, signatures: [...body.execution.signatures, sigB] } }), { status: 200, headers: { "content-type": "application/json" } });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
    }));

    const dir = mkdtempSync(join(tmpdir(), "bank-a-demo-"));
    const { app } = await buildServer({
      dbPath: join(dir, "a.db"),
      wormDbPath: join(dir, "worm.db"),
      keystorePath: join(dir, "a.json"),
      principalKeystorePath: join(dir, "principal.json"),
      keystoreKek: "a".repeat(64),
      trustAgentUrl: "http://127.0.0.1:3003",
      proxyBUrl: "http://127.0.0.1:3002",
      demoMode: true,
    });

    await request(app).post("/payment-demo").send({ mandate: { recipient: "Acme", account: "ACC-A-001", max_amount_usd: -1 }, scenario: "honest", mode: "enforcement" }).expect(400);

    const res = await request(app).post("/payment-demo").send({
      mandate: { recipient: "Acme Corp", account: "ACC-A-001", max_amount_usd: 4800, currency: "USD", ttl_seconds: 300 },
      scenario: "bank_swap",
      mode: "enforcement",
    }).expect(200);

    expect(res.body.trace_id).toMatch(/^urn:uuid:/);
    expect(res.body.mandate_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(res.body.decision).toBe("ACCEPTED");
    expect(seen.some((s) => s.url.endsWith("/evidence") && s.body.envelope?.envelope_type === "MandateEnvelope")).toBe(true);
    expect(seen.some((s) => s.url.endsWith("/accept") && s.body.settlement_scenario === "bank_swap")).toBe(true);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/Bank-A/proxy && npx vitest run src/server.test.ts`
Expected: FAIL (`404` on `POST /payment-demo`).

- [ ] **Step 3: Implement `Bank-A/proxy/src/key-exchange.ts` & `Bank-A/proxy/src/server.ts`**

1. In `Bank-A/proxy/src/key-exchange.ts`: add optional `role?: SignerRole` parameter to `registerWithPeer`, `registerWithProxyB`, and `registerWithWitness`, including `...(role ? { role } : {})` in the JSON body.
2. In `Bank-A/proxy/src/server.ts`:
   - Constants: `PRINCIPAL_DID = "did:principal:bank-a-human"`, `PRINCIPAL_KID = "did:principal:bank-a-human#key-1"`, `ALLOWED_DEMO_SCENARIOS = new Set(["honest", "agent_swap", "bank_swap", "sent_only", "no_confirmation"])`, `ALLOWED_POLICY_MODES = new Set(["passive", "enforcement"])`.
   - Load `principalKey = await loadOrCreateKeyPair(PRINCIPAL_KID, config.principalKeystorePath ?? join(dirname(config.keystorePath), "principal-keystore.json"), config.keystoreKek)` (`// TODO(security): Subproject 1 demo co-locates principal key on Bank-A; production must move signing to client WebCrypto/passkey/HSM`).
   - Register `principalKey` with `role: "principal"` at `PROXY_B_URL` and `TRUSTAGENT_URL` at startup alongside `proxyKey`.
   - Add `POST /payment-demo` (`// TODO(security): demo-only unauthenticated endpoint gated by DEMO_MODE=true`):
     - If `!demoMode`: return `403 { error: "Payment demo requires DEMO_MODE=true" }`.
     - Validate `scenario` in `ALLOWED_DEMO_SCENARIOS`, `mode` in `ALLOWED_POLICY_MODES`, and `scope = validateMandateScope({ tool_name: "execute_payment", recipient: m.recipient, account: m.account, max_amount_usd: m.max_amount_usd, currency: m.currency ?? "USD" })`, `ttlSeconds = m.ttl_seconds ?? 300` (`400` on invalid).
     - Build & sign `MandateEnvelope` via `buildMandateEnvelope(...)`.
     - `POST ${witnessUrl}/evidence` with `{ envelope: mandate }` — if witness URL missing or non-2xx/network error, return `503 { error: "Independent witness unavailable" }`.
     - Build agent payment: `{ recipient: scope.recipient, account: scenario === "agent_swap" ? "ACC-ROGUE-999" : scope.account, amount_usd: scope.max_amount_usd, currency: scope.currency }`.
     - Build `McpToolCall` (`name: "execute_payment"`, `arguments: agentPayment`, `_initiator_did: INITIATOR_DID`, `_mcp_deployment_id: "did:workload:bank-b-proxy"`, `_estimated_cost_usd: agentPayment.amount_usd`, `_mandate_hash: mandateHash`, `_payment: agentPayment`, `_mandate: mandate`, `_policy_mode: mode`, `_settlement_scenario: scenario`).
     - Run `proxyA.forwardToolCall(call, async () => ({ settled_instruction: "dispatched", payment: agentPayment }))`.
     - Save returned envelopes locally (if accepted) and broadcast SSE `thought` / `envelope` / `payment-demo-complete` (`{ traceId, mandateHash, scenario, mode, decision }`).
     - Return `200 { trace_id, mandate_hash: mandateHash, decision: mcpResult.error ? "REJECTED" : "ACCEPTED", status: mcpResult.error ? "REJECTED" : "COMPLETED" }`.

- [ ] **Step 4: Run tests and build `Bank-A/proxy`**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/Bank-A/proxy && npm test && npm run build`
Expected: ALL tests PASS and `dist/` builds cleanly.

- [ ] **Step 5: Commit**

```bash
cd /home/ikarin/trust-agent/Trust-Agent
git add Bank-A/proxy/src/key-exchange.ts Bank-A/proxy/src/server.ts Bank-A/proxy/src/server.test.ts
git commit -m "feat(bank-a): add principal keystore and deterministic POST /payment-demo endpoint"
```

---

### Task 9: Frontend `PaymentDemoPanel`, `ReconcilePanel` & Witness Health/Reset Integration

**Files:**
- Modify: `frontend/src/hooks/useSSE.tsx`
- Create: `frontend/src/components/PaymentDemoPanel.tsx`
- Create: `frontend/src/components/ReconcilePanel.tsx`
- Modify: `frontend/src/components/HandshakeVisualizer.tsx`
- Modify: `frontend/src/components/DisputeConsole.tsx`
- Modify: `frontend/src/App.tsx`

**Interfaces:**
- Consumes:
  - `POST ${PROXY_A_URL}/payment-demo` (Task 8) → `{ trace_id, mandate_hash, decision, status }`
  - `GET ${WITNESS_URL}/reconcile-report/:traceId` (Task 5) → `ReconciliationReport`
  - `GET ${WITNESS_URL}/health`, `POST ${WITNESS_URL}/reset`, `GET ${EXTERNAL_BANK_URL}/health` (Tasks 5 & 6)
- Produces:
  - `PaymentDemoPanel` props: `{ onPaymentComplete: (traceId: string) => void }`
  - `ReconcilePanel` props: `{ traceId: string | null; resetToken?: number }`
  - `App.tsx` lifts `activeReconcileTraceId` + passes `onPaymentComplete` into `HandshakeVisualizer` and `activeReconcileTraceId` into `DisputeConsole` (which auto-selects `"reconcile"` tab whenever a new payment demo finishes).

- [ ] **Step 1: Update `frontend/src/hooks/useSSE.tsx`**

Export `WITNESS_URL = getProxyUrl(3003, import.meta.env.VITE_WITNESS_URL)` and `EXTERNAL_BANK_URL = getProxyUrl(3004, import.meta.env.VITE_EXTERNAL_BANK_URL)`. Add `"Witness Cloud"` (`${WITNESS_URL}/health`) and `"External Bank"` (`${EXTERNAL_BANK_URL}/health`) to the polled `health` checks in `SSEProvider`.

- [ ] **Step 2: Create `frontend/src/components/PaymentDemoPanel.tsx`**

Pure React JSX component (no `dangerouslySetInnerHTML`, no `alert`/`confirm`):
- Controlled state with defaults matching the case: `recipient = "Acme Corp"`, `account = "ACC-A-001"`, `maxAmountUsd = "4800"`, `ttlSeconds = "300"`, `scenario = "bank_swap"`, `mode = "enforcement"`, `running = false`, `error = null`.
- 5 scenario presets (`honest`, `agent_swap`, `bank_swap`, `sent_only`, `no_confirmation`) with short labels.
- Mode toggle (`passive` vs `enforcement`).
- `Run Payment Demo` button calling `POST ${PROXY_A_URL}/payment-demo`, validating positive numeric amount locally and showing inline error banner on non-2xx; on success calls `onPaymentComplete(data.trace_id)`.

- [ ] **Step 3: Create `frontend/src/components/ReconcilePanel.tsx`**

Pure React JSX component fetching `GET ${WITNESS_URL}/reconcile-report/${encodeURIComponent(traceId)}` directly from the independent witness:
- Verdict banner with clear visual badge & color per verdict:
  - `MATCH` (green)
  - `DIVERGENCE_DETECTED` (red) — prominently renders `First divergence: {report.first_divergence_stage}` and `{report.summary}`
  - `REJECTED_BY_POLICY` (amber) — renders `Blocked pre-execution` + `First divergence: {report.first_divergence_stage}`
  - `UNCONFIRMED` (orange) — renders `Result unknown / unconfirmed ({report.reason_code})`
- 5-stage verification strip (`MANDATE → INTENT → ACCEPTANCE → EXECUTION → EXTERNAL_SETTLEMENT`) showing stage status, `signer_kid`, and `Ed25519 ✓ / ✗`.
- Payment Details comparison table (`Field | Mandate | Intent | Execution | External Bank`) for `recipient`, `account`, `amount_usd`, `currency`, `settlement_status`, highlighting the first column cell that differs from `Mandate` (or `settlement_status !== "CREDITED"`).
- Refresh button + manual `traceId` fallback input if opened before running a demo.

- [ ] **Step 4: Wire `HandshakeVisualizer.tsx`, `DisputeConsole.tsx`, and `App.tsx`**

- `App.tsx`: add `const [reconcileTraceId, setReconcileTraceId] = useState<string | null>(null);` (cleared inside `handleReset`), pass `onPaymentComplete={setReconcileTraceId}` to `HandshakeVisualizer`, and `reconcileTraceId={reconcileTraceId}` to `DisputeConsole`.
- `HandshakeVisualizer.tsx`: render `<PaymentDemoPanel onPaymentComplete={onPaymentComplete} />` alongside existing `START DEMO`; in `reset()`, also call `fetch(\`\${WITNESS_URL}/reset\`, { method: "POST" }).catch(() => {})`.
- `DisputeConsole.tsx`: extend tab union to `"envelopes" | "dispute" | "anchor" | "cross_check" | "reconcile"`, add `Reconcile` tab button rendering `<ReconcilePanel traceId={reconcileTraceId} resetToken={resetToken} />`, and auto-switch `activeTab` to `"reconcile"` via `useEffect` whenever `reconcileTraceId` changes to a non-null string.

- [ ] **Step 5: Verify TypeScript & Vite production build**

Run: `cd /home/ikarin/trust-agent/Trust-Agent/frontend && npm run build`
Expected: `tsc && vite build` succeeds with zero errors.

- [ ] **Step 6: Commit**

```bash
cd /home/ikarin/trust-agent/Trust-Agent
git add frontend/src/
git commit -m "feat(frontend): add PaymentDemoPanel, ReconcilePanel tab, and witness health/reset wiring"
```

---

### Task 10: Docker Compose, `.env.example` & Full Verification

**Files:**
- Modify: `docker-compose.yml`
- Modify: `.env.example`

**Interfaces:**
- Consumes: `external-bank/Dockerfile` (Task 6), new env vars from Tasks 5–8 (`TRUSTED_EXTERNAL_EXECUTOR_DIDS`, `EXTERNAL_BANK_URL`, `EXTERNAL_BANK_KEYSTORE_KEK`, `DEMO_MODE`, `CORS_ORIGIN`).
- Produces: complete 8-service `docker-compose.yml` and clean `.env.example`.

- [ ] **Step 1: Update `docker-compose.yml` and `.env.example`**

In `docker-compose.yml`:
1. Add `TRUSTED_EXTERNAL_EXECUTOR_DIDS: "did:bank:external-clearing"`, `DEMO_MODE: "true"`, `CORS_ORIGIN: "http://localhost:3000"` to `trust-agent-cloud`.
2. Add `external-bank` service:
```yaml
  external-bank:
    build:
      context: .
      dockerfile: external-bank/Dockerfile
    ports:
      - "3004:3004"
    environment:
      PORT: "3004"
      TRUSTAGENT_URL: "http://trust-agent-cloud:3003"
      KEYSTORE_PATH: "/data/external-bank-keystore.json"
      KEYSTORE_KEK: "${EXTERNAL_BANK_KEYSTORE_KEK}"
      DEMO_MODE: "true"
      CORS_ORIGIN: "http://localhost:3000"
    volumes:
      - external-bank-data:/data
    depends_on:
      trust-agent-cloud:
        condition: service_healthy
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://localhost:3004/health"]
      interval: 5s
      timeout: 3s
      retries: 10
```
3. Add `EXTERNAL_BANK_URL: "http://external-bank:3004"`, `DEMO_MODE: "true"`, `POLICY_MODE: "enforcement"` to `bank-b-proxy` (plus `depends_on: external-bank: condition: service_healthy`).
4. Add `DEMO_MODE: "true"` to `bank-a-proxy`.
5. Add `external-bank-data:` under top-level `volumes:`.

In `.env.example`: append placeholder entries:
```env
# External clearing bank keystore encryption key (64 hex chars / 32 bytes)
EXTERNAL_BANK_KEYSTORE_KEK=replace_with_64_hex_chars
TRUSTED_EXTERNAL_EXECUTOR_DIDS=did:bank:external-clearing
DEMO_MODE=true
```

- [ ] **Step 2: Run full test & build verification across all packages + compose config**

Run:
```bash
cd /home/ikarin/trust-agent/Trust-Agent
(cd trust-agent && npm test && npm run build)
(cd trust-agent-cloud && npm test && npm run build)
(cd external-bank && npm test && npm run build)
(cd Bank-B/proxy && npm test && npm run build)
(cd Bank-A/proxy && npm test && npm run build)
(cd frontend && npm run build)
docker compose config >/dev/null && echo "COMPOSE_VALID"
```
Expected: Every test suite PASSES (coverage thresholds met), every TypeScript/Vite build succeeds cleanly, and `COMPOSE_VALID` prints.

- [ ] **Step 3: Commit**

```bash
cd /home/ikarin/trust-agent/Trust-Agent
git add docker-compose.yml .env.example
git commit -m "chore(infra): wire external-bank service, DEMO_MODE, and trusted executor DIDs in docker-compose"
```
