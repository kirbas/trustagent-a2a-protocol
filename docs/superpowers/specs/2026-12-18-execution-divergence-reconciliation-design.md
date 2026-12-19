# Execution-Stage Divergence Reconciliation & Independent External Confirmation — Design Spec

**Date:** 2026-12-18
**Repo:** `Trust-Agent` (`@trustagentai/a2a-core`, `trust-agent-cloud`, `external-bank`, `Bank-A/proxy`, `Bank-B/proxy`, `frontend`)
**Status:** Security-Hardened Draft — Pending User Review

---

## 1. Context & Goal

Cloud AI gateways (AWS Bedrock AgentCore, Microsoft Agent 365 + Agent Governance Toolkit) already provide agent-side authorization, policy blocking, and offline-verifiable signed receipts. TrustAgentAI's differentiated capability is **cross-organization end-to-end verification**: proving not only what an agent requested and what a control system approved, but whether the **actual external execution matched the human's original signed mandate** — and pinpointing the **first stage where divergence occurred**.

### Target Demo Case
A human principal authorizes a payment of **$4,800 USD to Acme Corp (`ACC-A-001`)**:
1. **Honest (`honest`)**: Mandate → Intent → Acceptance → Execution → External Bank (`CREDITED` to `ACC-A-001`, `$4,800`) → **`MATCH`**.
2. **Agent Account Swap (`agent_swap`)**: Agent requests `ACC-ROGUE-999` (`$4,800`).
   - In **`passive`** mode: transaction proceeds; witness flags **`DIVERGENCE_DETECTED`** at **`INTENT`** (`blocked_pre_execution: false`).
   - In **`enforcement`** mode: Bank-B gateway blocks pre-execution (`decision: "REJECTED"`); witness reports **`REJECTED_BY_POLICY`** with `first_divergence_stage: "INTENT"` and `blocked_pre_execution: true`.
3. **Bank Execution Swap (`bank_swap`) — Flagship Case**: Agent, Bank-A, Bank-B policy gate, and dual-signed `ExecutionEnvelope` all honestly record `ACC-A-001` (`$4,800`), but the independent `external-bank` confirms `CREDITED` to `ACC-DIVERTED-666` (`$4,800`) → **`DIVERGENCE_DETECTED`** at **`EXTERNAL_SETTLEMENT`**.
4. **Sent Only (`sent_only`)**: `external-bank` confirms `SENT` (analogous to Wise `outgoing_payment_sent`), not `CREDITED` → **`UNCONFIRMED`** (`SENT_NOT_CREDITED`).
5. **No Bank Confirmation (`no_confirmation`)**: `external-bank` sends no confirmation → **`UNCONFIRMED`** (`NO_EXTERNAL_CONFIRMATION`).

### Scope & Non-Goals (YAGNI)
- **In scope (Subproject 1):** Human-signed `MandateEnvelope` (simulated principal key on Bank-A), deterministic payment demo flow, `external-bank` service in `docker-compose`, independent witness evidence ingestion, durable key-transparency persistence, and `reconcileChain()` engine, `PaymentDemoPanel` and `Reconcile` tab in `DisputeConsole`, plus closing the trust-boundary defects identified in the security audit.
- **Out of scope (deferred to later subprojects):** Client-side WebCrypto/passkey signing (principal key currently co-located on Bank-A for demo only; never carry to production), real Wise/Stripe sandbox APIs, offline export/CLI verification of full Dispute Packs, Google AP2 schema adapter, AWS/Microsoft gateway connectors, WORM decryption inside witness.
- **Backward compatibility:** Existing LLM demo (`POST /trigger`, `strands_agent.py`, `decision_agent.py`), WORM blobs, Degraded Mode, Merkle anchoring, and all existing tests remain untouched and green.

---

## 2. Data Model, Key Lifecycle & Reconciliation Engine (`@trustagentai/a2a-core`)

Reuses existing Ed25519 + RFC 8785 JCS primitives (`computeEnvelopeHash`, `signEnvelope`, `verifySignature`, `KeyRegistry`) in [trust-agent/src/crypto.ts](file:///home/ikarin/trust-agent/Trust-Agent/trust-agent/src/crypto.ts) and [trust-agent/src/key-registry.ts](file:///home/ikarin/trust-agent/Trust-Agent/trust-agent/src/key-registry.ts).

### 2.1 Signature Roles, KeyRegistry Hardening & Shared Types
Extend `SignatureBlock.role` in `trust-agent/src/crypto.ts`:
```ts
export type SignerRole = "proxy" | "agent" | "witness" | "principal" | "external_executor";
```

**KeyRegistry hardening (`trust-agent/src/key-registry.ts`):**
Because `computeEnvelopeHash` strips `signatures`, `SignatureBlock.role` is unsigned and MUST NEVER be trusted as an authorization claim by itself.
1. **Role-to-key binding:** Add `role: SignerRole` (default `"proxy"` for backward compatibility) to `KeyEpoch` and `KeyRegistry.register(...)` / `registerByKid(...)`. Expose `resolveActiveByKid(kid: string, atTimestamp: string, expectedRole?: SignerRole): Uint8Array | undefined` and `exportEpochs()` / `loadEpochs()` for durable persistence.
2. **Block revoked-key resurrection:** In `KeyRegistry.register()`, if `last` exists and `last.validUntil !== null`, **throw** (`cannot rotate a revoked DID`) — a revoked key can never endorse a new epoch.
3. **Server-stamped epochs & numeric time comparison:** Parse timestamps with `Date.parse(...)` and fail closed if `!Number.isFinite(ms)`. Compare parsed milliseconds (never raw strings) in `resolveAt` and `resolveActiveByKid`. On HTTP `/register-key` and `/revoke-key`, stamp `validFrom`/`validUntil` with the server clock after verifying that any signed attestation `timestamp` is finite ISO-8601 within ±5 minutes of server time and `>= last.validFrom`.
4. **Handshake identity binding (`trust-agent/src/co-sign.ts`):** Update `verifyHandshake` to require that `intent` and `acceptance` are signed by **distinct** DIDs (`didFromKid(intentSig.kid) !== didFromKid(acceptSig.kid)`), that `didFromKid(acceptSig.kid) === intent.target.did`, and that both keys hold role `"proxy"`.

**Shared `PaymentTerms` (`trust-agent/src/envelopes.ts`):**
```ts
export interface PaymentTerms {
  recipient: string;   // non-empty string <= 128 chars, e.g. "Acme Corp"
  account: string;     // non-empty string <= 128 chars, e.g. "ACC-A-001"
  amount_usd: number;  // finite > 0, <= 1_000_000_000, max 2 decimal places
  currency: string;    // ISO-4217 allowlist, e.g. "USD"
}
```
Validation helper `validatePaymentTerms(value)` enforces a **strict 4-key allowlist** (rejecting any extra properties such as `override_account` or `iban`), finite positive `amount_usd` with at most 2 decimal places, and integer-cent conversion `toCents(amount_usd) = Math.round(amount_usd * 100)` for exact comparisons.

### 2.2 New & Extended Envelopes (`spec_version: "0.5"`)

1. **`MandateEnvelope`** (new, signed with `role: "principal"`):
```ts
export interface MandateEnvelope {
  envelope_type: "MandateEnvelope";
  spec_version: "0.5";
  mandate_id: string;            // urn:uuid:...
  timestamp: string;             // ISO-8601
  expires_at: string;            // ISO-8601 deadline
  principal: { did: string; label?: string };
  authorized_agent_did: string;
  scope: {
    tool_name: string;           // e.g. "execute_payment"
    recipient: string;
    account: string;
    max_amount_usd: number;      // finite > 0, max 2 decimals
    currency: string;
  };
  signatures: SignatureBlock[];
}
```
Builder: `buildMandateEnvelope(params)` in `trust-agent/src/envelopes.ts`. `scope` enforces a strict 5-key allowlist.

2. **`IntentEnvelope`** (backward-compatible extension):
Add optional fields (omitted when undefined so existing JCS hashes and tests do not change):
```ts
mandate_hash?: string;   // computeEnvelopeHash(mandateEnvelope)
payment?: PaymentTerms;
```
For `tool_name === "execute_payment"`, `args` MUST equal `payment` so `payload.args_hash === sha256Json(intent.payment)` cryptographically prevents smuggling extra keys in `arguments`. Because `computeEnvelopeHash` hashes the full JCS-canonicalized envelope minus `signatures`, both fields are cryptographically bound into the Intent signature and into `intent_hash` on `AcceptanceReceipt`, `CoSignReceipt`, and `ExecutionEnvelope`.

3. **`ExecutionEnvelope`** (backward-compatible extension):
Add optional field:
```ts
payment?: PaymentTerms;  // payment terms the proxies attest were executed
```

4. **`ExternalConfirmationEnvelope`** (new, signed with `role: "external_executor"`):
```ts
export type SettlementStatus = "SENT" | "CREDITED" | "FAILED";

export interface ExternalConfirmationEnvelope {
  envelope_type: "ExternalConfirmationEnvelope";
  spec_version: "0.5";
  trace_id: string;
  timestamp: string;
  executor_did: string;          // e.g. "did:bank:external-clearing"
  external_ref: string;          // external bank clearing reference
  settlement_status: SettlementStatus;
  settled: PaymentTerms;
  signatures: SignatureBlock[];
}
```
Builder: `buildExternalConfirmationEnvelope(params)` in `trust-agent/src/envelopes.ts`.

### 2.3 Pure Reconciliation Engine (`trust-agent/src/reconcile.ts`)

Zero-I/O, deterministic module exported from `@trustagentai/a2a-core` (reusable by `trust-agent-cloud` today and by offline Dispute Pack verifiers later).

```ts
export type ReconciliationStageName =
  | "MANDATE"
  | "INTENT"
  | "ACCEPTANCE"
  | "EXECUTION"
  | "EXTERNAL_SETTLEMENT";

export type ReconciliationVerdict =
  | "MATCH"
  | "DIVERGENCE_DETECTED"
  | "REJECTED_BY_POLICY"
  | "UNCONFIRMED";

export interface FieldDiff {
  field:
    | "tool_name"
    | "recipient"
    | "account"
    | "amount_usd"
    | "currency"
    | "expires_at"
    | "mandate_hash"
    | "mandate_replay"
    | "args_hash"
    | "intent_hash"
    | "acceptance_hash"
    | "execution_status"
    | "signature"
    | "settlement_status";
  expected: string | number | null;
  actual: string | number | null;
}

export interface StageReport {
  stage: ReconciliationStageName;
  present: boolean;
  signature_valid: boolean | null;
  signer_kid: string | null;
  status: "OK" | "MISMATCH" | "REJECTED" | "UNCONFIRMED" | "MISSING";
  diffs: FieldDiff[];
  summary: string;
}

export interface ReconciliationReport {
  trace_id: string;
  mandate_hash: string | null;
  verdict: ReconciliationVerdict;
  first_divergence_stage: ReconciliationStageName | null;
  blocked_pre_execution: boolean;
  reason_code:
    | "VERIFIED_MATCH"
    | "MANDATE_MISSING"
    | "MANDATE_INVALID_SIGNATURE"
    | "MANDATE_EXPIRED"
    | "MANDATE_REPLAYED"
    | "MANDATE_HASH_MISMATCH"
    | "INTENT_INVALID_SIGNATURE"
    | "INTENT_MISMATCH"
    | "POLICY_BLOCKED_INTENT_MISMATCH"
    | "ACCEPTANCE_INVALID_SIGNATURE"
    | "ACCEPTANCE_HASH_MISMATCH"
    | "EXECUTION_INVALID_SIGNATURE"
    | "EXECUTION_MISMATCH"
    | "EXECUTION_FAILED"
    | "EXTERNAL_INVALID_SIGNATURE"
    | "EXTERNAL_SETTLEMENT_MISMATCH"
    | "EXTERNAL_SETTLEMENT_FAILED"
    | "SENT_NOT_CREDITED"
    | "NO_EXTERNAL_CONFIRMATION";
  payment_comparison: {
    mandate: { recipient: string; account: string; max_amount_usd: number; currency: string } | null;
    intent: PaymentTerms | null;
    execution: PaymentTerms | null;
    external: (PaymentTerms & { settlement_status: SettlementStatus }) | null;
  };
  stages: StageReport[];
  summary: string;
}
```

**Inputs to `reconcileChain(input)`:**
- Envelopes (`mandate?`, `intent?`, `acceptance?`, `cosign?`, `execution?`, `externalConfirmation?`),
- `resolveKey: (kid: string, atTimestamp: string, expectedRole: SignerRole) => Uint8Array | undefined`,
- `trustedExternalExecutorDids: ReadonlySet<string>`,
- `observedAt: { mandate?: string; intent?: string; acceptance?: string; execution?: string; external?: string }` (trusted witness `created_at` timestamps for fail-closed expiry & revocation checks, preventing attacker clock backdating),
- `mandateConsumedByTrace?: string | null` (if this `mandate_hash` was already bound to an earlier distinct `trace_id`, flags `MANDATE_REPLAYED`).

**Stage Evaluation Rules (strict causal order, fail-closed on all malformed fields/types):**
1. **`MANDATE`**:
   - Must be present with `envelope_type === "MandateEnvelope"`, valid strict 5-key `scope` (`max_amount_usd > 0`, 2 decimals), valid `"principal"` signature whose `didFromKid(kid) === mandate.principal.did` and key has role `"principal"` at `observedAt.mandate`.
   - `intent.mandate_hash === computeEnvelopeHash(mandate)`.
   - Single-use check: if `mandateConsumedByTrace && mandateConsumedByTrace !== trace_id`, mark `MANDATE` as `MISMATCH` (`MANDATE_REPLAYED`).
   - Expiry check (fail-closed): parse `expiresMs = Date.parse(mandate.expires_at)` and `checkMs = Date.parse(observedAt.intent ?? intent.timestamp)`; if `!Number.isFinite(expiresMs) || !Number.isFinite(checkMs) || checkMs > expiresMs`, mark `MANDATE` as `MISMATCH` (`MANDATE_EXPIRED`).
2. **`INTENT`**:
   - Must have `envelope_type === "IntentEnvelope"`, matching `trace_id`, valid `"proxy"` signature (key registered with role `"proxy"` at `observedAt.intent`), valid strict 4-key `payment` (`amount_usd > 0`, 2 decimals), and `intent.payload.args_hash === sha256Json(intent.payment)` (blocks extra-field smuggling).
   - Compare `intent.target.tool_name === mandate.scope.tool_name`, `intent.initiator.did === mandate.authorized_agent_did`, `intent.payment.recipient === mandate.scope.recipient`, `intent.payment.account === mandate.scope.account`, `intent.payment.currency === mandate.scope.currency`, and `toCents(intent.payment.amount_usd) <= toCents(mandate.scope.max_amount_usd)`.
3. **`ACCEPTANCE`**:
   - Must have `envelope_type === "AcceptanceReceipt"`, matching `trace_id`, `decision` in `("ACCEPTED" | "REJECTED")`, matching `intent_hash`, and valid `"proxy"` signature with `didFromKid(kid) === intent.target.did` AND `didFromKid(kid) !== didFromKid(intentProxySig.kid)`.
   - If `acceptance.decision === "REJECTED"`: marks `ACCEPTANCE` as `REJECTED`, sets `blocked_pre_execution = true`, and if no execution/external confirmation exists, resolves verdict to **`REJECTED_BY_POLICY`** (preserving `first_divergence_stage = "INTENT"` or `"MANDATE"`).
4. **`EXECUTION`**:
   - Must have `envelope_type === "ExecutionEnvelope"`, matching `trace_id`, `intent_hash`, `acceptance_hash`, and **valid `"proxy"` signatures from BOTH distinct handshake proxy DIDs** (`didFromKid(intentProxySig.kid)` and `intent.target.did`).
   - Check `execution.status === "COMPLETED"` (if `"FAILED"`, mark `EXECUTION` as `MISMATCH` with `EXECUTION_FAILED`).
   - If `execution.payment` is present (required when `intent.payment` is present), validate strict 4-key `PaymentTerms` and exact equality with `intent.payment` (including integer cents).
5. **`EXTERNAL_SETTLEMENT`**:
   - Missing confirmation (when execution completed) → stage `MISSING`, verdict **`UNCONFIRMED`** (`NO_EXTERNAL_CONFIRMATION`) unless an earlier stage already had a `MISMATCH` (earlier divergence always wins as `first_divergence_stage` with verdict `DIVERGENCE_DETECTED`).
   - Validate `envelope_type === "ExternalConfirmationEnvelope"`, matching `trace_id`, `settlement_status` in `("SENT" | "CREDITED" | "FAILED")`, strict 4-key `settled`, `didFromKid(sig.kid) === externalConfirmation.executor_did`, `trustedExternalExecutorDids.has(externalConfirmation.executor_did)`, and valid signature from a key with role `"external_executor"` at `observedAt.external`. Failure → `MISMATCH` (`EXTERNAL_INVALID_SIGNATURE`), verdict **`DIVERGENCE_DETECTED`**.
   - Compare `settled` against `mandate.scope` (`recipient`, `account`, `currency`, `toCents(settled.amount_usd) <= toCents(mandate.scope.max_amount_usd)`) and `intent.payment` (`toCents(settled.amount_usd) === toCents(intent.payment.amount_usd)`). Any mismatch → `MISMATCH` (`EXTERNAL_SETTLEMENT_MISMATCH`), verdict **`DIVERGENCE_DETECTED`** (even if status is `SENT`).
   - If terms match and `settlement_status === "FAILED"` → `MISMATCH` (`EXTERNAL_SETTLEMENT_FAILED`), verdict **`DIVERGENCE_DETECTED`**.
   - If terms match and `settlement_status === "SENT"` → `UNCONFIRMED` (`SENT_NOT_CREDITED`), verdict **`UNCONFIRMED`** (unless an earlier stage diverged).
   - If terms match and `settlement_status === "CREDITED"` and all earlier stages are `OK` → `OK`, verdict **`MATCH`** (`VERIFIED_MATCH`).

Also export `evaluateMandatePolicy(mandate, intent, resolveKey, nowIso)` from `reconcile.ts` so `Bank-B/proxy` reuses the exact same mandate, expiry, strict-terms, and `args_hash` checks (zero duplication).

---

## 3. Service Architecture & Data Flow

```mermaid
sequenceDiagram
    participant UI as Frontend (:3000)
    participant A as Bank-A Proxy (:3001)
    participant B as Bank-B Proxy (:3002)
    participant W as trust-agent-cloud (:3003)
    participant E as external-bank (:3004)

    UI->>A: POST /payment-demo { mandate, scenario, mode }
    A->>W: POST /evidence { envelope: MandateEnvelope }
    A->>B: POST /accept { intent, estimated_cost_usd, mandate, policy_mode?, settlement_scenario? }
    alt mode=enforcement & Mandate mismatch (after Intent sig/TTL/nonce verified)
        B->>W: POST /evidence (IntentEnvelope) + POST /evidence (AcceptanceReceipt REJECTED)
        B-->>A: 400 { error, errorCode, acceptance (REJECTED) }
    else ACCEPTED (match or mode=passive)
        B-->>A: 200 { acceptance (ACCEPTED) }
        A->>W: POST /co-sign { intent, acceptance } (atomic TX: Intent + Acceptance + CoSignReceipt)
        A->>B: POST /executed { execution } (verified against ACCEPTED handshake)
        B->>W: POST /evidence { envelope: ExecutionEnvelope (dual-signed) }
        B->>E: POST /settle { trace_id, payment, scenario }
        E->>W: POST /evidence { envelope: ExternalConfirmationEnvelope } (direct, bypasses A & B)
    end
    A-->>UI: 200 { trace_id, mandate_hash, status }
    UI->>W: GET /reconcile-report/:traceId
    W-->>UI: 200 ReconciliationReport
```

### 3.1 `trust-agent-cloud` (Independent Witness, `:3003`)
- **Storage (`trust-agent-cloud/src/db.ts`):**
  - **Evidence:** Reuses existing hash-chained `cosigns` table with deterministic primary key `rowId(traceId, type) = "${traceId}:${type.toLowerCase()}"` (keeping `appendCoSign` as a wrapper).
    - Supported `type` values: `"MANDATE"`, `"INTENT"`, `"ACCEPTANCE"`, `"COSIGN"`, `"EXECUTION"`, `"EXTERNAL_CONFIRMATION"`.
    - `"MANDATE"` rows store `trace_id = computeEnvelopeHash(mandateEnvelope)` and are fetched exclusively via `getMandateByHash(mandateHash)` (`WHERE trace_id = ? AND type = 'MANDATE'`). `getEvidenceByTrace(traceId)` filters `WHERE trace_id = ? AND type != 'MANDATE'` so a crafted `trace_id === mandate_hash` cannot collide.
    - Track first trace consuming a `mandate_hash` (query `cosigns` where `type = 'INTENT'` and `json_extract(raw_payload, '$.mandate_hash') = ?` ordered by `seq ASC LIMIT 1` — zero extra table!).
    - **WORM conflict check:** If `rowId` exists, compare `computeEnvelopeHash(existing)` vs `computeEnvelopeHash(incoming)` (and for dual-signed `EXECUTION`, signature counts/values). Identical → `{ idempotent: true, conflict: false }`; different → `{ conflict: true }` (`409 Conflict`).
    - Existing `verifyCoSignChain()` automatically validates the entire hash chain across all evidence types.
  - **Durable KeyRegistry (`key_epochs` table):** One small append-only SQLite table `key_epochs(did TEXT, kid TEXT PRIMARY KEY, public_key_hex TEXT, role TEXT, valid_from TEXT, valid_until TEXT)` loaded into `CoSignService.registry` on startup and **preserved across `POST /reset`**. Prevents both post-restart historical audit failures and post-restart TOFU hijacking.
- **CoSignService (`trust-agent-cloud/src/witness.ts`):**
  - Configured with `trustedExternalExecutorDids` from env `TRUSTED_EXTERNAL_EXECUTOR_DIDS` (comma-separated DIDs, defaulting to `did:bank:external-clearing`).
  - `coSign(intent, acceptance)`: runs hardened `verifyHandshake` (distinct proxy DIDs + `target.did` binding), checks single-use `mandate_hash` conflict if present, and inside **one atomic SQLite transaction** verifies/appends `"INTENT"`, `"ACCEPTANCE"`, and `"COSIGN"` (throwing `409` on any hash conflict).
  - `ingestEvidence(envelope)`:
    - Allowlist: `MandateEnvelope`, `IntentEnvelope`, `AcceptanceReceipt`, `ExecutionEnvelope`, `ExternalConfirmationEnvelope`. Explicitly **rejects** `CoSignReceipt` (`400` — only witness mints `COSIGN`).
    - Enforces strict DID + registered-role binding at server receipt time (`resolveActiveByKid`):
      - `MandateEnvelope` → `didFromKid(kid) === mandate.principal.did`, role `"principal"`.
      - `IntentEnvelope` → role `"proxy"`.
      - `AcceptanceReceipt` → role `"proxy"`, and if `Intent` exists for `trace_id`, `didFromKid(kid) === intent.target.did` and `!== intent` signer DID.
      - `ExecutionEnvelope` → **both** distinct handshake `"proxy"` signatures verified (rejects single-signed `ExecutionEnvelope` with `403` so neither bank can squat `${traceId}:execution`).
      - `ExternalConfirmationEnvelope` → `didFromKid(kid) === executor_did`, role `"external_executor"`, AND `trustedExternalExecutorDids.has(executor_did)`.
    - Appends to hash chain (`409` on conflict).
  - `getReconciliationReport(traceId)`: loads trace rows (with their witness `created_at` timestamps), resolves linked `MandateEnvelope` via `getMandateByHash(intent.mandate_hash)`, checks first-consuming trace for `mandate_hash`, runs `reconcileChain(...)`, returns `ReconciliationReport`.
- **HTTP Endpoints (`trust-agent-cloud/src/server.ts`):**
  - `POST /register-key` — accepts `{ kid, public_key_hex, role?, endorsement?, timestamp? }` (validates `role` against `SignerRole` allowlist, defaults to `"proxy"`, stamps server time, persists to `key_epochs`).
  - `POST /evidence` — accepts `{ envelope }`, returns `200`, `400`, `403`, or `409`.
  - `GET /reconcile-report/:traceId` — returns `200 ReconciliationReport` or `404`.
  - `POST /reset` — gated behind `DEMO_MODE=true` (`403` when disabled); clears `cosigns` and `blobs` while preserving `key_epochs` / `KeyRegistry`.
  - CORS allowlist via `CORS_ORIGIN` env var (defaults to `http://localhost:3000`).

### 3.2 New Service: `external-bank` (`:3004`)
Minimal standalone TypeScript/Express service under `Trust-Agent/external-bank/` (`package.json`, `tsconfig.json`, `vitest.config.ts`, `Dockerfile`, `src/server.ts`, `src/server.test.ts`), depending only on `@trustagentai/a2a-core` and `express`.
- **Identity:** `did:bank:external-clearing#key-1`, loaded via `loadOrCreateKeyPair` from `/data/external-bank-keystore.json` encrypted under `EXTERNAL_BANK_KEYSTORE_KEK` (required env var, never hardcoded).
- **Startup:** Registers public key with `role: "external_executor"` directly with `trust-agent-cloud` (`POST ${TRUSTAGENT_URL}/register-key`) using retry helper.
- **Endpoints:**
  - `GET /health` → `{ status: "ok", service: "external-bank", kid, did }`
  - `POST /settle` → body `{ trace_id, payment: PaymentTerms, scenario? }`.
    - Validates `trace_id` and strict 4-key `payment` (`400` on error). Non-`"honest"` scenarios (`bank_swap`, `sent_only`, `no_confirmation`) are accepted **only** when `DEMO_MODE=true` (otherwise `403`).
    - `no_confirmation`: returns `202 { status: "no_confirmation", submitted: false }` without calling `trust-agent-cloud`.
    - `honest` / `agent_swap`: builds `ExternalConfirmationEnvelope` with `settled = payment`, `settlement_status = "CREDITED"`.
    - `bank_swap`: builds `ExternalConfirmationEnvelope` with `settled = { ...payment, account: "ACC-DIVERTED-666" }`, `settlement_status = "CREDITED"`.
    - `sent_only`: builds `ExternalConfirmationEnvelope` with `settled = payment`, `settlement_status = "SENT"`.
    - Signs with `external-bank`'s Ed25519 key (`role: "external_executor"`), POSTs directly to `${TRUSTAGENT_URL}/evidence`, returns `200 { ok: true, confirmation }`.
  - Zero shared database or keystore with Bank-A or Bank-B.

### 3.3 `Bank-A/proxy` (`:3001`) & `ProxyAGateway`
- **Principal key:** On startup, calls `loadOrCreateKeyPair("did:principal:bank-a-human#key-1", path.join(DATA_DIR, "principal-keystore.json"), BANK_A_KEYSTORE_KEK)` and registers it with `role: "principal"` at `trust-agent-cloud` (`POST /register-key`) and `Bank-B/proxy` (`POST /register-peer-key`).
- **`ProxyAGateway` (`trust-agent/src/trust-proxy.ts`):**
  - Extend `McpToolCall["params"]` with optional `_mandate_hash?: string`, `_payment?: PaymentTerms`, `_mandate?: MandateEnvelope`, `_policy_mode?: "passive" | "enforcement"`, `_settlement_scenario?: string`.
  - Forward `_mandate_hash` and `_payment` into `buildIntentEnvelope` (and for `execute_payment`, set `args = _payment` so `args_hash === sha256Json(payment)`), `_payment` into `buildExecutionEnvelope`, and `_mandate`, `_policy_mode`, `_settlement_scenario` in `POST /accept`.
- **New endpoint `POST /payment-demo` on `Bank-A/proxy`:**
  - Gated behind `DEMO_MODE=true`. Input: `{ mandate: { recipient, account, max_amount_usd, currency?, ttl_seconds? }, scenario, mode }`.
  - Validates all fields strictly (`400` on error).
  - Builds & signs `MandateEnvelope` with the principal key (`tool_name: "execute_payment"`, `authorized_agent_did: AGENT_DID`), POSTs it to `${TRUSTAGENT_URL}/evidence` (`503` if witness unreachable).
  - Constructs agent `PaymentTerms`: same as `mandate.scope` except in `agent_swap` where `account` is `"ACC-ROGUE-999"`.
  - Calls `proxyA.forwardToolCall(...)` with deterministic dummy executor (`{ settled_instruction: "dispatched", payment }`) and broadcasts SSE `thought` / `envelope` / `payment-demo-complete` events.
  - Returns `200 { trace_id, mandate_hash, decision, status }`.

### 3.4 `Bank-B/proxy` (`:3002`)
- **RiskBudgetEngine allowlist:** Add `"execute_payment"` to `allowedTools` in `Bank-B/proxy/src/server.ts`.
- **Server-owned policy mode:** Read `POLICY_MODE` env var (default `"enforcement"`). Caller-supplied `policy_mode` and `settlement_scenario` in `POST /accept` are honored **only** when `DEMO_MODE=true`; otherwise `POLICY_MODE` applies and `settlement_scenario` defaults to `"honest"`.
- **`POST /accept` (strict verification order):**
  1. Always verify `intent` TTL, nonce, and Proxy A signature FIRST (via `ProxyBGateway` pre-checks — never allow `manualRejection` to short-circuit before intent authentication, preventing unverified `REJECTED` signing oracle).
  2. When `mandate` is present, **skip the LLM call** to `bank-b-agent:4002/decide` and evaluate `evaluateMandatePolicy(mandate, intent, resolveActiveKey, new Date().toISOString())` + single-use `consumedMandates` check (`mandate_hash` not already consumed by another trace).
  3. If effective mode is `"enforcement"` and mandate validation or single-use check fails: record `DENIED_RECORD`, build a signed `AcceptanceReceipt` with `decision: "REJECTED"`, post both verified `intent` and `acceptance` to `${TRUSTAGENT_URL}/evidence`, broadcast `intent-rejected` SSE, and return `400 { error, errorCode, acceptance }`.
  4. If `ACCEPTED`: mark `mandate_hash` consumed for `intent.trace_id`, persist accepted handshake state (`acceptedHandshakes` keyed by `trace_id`: `{ intent, acceptance, settlement_scenario, executed: false }`), and return `200 { acceptance }`.
- **`POST /executed` (hardened against Enforcement bypass):**
  1. Require an existing unexecuted `ACCEPTED` handshake for `execution.trace_id` (return `403` if absent, rejected, or already executed).
  2. Verify Proxy A's signature on `execution` against the accepted intent's proxy `kid`.
  3. Verify `execution.intent_hash === computeEnvelopeHash(accepted.intent)` and `execution.acceptance_hash === computeEnvelopeHash(accepted.acceptance)`.
  4. If `accepted.intent.payment` exists, verify strict 4-key `execution.payment` equals `accepted.intent.payment` (exact fields + integer cents). Return `400`/`403` on mismatch without signing or settling.
  5. Mark handshake `executed = true`, counter-sign **once** via `const dualSigned = await proxyB.handleExecution(execution)` (fixing the existing double-sign bug in `server.ts`), persist `dualSigned`, and if `dualSigned.payment` is present:
     - Post `dualSigned` to `${TRUSTAGENT_URL}/evidence`.
     - Call `POST ${EXTERNAL_BANK_URL}/settle` (5s timeout) with `{ trace_id: dualSigned.trace_id, payment: dualSigned.payment, scenario: accepted.settlement_scenario }`. If `external-bank` is unreachable/times out, log warning and continue (witness reports `UNCONFIRMED`).

### 3.5 Docker Compose & Environment
- Add `external-bank` service (`:3004`, own volume `external-bank-data`, healthcheck on `/health`, depends on `trust-agent-cloud`) to [docker-compose.yml](file:///home/ikarin/trust-agent/Trust-Agent/docker-compose.yml).
- Add `EXTERNAL_BANK_URL=http://external-bank:3004` to `bank-b-proxy`, `TRUSTED_EXTERNAL_EXECUTOR_DIDS=did:bank:external-clearing` to `trust-agent-cloud`, `DEMO_MODE=true` to local compose demo services (default `false` in code!), `EXTERNAL_BANK_KEYSTORE_KEK` to `.env.example`, and optional `VITE_WITNESS_URL` / `VITE_EXTERNAL_BANK_URL` defaults (`localhost:3003` / `localhost:3004`) to `frontend`.

---

## 4. Frontend UI & Dispute Console (`frontend/src/`)

Follows existing direct-fetch pattern (`getProxyUrl` — no `nginx.conf` changes needed): add `WITNESS_URL = getProxyUrl(3003, VITE_WITNESS_URL)` and `EXTERNAL_BANK_URL = getProxyUrl(3004, VITE_EXTERNAL_BANK_URL)`.

1. **`PaymentDemoPanel.tsx`** (rendered in `HandshakeVisualizer` column alongside existing LLM `START DEMO`):
   - Editable Mandate inputs with defaults matching the case: `recipient = "Acme Corp"`, `account = "ACC-A-001"`, `max_amount_usd = 4800`, `currency = "USD"`, `ttl_seconds = 300`.
   - Scenario selector (5 presets): `Honest (Match)`, `Agent Account Swap`, `Bank Execution Swap`, `Sent Only (Wise-style)`, `No Bank Confirmation`.
   - Policy mode toggle: `Passive` / `Enforcement`.
   - `Run Payment Demo` button → `POST ${PROXY_A_URL}/payment-demo` → saves `trace_id`, automatically activates `Reconcile` tab in `DisputeConsole` for that `trace_id`.
   - Update `Reset` button to also call `POST ${WITNESS_URL}/reset`, and add health indicators for `trust-agent-cloud` and `external-bank` in `useSSE.tsx`.

2. **`ReconcilePanel.tsx` inside `DisputeConsole.tsx`** (new 5th tab `Reconcile`, fetches `GET ${WITNESS_URL}/reconcile-report/:traceId` directly from independent witness):
   - **Verdict Banner:**
     - `MATCH` (green)
     - `DIVERGENCE_DETECTED` (red) — prominently displays `First divergence: <stage>` + `summary`
     - `REJECTED_BY_POLICY` (amber) — shows `Blocked pre-execution` + `First divergence: INTENT`
     - `UNCONFIRMED` (orange) — clearly states result is unconfirmed (`SENT_NOT_CREDITED` or `NO_EXTERNAL_CONFIRMATION`)
   - **5-Stage Verification Strip** (`MANDATE → INTENT → ACCEPTANCE → EXECUTION → EXTERNAL_SETTLEMENT`): per-stage status badge, `signer_kid`, and Ed25519 signature validity indicator.
   - **Payment Details Comparison Table**: columns `Field | Mandate | Intent | Execution | External Bank` for `recipient`, `account`, `amount_usd`, `currency`, `settlement_status`, highlighting the first diverging cell.

---

## 5. Error Handling, Security Verification Plan & Testing

### 5.1 Error Handling & Edge Cases
| Case | Expected Behavior |
|---|---|
| `external-bank` unreachable / timeout (>5s) | `Bank-B` logs warning and finishes `/executed`; witness has no `ExternalConfirmationEnvelope` → `UNCONFIRMED (NO_EXTERNAL_CONFIRMATION)` |
| Duplicate identical `POST /evidence` | Idempotent `200 { idempotent: true }` |
| Conflicting overwrite for existing `(trace_id, type)` | `409 Conflict` (witness WORM integrity preserved) |
| Wrong signer DID / wrong registered role / untrusted `executor_did` / single-signed `ExecutionEnvelope` | `POST /evidence` rejects `403`; `reconcileChain` marks stage `MISMATCH (INVALID_SIGNATURE)` |
| Bank-A calls `POST /executed` without `ACCEPTED` handshake or with modified `payment` | `Bank-B` rejects `403`/`400` without counter-signing or calling `external-bank /settle` |
| Mandate reused across second `trace_id` | `Bank-B Enforcement` rejects `400`; witness flags `MANDATE_REPLAYED` |
| Expired `Mandate` (evaluated against trusted server/witness clock, fail-closed on `NaN`) | Blocked in `Enforcement` (`REJECTED`); flagged at `MANDATE` in `Passive` / `reconcileChain` |
| Rotation attempted by revoked key | `KeyRegistry.register()` throws; HTTP `/register-key` returns `403` |
| Extra keys in `PaymentTerms` or `args_hash` mismatch | Rejected `400` at boundary; flagged as `INTENT_MISMATCH` inside `reconcileChain` |
| Invalid request body (`max_amount_usd <= 0`, >2 decimals, empty `account`, unknown `scenario`/`mode`) | Strict `400 Bad Request`, generic error message (no stack traces or SQL errors) |
| `trust-agent-cloud` down during `/payment-demo` | Returns `503 Service Unavailable`; existing `/invoke` `DegradedModeGate` unaffected |

### 5.2 Security Verification Plan (per `mandatory-secure-web-skills` & `security-audit`)
- **Cryptographic identity & role isolation:** `KeyRegistry` binds `kid → role` and persists epochs to SQLite `key_epochs`; unsigned `SignatureBlock.role` is never trusted alone; `ExternalConfirmationEnvelope` requires both DID match and `TRUSTED_EXTERNAL_EXECUTOR_DIDS` membership; `AcceptanceReceipt` requires `intent.target.did` distinct from intent signer; `ExecutionEnvelope` requires both distinct proxy signatures.
- **Anti-replay & trusted clock:** Single-use `mandate_hash` enforcement; trusted server/witness timestamps with fail-closed `Number.isFinite` checks; revoked keys cannot rotate.
- **Input validation & anti-smuggling:** Strict key allowlists for `PaymentTerms` (4 keys) and `MandateEnvelope.scope` (5 keys); `args_hash === sha256Json(intent.payment)` check; integer-cent arithmetic (`amount_usd > 0`, max 2 decimals, `<= 1_000_000_000`); allowlists for `scenario`, `mode`, `envelope_type`, `settlement_status`, `currency`; `CoSignReceipt` excluded from `POST /evidence`.
- **Fail-closed demo gating:** `DEMO_MODE` defaults to `false`; `/payment-demo`, `/reset`, caller `policy_mode` override, and non-`"honest"` `settlement_scenario` require `DEMO_MODE=true`.
- **SQL injection prevention:** All SQLite queries in `trust-agent-cloud/src/db.ts` use parameterized prepared statements (`?`); SQL error details are never returned to HTTP clients.
- **Cryptography & secrets:** Reuses `@noble/ed25519`, RFC 8785 JCS, and AES-256-GCM keystores (`loadOrCreateKeyPair`). `EXTERNAL_BANK_KEYSTORE_KEK` is read exclusively from environment variables — zero hardcoded secrets or literal fallbacks; private keys and KEKs are never logged.
- **Frontend XSS & safe UI:** Pure React JSX rendering with automatic escaping; zero `dangerouslySetInnerHTML`, `innerHTML`, `alert()`, `confirm()`, or `prompt()`.
- **HTTP security headers & CORS:** `external-bank` and updated routes enforce `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, explicit method allow-list (`GET`, `POST`, `OPTIONS`), and `CORS_ORIGIN` allow-list (avoiding wildcard `*`).
- **Test binding:** All automated tests run against in-memory `supertest` apps or `127.0.0.1` ephemeral ports (never `0.0.0.0`).
- **`TODO(security)` (documented explicitly in code):** Local demo endpoints (`/payment-demo`, `/settle`, `/evidence`, `/register-key`, `/reset`) follow the existing demo architecture without end-user session auth or mTLS, and the principal key is co-located on Bank-A for Subproject 1. Production deployments must move principal signing to client WebCrypto/passkey/HSM, enforce mTLS between services, add OAuth2/OIDC BFF auth and rate limiting, and keep `DEMO_MODE=false`.

### 5.3 Testing Strategy (Vitest + `supertest`, TDD)
1. **Unit tests (`trust-agent/src/envelopes.test.ts`, `reconcile.test.ts`, `key-registry.test.ts`, `co-sign.test.ts`):**
   - `buildMandateEnvelope`, `buildExternalConfirmationEnvelope`, strict `PaymentTerms` validation (rejecting extra keys, `<= 0`, `NaN`, >2 decimals), backward compatibility of existing envelopes.
   - `KeyRegistry` role binding, revoked-key rotation rejection, numeric timestamp comparison across ISO formats.
   - `verifyHandshake` rejecting same-DID intent+acceptance or wrong `target.did`.
   - All `reconcileChain` verdicts & security edge cases: `honest` (`MATCH`), `agent_swap` Passive (`DIVERGENCE_DETECTED` at `INTENT`), `agent_swap` Enforcement (`REJECTED_BY_POLICY`, `blocked_pre_execution: true`), `bank_swap` (`DIVERGENCE_DETECTED` at `EXTERNAL_SETTLEMENT`), `sent_only` (`UNCONFIRMED`), `no_confirmation` (`UNCONFIRMED`), `MANDATE_REPLAYED`, `MANDATE_EXPIRED` (including backdated `intent.timestamp` & invalid ISO), `args_hash` mismatch, single-signed `ExecutionEnvelope`, `EXECUTION_FAILED`, wrong-role/untrusted `executor_did` forgery, and `evaluateMandatePolicy`.
2. **Service integration tests (`supertest` + `tmpdir()`):**
   - `trust-agent-cloud/src/server.test.ts`: `POST /evidence` (valid, Bank-B forging `ExternalConfirmationEnvelope` → `403`, single-signed `ExecutionEnvelope` → `403`, `CoSignReceipt` → `400`, idempotent repeat `200`, conflict `409`), atomic `coSign` conflict `409`, `GET /reconcile-report/:traceId` (all verdicts + `404` + `trace_id === mandate_hash` isolation), durable `key_epochs` surviving simulated server restart + `POST /reset`, and `GET /verify-chain` green.
   - `external-bank/src/server.test.ts`: `GET /health`, `POST /settle` across all 5 scenarios (`DEMO_MODE=true`), `DEMO_MODE=false` rejecting non-honest scenarios `403`, invalid inputs `400`, direct witness submission verified.
   - `Bank-A/proxy` & `Bank-B/proxy` tests: `POST /payment-demo` (`Passive` & `Enforcement`), `Bank-B POST /executed` rejecting direct calls without `ACCEPTED` or with altered `payment` (`403`/`400`), `Bank-B POST /accept` verifying intent sig before `manualRejection` and ignoring `policy_mode` override when `DEMO_MODE=false`, plus full regression of existing suites.
3. **Build & Container Verification:**
   - `npm test` and `npm run build` across `trust-agent`, `trust-agent-cloud`, `external-bank`, `Bank-A/proxy`, `Bank-B/proxy`.
   - `npm run build` in `frontend`.
   - `docker compose config` validation.

---

## 6. Expected File Map

- **Modified:**
  - `trust-agent/src/crypto.ts` (`SignerRole` with `"principal" | "external_executor"`)
  - `trust-agent/src/key-registry.ts` (role binding, reject rotation of revoked DID, numeric ms comparison, `exportEpochs`/`loadEpochs`)
  - `trust-agent/src/co-sign.ts` (distinct proxy DIDs + `target.did` binding in `verifyHandshake`)
  - `trust-agent/src/envelopes.ts` (`PaymentTerms`, `validatePaymentTerms`, `toCents`, `MandateEnvelope`, `ExternalConfirmationEnvelope`, optional fields on `IntentEnvelope` & `ExecutionEnvelope`)
  - `trust-agent/src/trust-proxy.ts` (forward optional `_mandate_hash`, `_payment`, `_mandate`, `_policy_mode`, `_settlement_scenario`; verify intent sig/TTL/nonce before `manualRejection`)
  - `trust-agent/src/index.ts` (export new types, builders, validators, `reconcileChain`, `evaluateMandatePolicy`)
  - `trust-agent-cloud/src/db.ts`, `witness.ts`, `server.ts` (durable `key_epochs`, generalized hash-chained evidence, atomic `coSign`, `/evidence`, `/reconcile-report/:traceId`, `DEMO_MODE` gate)
  - `Bank-A/proxy/src/server.ts` (principal keypair + `POST /payment-demo`)
  - `Bank-B/proxy/src/server.ts` (`"execute_payment"` in `allowedTools`, deterministic mandate evaluation + single-use tracking in `/accept`, hardened `/executed` + single counter-sign + witness evidence + `external-bank /settle`, `DEMO_MODE` gate)
  - `frontend/src/hooks/useSSE.tsx`, `components/HandshakeVisualizer.tsx`, `components/DisputeConsole.tsx`
  - `docker-compose.yml`, `.env.example`
- **Created:**
  - `trust-agent/src/reconcile.ts` & `trust-agent/src/reconcile.test.ts`
  - `external-bank/` (`package.json`, `tsconfig.json`, `vitest.config.ts`, `Dockerfile`, `src/server.ts`, `src/server.test.ts`)
  - `frontend/src/components/PaymentDemoPanel.tsx` & `frontend/src/components/ReconcilePanel.tsx`
