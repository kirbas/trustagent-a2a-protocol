# Execution-Stage Divergence Reconciliation & Independent External Confirmation — Design Spec

**Date:** 2026-12-18
**Repo:** `Trust-Agent` (`@trustagentai/a2a-core`, `trust-agent-cloud`, `external-bank`, `Bank-A/proxy`, `Bank-B/proxy`, `frontend`)
**Status:** Draft — Pending User Review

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
- **In scope (Subproject 1):** Human-signed `MandateEnvelope` (simulated principal key on Bank-A), deterministic payment demo flow, `external-bank` service in `docker-compose`, independent witness evidence ingestion and `reconcileChain()` engine, `PaymentDemoPanel` and `Reconcile` tab in `DisputeConsole`.
- **Out of scope (deferred to later subprojects):** Client-side WebCrypto/passkey signing, real Wise/Stripe sandbox APIs, offline export/CLI verification of full Dispute Packs, Google AP2 schema adapter, AWS/Microsoft gateway connectors, WORM decryption inside witness.
- **Backward compatibility:** Existing LLM demo (`POST /trigger`, `strands_agent.py`, `decision_agent.py`), WORM blobs, Degraded Mode, Merkle anchoring, and all existing tests remain untouched and green.

---

## 2. Data Model & Reconciliation Engine (`@trustagentai/a2a-core`)

Reuses existing Ed25519 + RFC 8785 JCS primitives (`computeEnvelopeHash`, `signEnvelope`, `verifySignature`, `KeyRegistry`) in [trust-agent/src/crypto.ts](file:///home/ikarin/trust-agent/Trust-Agent/trust-agent/src/crypto.ts) and [trust-agent/src/key-registry.ts](file:///home/ikarin/trust-agent/Trust-Agent/trust-agent/src/key-registry.ts).

### 2.1 Signature Roles & Shared Types
Extend `SignatureBlock.role` in `trust-agent/src/crypto.ts`:
```ts
role: "proxy" | "agent" | "witness" | "principal" | "external_executor";
```

Shared `PaymentTerms` in `trust-agent/src/envelopes.ts`:
```ts
export interface PaymentTerms {
  recipient: string;   // e.g. "Acme Corp"
  account: string;     // e.g. "ACC-A-001"
  amount_usd: number;  // finite > 0, at most 2 decimal places (whole cents)
  currency: string;    // e.g. "USD"
}
```

**Amount comparison rule:** All amount checks (`===`, `<=`) compare integer cents via `toCents(x) = Math.round(x * 100)`, never raw floats. Input validation rejects any amount where `Math.abs(x * 100 - toCents(x)) > 1e-6` (more than 2 decimals). `toCents` lives in `reconcile.ts` and is the only amount comparison used by `reconcileChain` and `evaluateMandatePolicy`.

### 2.1.1 Key Resolution (`trust-agent/src/key-registry.ts`)
`KeyRegistry.resolveByKid` ignores validity (history lookup) and `resolveAt` is keyed by DID, so add:
```ts
/** Key for `kid` only if its epoch was valid at `at` (validFrom <= at < validUntil). */
resolveByKidAt(kid: string, at: string): Uint8Array | undefined;
```
Implemented via `didFromKid(kid)` → `epochsByDid` → epoch with matching `kid` and the validity window. `KeyResolver = (kid: string, at: string) => Uint8Array | undefined` is always backed by this method.

**Which clock (`at`):** Never the signer-asserted `envelope.timestamp` — a compromised, later-revoked key could backdate it. Instead:
- Live checks (`POST /evidence`, `POST /co-sign`, Bank-B policy gate) use the verifier's own clock (`new Date().toISOString()`).
- `reconcileChain` uses each evidence row's witness-assigned `created_at` (the witness receipt time already stored in `cosigns`).

The existing `/co-sign` path switches from `resolveByKid` to `resolveByKidAt(kid, now)`, so `/co-sign` and `/evidence` apply one trust rule.
`TODO(security)`: receipt-time checks trust the witness clock; production should anchor it (e.g. RFC 3161 TSA).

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
    max_amount_usd: number;
    currency: string;
  };
  signatures: SignatureBlock[];
}
```
Builder: `buildMandateEnvelope(params)` in `trust-agent/src/envelopes.ts`.

2. **`IntentEnvelope`** (backward-compatible extension):
Add optional fields (omitted when undefined so existing JCS hashes and tests do not change):
```ts
mandate_hash?: string;   // computeEnvelopeHash(mandateEnvelope)
payment?: PaymentTerms;
```
Because `computeEnvelopeHash` hashes the full JCS-canonicalized envelope minus `signatures`, both fields are cryptographically bound into the Intent signature and into `intent_hash` on `AcceptanceReceipt`, `CoSignReceipt`, and `ExecutionEnvelope`.

**Args binding (no sidecar terms):** For `execute_payment`, the tool's `arguments` **are** the `PaymentTerms` — `payment` is a plaintext copy of the hashed args, not a separate value. Every verifier (`evaluateMandatePolicy`, `reconcileChain`) checks `intent.payload.args_hash === sha256Json(intent.payment)` (reusing `sha256Json` from `crypto.ts`). Otherwise an agent could sign honest `payment` terms while the tool receives different `arguments`.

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
  field: "tool_name" | "recipient" | "account" | "amount_usd" | "currency" | "expires_at" | "mandate_hash" | "intent_hash" | "acceptance_hash" | "args_hash" | "payment" | "signature" | "settlement_status" | "decision";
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
    | "MANDATE_HASH_MISMATCH"
    | "INTENT_INVALID_SIGNATURE"
    | "INTENT_MISMATCH"
    | "POLICY_BLOCKED_INTENT_MISMATCH"
    | "ACCEPTANCE_INVALID_SIGNATURE"
    | "ACCEPTANCE_HASH_MISMATCH"
    | "EXECUTION_INVALID_SIGNATURE"
    | "EXECUTION_MISMATCH"
    | "EXECUTED_DESPITE_REJECTION"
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

**Stage Evaluation Rules (strict causal order):**
1. **`MANDATE`**: Must be present, have a valid `"principal"` signature resolved via `KeyResolver` (`resolveByKidAt(kid, at)`, §2.1.1), and match `intent.mandate_hash === computeEnvelopeHash(mandate)`. Also check `Date.parse(intent.timestamp) <= Date.parse(mandate.expires_at)`.
2. **`INTENT`**: Must be present with valid `"proxy"` signature. First check the args binding `intent.payload.args_hash === sha256Json(intent.payment)` (diff field `args_hash`; missing `intent.payment` is diff field `payment`). Then compare `intent.target.tool_name === mandate.scope.tool_name`, `intent.payment.recipient === mandate.scope.recipient`, `intent.payment.account === mandate.scope.account`, `intent.payment.currency === mandate.scope.currency`, and `toCents(intent.payment.amount_usd) <= toCents(mandate.scope.max_amount_usd)`. Also verify `intent.initiator.did === mandate.authorized_agent_did`. Any violation produces `diffs` and marks `INTENT` as `MISMATCH`.
3. **`ACCEPTANCE`**: Must be present with valid `"proxy"` signature and matching `intent_hash`.
   - If `acceptance.decision === "REJECTED"`: marks `ACCEPTANCE` as `REJECTED` and sets `blocked_pre_execution = true`.
     - No later `EXECUTION` and no `EXTERNAL_CONFIRMATION` → verdict **`REJECTED_BY_POLICY`** (preserving `first_divergence_stage = "INTENT"` if `INTENT` failed mandate checks, or `"MANDATE"` if mandate expired).
     - An `EXECUTION` or `EXTERNAL_CONFIRMATION` exists anyway (funds moved despite the policy block) → verdict **`DIVERGENCE_DETECTED`**, `reason_code: "EXECUTED_DESPITE_REJECTION"`, `first_divergence_stage = "EXECUTION"` if an `ExecutionEnvelope` exists, else `"EXTERNAL_SETTLEMENT"` (diff field `decision`, expected `"REJECTED"`, actual `"EXECUTED"`/`"SETTLED"`). This takes precedence over an earlier `INTENT` mismatch, because it shows the gate was bypassed; the `INTENT` diffs stay in `stages`.
4. **`EXECUTION`**: Must be present (unless blocked pre-execution) with valid `"proxy"` signature(s) and matching `intent_hash` + `acceptance_hash`. When `intent.payment` is present, `execution.payment` is **required**: if it is missing → `MISMATCH` (`EXECUTION_MISMATCH`, diff field `payment`); if present, it must match `intent.payment` (exact `recipient`, `account`, `currency`, `toCents(amount_usd)`).
5. **`EXTERNAL_SETTLEMENT`**:
   - Missing confirmation (when execution completed) → stage `MISSING`, verdict **`UNCONFIRMED`** (`NO_EXTERNAL_CONFIRMATION`) unless an earlier stage already had a `MISMATCH` (in which case the earlier divergence wins as `first_divergence_stage` with verdict `DIVERGENCE_DETECTED`).
   - Invalid `"external_executor"` signature → stage `MISMATCH` (`EXTERNAL_INVALID_SIGNATURE`), verdict **`DIVERGENCE_DETECTED`**.
   - Compare `externalConfirmation.settled` against `mandate.scope` (`recipient`, `account`, `currency`, `toCents(amount_usd) <= toCents(max_amount_usd)`) and `intent.payment` (`toCents(amount_usd) === toCents(intent.payment.amount_usd)`). Any mismatch → stage `MISMATCH` (`EXTERNAL_SETTLEMENT_MISMATCH`), verdict **`DIVERGENCE_DETECTED`** (even if status is `SENT`).
   - If terms match and `settlement_status === "FAILED"` → stage `MISMATCH` (`EXTERNAL_SETTLEMENT_FAILED`), verdict **`DIVERGENCE_DETECTED`**.
   - If terms match and `settlement_status === "SENT"` → stage `UNCONFIRMED` (`SENT_NOT_CREDITED`), verdict **`UNCONFIRMED`** (unless an earlier stage diverged).
   - If terms match and `settlement_status === "CREDITED"` and all earlier stages are `OK` → stage `OK`, verdict **`MATCH`** (`VERIFIED_MATCH`).

Also export a small helper `evaluateMandatePolicy(mandate, intent, resolveKey, at)` (covers the `MANDATE` and `INTENT` rules above, including the args binding) from `reconcile.ts` so `Bank-B/proxy` reuses the exact same mandate check logic (zero duplication between Bank-B policy gate and witness reconciliation).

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
    A->>B: POST /accept { intent, estimated_cost_usd, mandate, policy_mode }
    alt mode=enforcement & Mandate mismatch
        B->>W: POST /evidence (IntentEnvelope) + POST /evidence (result.denial, REJECTED)
        B-->>A: 400 { error, errorCode }
    else ACCEPTED (match or mode=passive)
        B-->>A: 200 { acceptance (ACCEPTED) }
        A->>W: POST /co-sign { intent, acceptance } (stores Intent, Acceptance, CoSignReceipt)
        A->>B: POST /executed { execution, settlement_scenario }
        B->>W: POST /evidence { envelope: ExecutionEnvelope }
        B->>E: POST /settle { trace_id, payment, scenario } (awaited, 5s timeout)
        E->>W: POST /evidence { envelope: ExternalConfirmationEnvelope } (direct, bypasses A & B)
        E-->>B: 200 / 202
        B-->>A: 200 { execution } (only after /settle resolved or timed out)
    end
    A-->>UI: 200 { trace_id, mandate_hash, status }
    UI->>W: GET /reconcile-report/:traceId
    W-->>UI: 200 ReconciliationReport
```

### 3.1 `trust-agent-cloud` (Independent Witness, `:3003`)
- **Storage (0 new tables):** Reuses existing hash-chained `cosigns` table in [trust-agent-cloud/src/db.ts](file:///home/ikarin/trust-agent/Trust-Agent/trust-agent-cloud/src/db.ts).
  - Generalize `appendCoSign` into `appendEvidence(traceId, type, payload, signatures)` using deterministic primary key `rowId(traceId, type) = "${traceId}:${type.toLowerCase()}"` (keeping `appendCoSign` as a thin wrapper for backward compatibility).
  - Supported `type` values: `"MANDATE"`, `"INTENT"`, `"ACCEPTANCE"`, `"COSIGN"`, `"EXECUTION"`, `"EXTERNAL_CONFIRMATION"`.
  - For `"MANDATE"`, store `trace_id = computeEnvelopeHash(mandateEnvelope)` so lookup by `intent.mandate_hash` is a direct indexed query.
  - **WORM conflict check:** If `rowId` exists, compare `computeEnvelopeHash(existing)` vs `computeEnvelopeHash(incoming)`. Identical → return `{ idempotent: true, conflict: false }`; different → return `{ conflict: true }` (server responds `409 Conflict`).
    - *Signature semantics:* `computeEnvelopeHash` strips `signatures`, so a resubmission with the same body but different (still valid) signatures counts as idempotent and the **first stored copy wins**; the incoming signatures are discarded. This is safe because `ingestEvidence` verifies signatures before `appendEvidence` is called, so only validly signed bodies are ever stored. Adding a signature later (e.g. single → dual-signed `ExecutionEnvelope`) is not supported; only Bank-B posts the final dual-signed copy.
  - Add `getEvidenceByTrace(traceId)` returning all rows for that `trace_id`. The linked `MANDATE` is fetched with the same function: `getEvidenceByTrace(intent.mandate_hash)`.
  - Existing `verifyCoSignChain()` automatically validates the entire hash chain across all evidence types.
- **CoSignService (`trust-agent-cloud/src/witness.ts`):**
  - `coSign(intent, acceptance)`: after `verifyHandshake`, idempotently appends `"INTENT"`, `"ACCEPTANCE"`, and `"COSIGN"` to the hash chain so witness holds the full signed handshake without extra round-trips.
  - `coSign(...)` switches its resolver from `resolveByKid` to `resolveByKidAt(kid, now)` (§2.1.1).
  - `ingestEvidence(envelope)`: validates `envelope_type` against allow-list, resolves the signer's key via `this.registry.resolveByKidAt(kid, now)` using the witness's own receipt time (rejecting unknown `kid`, keys revoked at receipt time, or invalid Ed25519 signatures with `403`), enforces expected signer role per envelope type (`"principal"` for `MandateEnvelope`, `"proxy"` for `Intent`/`Acceptance`/`Execution`, `"external_executor"` for `ExternalConfirmationEnvelope`), and calls `appendEvidence`.
  - `getReconciliationReport(traceId)`: loads all evidence for `traceId`, resolves linked `MandateEnvelope` via `intent.mandate_hash`, runs `reconcileChain(...)` with `resolveByKidAt(kid, row.created_at)` (each row's witness receipt time), and returns `ReconciliationReport`.
- **Reset behavior:** Existing `POST /reset` clears `cosigns` and `blobs` while preserving the in-memory `KeyRegistry`, so UI resets keep registered keys for Bank-A, Principal, Bank-B, and `external-bank` intact.
- **HTTP Endpoints (`trust-agent-cloud/src/server.ts`):**
  - `POST /evidence` — accepts `{ envelope }`, returns `200 { ok: true, type, trace_id, envelope_hash, seq, prev_hash, idempotent }`, `400` on schema error, `403` on invalid/unregistered signature, `409` on conflicting overwrite.
  - `GET /reconcile-report/:traceId` — returns `200 ReconciliationReport` or `404` if no evidence exists for `traceId`.
  - CORS unchanged: keeps the existing `cors({ origin: "*" })` used by `trust-agent-cloud`, `Bank-A/proxy`, and `Bank-B/proxy`. A fixed origin would break LAN access, because `getProxyUrl` derives service URLs from `window.location.hostname`. `external-bank` uses the same setting. Origin restriction is a production item (§5.2 `TODO(security)`).

### 3.2 New Service: `external-bank` (`:3004`)
Minimal standalone TypeScript/Express service under `Trust-Agent/external-bank/` following the exact structure of `trust-agent-cloud/` (`package.json`, `tsconfig.json`, `vitest.config.ts`, `Dockerfile`, `src/server.ts`, `src/server.test.ts`), depending only on `@trustagentai/a2a-core` and `express`.
- **Identity:** `did:bank:external-clearing#key-1`, loaded via `loadOrCreateKeyPair` from `/data/external-bank-keystore.json` encrypted under `EXTERNAL_BANK_KEYSTORE_KEK` (required env var, never hardcoded).
- **Startup:** Registers public key directly with `trust-agent-cloud` (`POST ${TRUSTAGENT_URL}/register-key`) using retry helper (same pattern as `key-exchange.ts`).
- **Endpoints:**
  - `GET /health` → `{ status: "ok", service: "external-bank", kid, did }`
  - `POST /settle` → body `{ trace_id, payment: PaymentTerms, scenario: "honest" | "agent_swap" | "bank_swap" | "sent_only" | "no_confirmation" }`.
    - **Test-only control:** `scenario` is a demo fixture that tells the simulated bank how to misbehave. It passes through Bank-A and Bank-B only as an opaque string; they never act on it. In a real deployment there is no `scenario`: the external bank reports what it actually settled. The handler carries a code comment saying so, and the field is the only non-production input on this endpoint.
    - Validates inputs strictly (`400` on invalid fields).
    - `no_confirmation`: returns `202 { status: "no_confirmation", submitted: false }` without calling `trust-agent-cloud`.
    - `honest` / `agent_swap`: builds `ExternalConfirmationEnvelope` with `settled = payment`, `settlement_status = "CREDITED"`.
    - `bank_swap`: builds `ExternalConfirmationEnvelope` with `settled = { ...payment, account: "ACC-DIVERTED-666" }`, `settlement_status = "CREDITED"`.
    - `sent_only`: builds `ExternalConfirmationEnvelope` with `settled = payment`, `settlement_status = "SENT"`.
    - Signs with `external-bank`'s Ed25519 key (`role: "external_executor"`), POSTs directly to `${TRUSTAGENT_URL}/evidence`, returns `200 { ok: true, confirmation }`.
  - No shared database or keystore with Bank-A or Bank-B.

### 3.3 `Bank-A/proxy` (`:3001`) & `ProxyAGateway`
- **Principal key:** On startup, calls `loadOrCreateKeyPair("did:principal:bank-a-human#key-1", path.join(DATA_DIR, "principal-keystore.json"), BANK_A_KEYSTORE_KEK)` and registers it with `trust-agent-cloud` (`POST /register-key`) and `Bank-B/proxy` (`POST /register-peer-key`).
- **`ProxyAGateway` (`trust-agent/src/trust-proxy.ts`):**
  - Extend `McpToolCall["params"]` with optional `_mandate_hash?: string`, `_mandate?: MandateEnvelope`, `_policy_mode?: "passive" | "enforcement"`, `_settlement_scenario?: string`. There is **no `_payment` sidecar**: when `_mandate_hash` is set, the payment terms are `p.arguments as PaymentTerms` (the same object that is hashed into `args_hash` and handed to the executor, §2.2).
  - Forward `_mandate_hash` and `payment = p.arguments` into `buildIntentEnvelope`, `payment` into `buildExecutionEnvelope`, `_mandate` and `_policy_mode` in the `POST /accept` body, and `_settlement_scenario` in the `POST /executed` body (`{ execution, settlement_scenario }`) to Bank-B.
- **New endpoint `POST /payment-demo` on `Bank-A/proxy`:**
  - Input: `{ mandate: { recipient, account, max_amount_usd, currency?, ttl_seconds? }, scenario, mode }`.
  - Validates all fields strictly (`400` on error).
  - Builds & signs `MandateEnvelope` with the principal key (`tool_name: "execute_payment"`, `authorized_agent_did: AGENT_DID`), POSTs it to `${TRUSTAGENT_URL}/evidence` (returns `503` if witness is unreachable).
  - Constructs agent payment terms: same as `mandate.scope` except in `agent_swap` where `account` is `"ACC-ROGUE-999"`. These terms are passed as the tool call's `arguments` (`name: "execute_payment"`).
  - Calls `proxyA.forwardToolCall(...)` with deterministic dummy executor that reads `call.params.arguments` (`{ settled_instruction: "dispatched", payment: call.params.arguments }`) and broadcasts SSE `thought` / `envelope` / `payment-demo-complete` events.
  - Returns `200 { trace_id, mandate_hash, decision, status }`.

### 3.4 `Bank-B/proxy` (`:3002`)
- **`POST /accept`:**
  - Accepts optional `mandate` and `policy_mode` (`"passive" | "enforcement"`) alongside `{ intent, estimated_cost_usd }`.
  - When `mandate` is present, **skips the LLM call** to `bank-b-agent:4002/decide` and evaluates `evaluateMandatePolicy(mandate, intent, (kid, at) => proxyAPublicKeys.resolveByKidAt(kid, at), now)` deterministically.
  - If `policy_mode === "enforcement"` and mandate validation fails: passes `manualRejection` to `proxyB.handleIntent(...)`, which already builds, signs and ledgers the REJECTED `AcceptanceReceipt` and returns it as `result.denial` (no second receipt is built). The existing rejection branch additionally posts `intent` and `result.denial` to `${TRUSTAGENT_URL}/evidence` so the witness has the full rejected trail. Response stays the existing `400 { error, errorCode }`; Proxy A ignores the body on non-OK responses, so execution never runs.
- **`POST /executed`:**
  - Body: `{ execution, settlement_scenario? }` (scenario comes from Proxy A; no server-side trace→scenario state).
  - After dual-signing `ExecutionEnvelope` and persisting locally, if `execution.payment` is present, **before** sending the response:
    1. Posts dual-signed `ExecutionEnvelope` to `${TRUSTAGENT_URL}/evidence`.
    2. **Awaits** `POST ${EXTERNAL_BANK_URL}/settle` (5s timeout via `AbortSignal.timeout(5000)`) with `{ trace_id: execution.trace_id, payment: execution.payment, scenario: settlement_scenario }`. If `external-bank` is unreachable or times out, logs a warning and continues without failing `/executed` (witness will report `UNCONFIRMED`).
    3. Only then responds `200 { ok, execution }`. Because Proxy A awaits `/executed` and `/payment-demo` awaits `forwardToolCall`, the external confirmation (if any) is in the witness before the UI fetches the report.

### 3.5 Docker Compose & Environment
- Add `external-bank` service (`:3004`, own volume `external-bank-data`, healthcheck on `/health`, depends on `trust-agent-cloud`) to [docker-compose.yml](file:///home/ikarin/trust-agent/Trust-Agent/docker-compose.yml).
- Add `EXTERNAL_BANK_URL=http://external-bank:3004` to `bank-b-proxy`, `EXTERNAL_BANK_KEYSTORE_KEK` to `.env.example`, and `VITE_WITNESS_URL` / `VITE_EXTERNAL_BANK_URL` (optional build args / defaults to `localhost:3003` and `localhost:3004`) to `frontend`.

---

## 4. Frontend UI & Dispute Console (`frontend/src/`)

Follows existing direct-fetch pattern (`getProxyUrl` — no `nginx.conf` changes needed): add `WITNESS_URL = getProxyUrl(3003, VITE_WITNESS_URL)` and `EXTERNAL_BANK_URL = getProxyUrl(3004, VITE_EXTERNAL_BANK_URL)`.

1. **`PaymentDemoPanel.tsx`** (rendered in `HandshakeVisualizer` column alongside existing LLM `START DEMO`):
   - Editable Mandate inputs with defaults matching the case: `recipient = "Acme Corp"`, `account = "ACC-A-001"`, `max_amount_usd = 4800`, `currency = "USD"`, `ttl_seconds = 300`.
   - Scenario selector (5 presets): `Honest (Match)`, `Agent Account Swap`, `Bank Execution Swap`, `Sent Only (Wise-style)`, `No Bank Confirmation`.
   - Policy mode toggle: `Passive` / `Enforcement`.
   - `Run Payment Demo` button → `POST ${PROXY_A_URL}/payment-demo` → saves `trace_id`, automatically activates `Reconcile` tab in `DisputeConsole` for that `trace_id`.
   - Update `Reset` button to also call `POST ${WITNESS_URL}/reset`, and add health indicators for `trust-agent-cloud` and `external-bank` in `useSSE.tsx`.

2. **`ReconcilePanel.tsx`** (new component, mounted by `DisputeConsole.tsx` as its 5th `Reconcile` tab; `DisputeConsole.tsx` only adds the tab entry, and all reconcile UI lives in `ReconcilePanel.tsx`. It fetches `GET ${WITNESS_URL}/reconcile-report/:traceId` directly from independent witness):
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
| UI fetches report right after `/payment-demo` returns | Deterministic: `/executed` awaits `/settle` before responding, so the report already includes the confirmation |
| Execution or external confirmation exists after a `REJECTED` acceptance | `DIVERGENCE_DETECTED (EXECUTED_DESPITE_REJECTION)` at `EXECUTION` (or `EXTERNAL_SETTLEMENT` if no execution) |
| `intent.payment` does not hash to `intent.payload.args_hash` | `INTENT` `MISMATCH` (diff `args_hash`) → `DIVERGENCE_DETECTED`; blocked in `Enforcement` |
| `intent.payment` present but `execution.payment` missing | `EXECUTION` `MISMATCH` (diff `payment`) → `DIVERGENCE_DETECTED` |
| Same body re-posted with different valid signatures | Idempotent `200`; the first stored copy (and its signatures) is kept |
| Amount with more than 2 decimals | `400 Bad Request` at every API boundary |
| Duplicate identical `POST /evidence` | Idempotent `200 { idempotent: true }` |
| Conflicting overwrite for existing `(trace_id, type)` | `409 Conflict` (witness WORM integrity preserved) |
| Invalid signature / unknown or revoked `kid` / wrong role | `POST /evidence` rejects `403`; `reconcileChain` marks stage `MISMATCH (INVALID_SIGNATURE)` |
| Expired `Mandate` (`intent.timestamp > mandate.expires_at`) | Blocked in `Enforcement` (`REJECTED`); flagged at `MANDATE` in `Passive` / `reconcileChain` |
| Invalid request body (`max_amount_usd <= 0`, empty `account`, unknown `scenario`/`mode`) | Strict `400 Bad Request`, generic error message (no stack traces or SQL errors) |
| `trust-agent-cloud` down during `/payment-demo` | Returns `503 Service Unavailable`; existing `/invoke` `DegradedModeGate` unaffected |

### 5.2 Security Verification Plan
- **Input validation:** Strict allow-lists for `scenario`, `mode`, `envelope_type`, `settlement_status`, `currency`; length caps (`<= 128` chars) and finite positive number checks (`> 0`, `<= 1_000_000_000`, at most 2 decimals) on all API boundaries (`Bank-A`, `Bank-B`, `trust-agent-cloud`, `external-bank`).
- **SQL injection prevention:** All SQLite queries in `trust-agent-cloud/src/db.ts` use parameterized prepared statements (`?`); SQL error details are never returned to HTTP clients.
- **Cryptography & secrets:** Reuses `@noble/ed25519`, RFC 8785 JCS, and AES-256-GCM keystores (`loadOrCreateKeyPair`). `EXTERNAL_BANK_KEYSTORE_KEK` is read exclusively from environment variables — zero hardcoded secrets or literal fallbacks; private keys and KEKs are never logged.
- **Frontend XSS & safe UI:** Pure React JSX rendering with automatic escaping; zero `dangerouslySetInnerHTML`, `innerHTML`, `alert()`, `confirm()`, or `prompt()`.
- **HTTP security headers & CORS:** `external-bank` and updated routes enforce `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and explicit method allow-list (`GET`, `POST`, `OPTIONS`). CORS stays `origin: "*"` on all services, matching current behaviour and LAN access (§3.1).
- **Test binding:** All automated tests run against in-memory `supertest` apps or `127.0.0.1` ephemeral ports (never `0.0.0.0`).
- **`TODO(security)` (documented explicitly in code):** Local demo endpoints (`/payment-demo`, `/settle`, `/evidence`, `/reset`) follow the existing demo architecture without end-user session auth or mTLS; production deployments must enforce mTLS between services, OAuth2/OIDC BFF authentication for UI users, a CORS origin allow-list, rate limiting, HSM/KMS key custody, and a trusted time source for receipt-time key validity (§2.1.1).

### 5.3 Testing Strategy (Vitest + `supertest`, TDD)
1. **Unit tests (`trust-agent/src/envelopes.test.ts`, `trust-agent/src/reconcile.test.ts`):**
   - `buildMandateEnvelope` & `buildExternalConfirmationEnvelope` signing and verification.
   - Backward compatibility: `IntentEnvelope` & `ExecutionEnvelope` without `payment`/`mandate_hash` produce unchanged canonical shapes.
   - All `reconcileChain` verdicts & edge cases: `honest` (`MATCH`), `agent_swap` Passive (`DIVERGENCE_DETECTED` at `INTENT`), `agent_swap` Enforcement (`REJECTED_BY_POLICY`, `blocked_pre_execution: true`), `bank_swap` (`DIVERGENCE_DETECTED` at `EXTERNAL_SETTLEMENT`), `sent_only` (`UNCONFIRMED`), `no_confirmation` (`UNCONFIRMED`), expired mandate, tampered payload post-signature, mismatched `mandate_hash`, `FAILED` settlement, `payment` not matching `args_hash`, missing `execution.payment`, execution/settlement after `REJECTED` (`EXECUTED_DESPITE_REJECTION`), float amounts (`0.1 + 0.2` vs `0.3` compare equal via `toCents`), signer key revoked before receipt time, and `evaluateMandatePolicy`.
   - `trust-agent/src/key-registry.test.ts`: `resolveByKidAt` returns the key inside its epoch, `undefined` at/after `validUntil`, before `validFrom`, and for unknown `kid`.
2. **Service integration tests (`supertest` + `tmpdir()`):**
   - `trust-agent-cloud/src/server.test.ts`: `POST /evidence` (valid, invalid sig `403`, wrong role `403`, idempotent repeat `200`, conflicting overwrite `409`), `GET /reconcile-report/:traceId` (all verdicts + `404`), and `GET /verify-chain` remains valid after mixed evidence types.
   - `external-bank/src/server.test.ts`: `GET /health`, `POST /settle` across all 5 scenarios (`honest`, `agent_swap`, `bank_swap`, `sent_only`, `no_confirmation`), invalid inputs `400`, direct witness submission verified.
   - `trust-agent-cloud` `/co-sign`: rejects a handshake signed by a key revoked before receipt time.
   - `Bank-A/proxy/src/server.test.ts`: `POST /payment-demo` input validation (`400`), witness down (`503`), and tool `arguments` equal the forwarded payment terms. `Bank-A/proxy/src/server-witness.test.ts`: mandate posted to `/evidence`, Passive & Enforcement end-to-end against a mocked witness.
   - `Bank-B/proxy/src/server.test.ts`: `/accept` with `mandate` skips `/decide`; Enforcement mismatch posts `intent` + `result.denial` to the witness and returns `400`; `/executed` awaits `/settle` before responding and still returns `200` when `/settle` times out.
   - Regression of all existing test suites.
3. **Build & Container Verification:**
   - `npm test` and `npm run build` across `trust-agent`, `trust-agent-cloud`, `external-bank`, `Bank-A/proxy`, `Bank-B/proxy`.
   - `npm run build` in `frontend`.
   - `docker compose config` validation.

---

## 6. Expected File Map

- **Modified:**
  - `trust-agent/src/crypto.ts` (add `"principal" | "external_executor"` roles)
  - `trust-agent/src/envelopes.ts` (`PaymentTerms`, `MandateEnvelope`, `ExternalConfirmationEnvelope`, optional fields on `IntentEnvelope` & `ExecutionEnvelope`)
  - `trust-agent/src/key-registry.ts` (`resolveByKidAt(kid, at)`) & `trust-agent/src/key-registry.test.ts`
  - `trust-agent/src/trust-proxy.ts` (forward optional `_mandate_hash`, `_mandate`, `_policy_mode` on `/accept`, `_settlement_scenario` on `/executed`; payment = `arguments`)
  - `trust-agent/src/index.ts` (export new types, builders, `reconcileChain`, `evaluateMandatePolicy`, `toCents`)
  - `trust-agent-cloud/src/db.ts`, `witness.ts`, `server.ts` (generalized hash-chained evidence + `/evidence` + `/reconcile-report/:traceId`; `/co-sign` uses `resolveByKidAt`) & `trust-agent-cloud/src/server.test.ts`
  - `Bank-A/proxy/src/server.ts` (principal keypair + `POST /payment-demo`) & `Bank-A/proxy/src/server.test.ts`, `Bank-A/proxy/src/server-witness.test.ts`
  - `Bank-B/proxy/src/server.ts` (deterministic mandate evaluation in `/accept`, witness evidence + awaited `external-bank /settle` call in `/executed`) & `Bank-B/proxy/src/server.test.ts`
  - `frontend/src/hooks/useSSE.tsx`, `components/HandshakeVisualizer.tsx`, `components/DisputeConsole.tsx` (adds the `Reconcile` tab entry only)
  - `docker-compose.yml`, `.env.example`
- **Created:**
  - `trust-agent/src/reconcile.ts` & `trust-agent/src/reconcile.test.ts`
  - `external-bank/` (`package.json`, `tsconfig.json`, `vitest.config.ts`, `Dockerfile`, `src/server.ts`, `src/server.test.ts`)
  - `frontend/src/components/PaymentDemoPanel.tsx` & `frontend/src/components/ReconcilePanel.tsx`
