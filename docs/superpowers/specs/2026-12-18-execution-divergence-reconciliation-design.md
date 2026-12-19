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
  amount_usd: number;  // finite > 0
  currency: string;    // e.g. "USD"
}
```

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
  field: "tool_name" | "recipient" | "account" | "amount_usd" | "currency" | "expires_at" | "mandate_hash" | "intent_hash" | "acceptance_hash" | "signature" | "settlement_status";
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
1. **`MANDATE`**: Must be present, have a valid `"principal"` signature resolved via `KeyResolver` (`(kid: string, timestamp?: string) => Uint8Array | undefined` — looks up `kid` in `KeyRegistry` and rejects keys whose epoch has `validUntil !== null && timestamp >= validUntil`), and match `intent.mandate_hash === computeEnvelopeHash(mandate)`. Also check `Date.parse(intent.timestamp) <= Date.parse(mandate.expires_at)`.
2. **`INTENT`**: Must be present with valid `"proxy"` signature. Compare `intent.target.tool_name === mandate.scope.tool_name`, `intent.payment.recipient === mandate.scope.recipient`, `intent.payment.account === mandate.scope.account`, `intent.payment.currency === mandate.scope.currency`, and `intent.payment.amount_usd <= mandate.scope.max_amount_usd`. Also verify `intent.initiator.did === mandate.authorized_agent_did`. Any violation produces `diffs` and marks `INTENT` as `MISMATCH`.
3. **`ACCEPTANCE`**: Must be present with valid `"proxy"` signature and matching `intent_hash`.
   - If `acceptance.decision === "REJECTED"`: marks `ACCEPTANCE` as `REJECTED`, sets `blocked_pre_execution = true`, and if no later execution/external confirmation exists, resolves verdict to **`REJECTED_BY_POLICY`** (preserving `first_divergence_stage = "INTENT"` if `INTENT` failed mandate checks, or `"MANDATE"` if mandate expired).
4. **`EXECUTION`**: Must be present (unless blocked pre-execution) with valid `"proxy"` signature(s) and matching `intent_hash` + `acceptance_hash`. If `execution.payment` is present, verify it matches `intent.payment` (exact `recipient`, `account`, `amount_usd`, `currency`).
5. **`EXTERNAL_SETTLEMENT`**:
   - Missing confirmation (when execution completed) → stage `MISSING`, verdict **`UNCONFIRMED`** (`NO_EXTERNAL_CONFIRMATION`) unless an earlier stage already had a `MISMATCH` (in which case the earlier divergence wins as `first_divergence_stage` with verdict `DIVERGENCE_DETECTED`).
   - Invalid `"external_executor"` signature → stage `MISMATCH` (`EXTERNAL_INVALID_SIGNATURE`), verdict **`DIVERGENCE_DETECTED`**.
   - Compare `externalConfirmation.settled` against `mandate.scope` (`recipient`, `account`, `currency`, `amount_usd <= max_amount_usd`) and `intent.payment` (`amount_usd === intent.payment.amount_usd`). Any mismatch → stage `MISMATCH` (`EXTERNAL_SETTLEMENT_MISMATCH`), verdict **`DIVERGENCE_DETECTED`** (even if status is `SENT`).
   - If terms match and `settlement_status === "FAILED"` → stage `MISMATCH` (`EXTERNAL_SETTLEMENT_FAILED`), verdict **`DIVERGENCE_DETECTED`**.
   - If terms match and `settlement_status === "SENT"` → stage `UNCONFIRMED` (`SENT_NOT_CREDITED`), verdict **`UNCONFIRMED`** (unless an earlier stage diverged).
   - If terms match and `settlement_status === "CREDITED"` and all earlier stages are `OK` → stage `OK`, verdict **`MATCH`** (`VERIFIED_MATCH`).

Also export a small helper `evaluateMandatePolicy(mandate, intent, resolveKey)` from `reconcile.ts` so `Bank-B/proxy` reuses the exact same mandate check logic (zero duplication between Bank-B policy gate and witness reconciliation).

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
    A->>B: POST /accept { intent, estimated_cost_usd, mandate, policy_mode, settlement_scenario }
    alt mode=enforcement & Mandate mismatch
        B->>W: POST /evidence (IntentEnvelope) + POST /evidence (AcceptanceReceipt REJECTED)
        B-->>A: 400 { error, errorCode, acceptance (REJECTED) }
    else ACCEPTED (match or mode=passive)
        B-->>A: 200 { acceptance (ACCEPTED) }
        A->>W: POST /co-sign { intent, acceptance } (stores Intent, Acceptance, CoSignReceipt)
        A->>B: POST /executed { execution }
        B->>W: POST /evidence { envelope: ExecutionEnvelope }
        B->>E: POST /settle { trace_id, payment, scenario }
        E->>W: POST /evidence { envelope: ExternalConfirmationEnvelope } (direct, bypasses A & B)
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
  - Add `getEvidenceByTrace(traceId)` returning all rows for that `trace_id` plus `getEvidenceById(id)` for fetching the linked `MANDATE`.
  - Existing `verifyCoSignChain()` automatically validates the entire hash chain across all evidence types.
- **CoSignService (`trust-agent-cloud/src/witness.ts`):**
  - `coSign(intent, acceptance)`: after `verifyHandshake`, idempotently appends `"INTENT"`, `"ACCEPTANCE"`, and `"COSIGN"` to the hash chain so witness holds the full signed handshake without extra round-trips.
  - `ingestEvidence(envelope)`: validates `envelope_type` against allow-list, resolves the signer's key in `this.registry` (rejecting unknown `kid`, revoked keys where `validUntil !== null && envelope.timestamp >= validUntil`, or invalid Ed25519 signatures with `403`), enforces expected signer role per envelope type (`"principal"` for `MandateEnvelope`, `"proxy"` for `Intent`/`Acceptance`/`Execution`, `"external_executor"` for `ExternalConfirmationEnvelope`), and calls `appendEvidence`.
  - `getReconciliationReport(traceId)`: loads all evidence for `traceId`, resolves linked `MandateEnvelope` via `intent.mandate_hash`, runs `reconcileChain(...)` using the same active-at-timestamp `KeyRegistry` resolver, and returns `ReconciliationReport`.
- **Reset behavior:** Existing `POST /reset` clears `cosigns` and `blobs` while preserving the in-memory `KeyRegistry`, so UI resets keep registered keys for Bank-A, Principal, Bank-B, and `external-bank` intact.
- **HTTP Endpoints (`trust-agent-cloud/src/server.ts`):**
  - `POST /evidence` — accepts `{ envelope }`, returns `200 { ok: true, type, trace_id, envelope_hash, seq, prev_hash, idempotent }`, `400` on schema error, `403` on invalid/unregistered signature, `409` on conflicting overwrite.
  - `GET /reconcile-report/:traceId` — returns `200 ReconciliationReport` or `404` if no evidence exists for `traceId`.
  - CORS middleware aligned with frontend origin (`CORS_ORIGIN` env var, defaulting to `http://localhost:3000` for local dev).

### 3.2 New Service: `external-bank` (`:3004`)
Minimal standalone TypeScript/Express service under `Trust-Agent/external-bank/` following the exact structure of `trust-agent-cloud/` (`package.json`, `tsconfig.json`, `vitest.config.ts`, `Dockerfile`, `src/server.ts`, `src/server.test.ts`), depending only on `@trustagentai/a2a-core` and `express`.
- **Identity:** `did:bank:external-clearing#key-1`, loaded via `loadOrCreateKeyPair` from `/data/external-bank-keystore.json` encrypted under `EXTERNAL_BANK_KEYSTORE_KEK` (required env var, never hardcoded).
- **Startup:** Registers public key directly with `trust-agent-cloud` (`POST ${TRUSTAGENT_URL}/register-key`) using retry helper (same pattern as `key-exchange.ts`).
- **Endpoints:**
  - `GET /health` → `{ status: "ok", service: "external-bank", kid, did }`
  - `POST /settle` → body `{ trace_id, payment: PaymentTerms, scenario: "honest" | "agent_swap" | "bank_swap" | "sent_only" | "no_confirmation" }`.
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
  - Extend `McpToolCall["params"]` with optional `_mandate_hash?: string`, `_payment?: PaymentTerms`, `_mandate?: MandateEnvelope`, `_policy_mode?: "passive" | "enforcement"`, `_settlement_scenario?: string`.
  - Forward `_mandate_hash` and `_payment` into `buildIntentEnvelope`, `_payment` into `buildExecutionEnvelope`, and `_mandate`, `_policy_mode`, `_settlement_scenario` in the `POST /accept` body to Bank-B.
- **New endpoint `POST /payment-demo` on `Bank-A/proxy`:**
  - Input: `{ mandate: { recipient, account, max_amount_usd, currency?, ttl_seconds? }, scenario, mode }`.
  - Validates all fields strictly (`400` on error).
  - Builds & signs `MandateEnvelope` with the principal key (`tool_name: "execute_payment"`, `authorized_agent_did: AGENT_DID`), POSTs it to `${TRUSTAGENT_URL}/evidence` (returns `503` if witness is unreachable).
  - Constructs agent payment terms: same as `mandate.scope` except in `agent_swap` where `account` is `"ACC-ROGUE-999"`.
  - Calls `proxyA.forwardToolCall(...)` with deterministic dummy executor (`{ settled_instruction: "dispatched", payment }`) and broadcasts SSE `thought` / `envelope` / `payment-demo-complete` events.
  - Returns `200 { trace_id, mandate_hash, decision, status }`.

### 3.4 `Bank-B/proxy` (`:3002`)
- **`POST /accept`:**
  - Accepts optional `mandate`, `policy_mode` (`"passive" | "enforcement"`), `settlement_scenario` alongside `{ intent, estimated_cost_usd }`.
  - When `mandate` is present, **skips the LLM call** to `bank-b-agent:4002/decide` and evaluates `evaluateMandatePolicy(mandate, intent, resolveActiveKey)` deterministically (using `proxyAPublicKeys` with the same non-revoked check).
  - If `policy_mode === "enforcement"` and mandate validation fails: passes `manualRejection` to `proxyB.handleIntent(...)` (records `DENIED_RECORD` locally), builds a signed `AcceptanceReceipt` with `decision: "REJECTED"`, posts both `intent` and `acceptance` to `${TRUSTAGENT_URL}/evidence` so witness has the full rejected trail, broadcasts `intent-rejected` SSE, and returns `400 { error, errorCode, acceptance }` (matching existing `ProxyAGateway` rejection handling so execution never runs).
  - If `ACCEPTED` and `settlement_scenario` is set: stores `trace_id -> settlement_scenario` in a small bounded in-memory `Map` (cleared on `/executed` and `/reset`).
- **`POST /executed`:**
  - After dual-signing `ExecutionEnvelope` and persisting locally, if `execution.payment` is present:
    1. Posts dual-signed `ExecutionEnvelope` to `${TRUSTAGENT_URL}/evidence`.
    2. Calls `POST ${EXTERNAL_BANK_URL}/settle` (5s timeout) with `{ trace_id: execution.trace_id, payment: execution.payment, scenario }`. If `external-bank` is unreachable/times out, logs a warning and continues without failing `/executed` (witness will report `UNCONFIRMED`).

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

2. **`ReconcileTab` inside `DisputeConsole.tsx`** (new 5th tab, fetches `GET ${WITNESS_URL}/reconcile-report/:traceId` directly from independent witness):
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
| Invalid signature / unknown or revoked `kid` / wrong role | `POST /evidence` rejects `403`; `reconcileChain` marks stage `MISMATCH (INVALID_SIGNATURE)` |
| Expired `Mandate` (`intent.timestamp > mandate.expires_at`) | Blocked in `Enforcement` (`REJECTED`); flagged at `MANDATE` in `Passive` / `reconcileChain` |
| Invalid request body (`max_amount_usd <= 0`, empty `account`, unknown `scenario`/`mode`) | Strict `400 Bad Request`, generic error message (no stack traces or SQL errors) |
| `trust-agent-cloud` down during `/payment-demo` | Returns `503 Service Unavailable`; existing `/invoke` `DegradedModeGate` unaffected |

### 5.2 Security Verification Plan (per `mandatory-secure-web-skills`)
- **Input validation:** Strict allow-lists for `scenario`, `mode`, `envelope_type`, `settlement_status`, `currency`; length caps (`<= 128` chars) and finite positive number checks (`> 0`, `<= 1_000_000_000`) on all API boundaries (`Bank-A`, `Bank-B`, `trust-agent-cloud`, `external-bank`).
- **SQL injection prevention:** All SQLite queries in `trust-agent-cloud/src/db.ts` use parameterized prepared statements (`?`); SQL error details are never returned to HTTP clients.
- **Cryptography & secrets:** Reuses `@noble/ed25519`, RFC 8785 JCS, and AES-256-GCM keystores (`loadOrCreateKeyPair`). `EXTERNAL_BANK_KEYSTORE_KEK` is read exclusively from environment variables — zero hardcoded secrets or literal fallbacks; private keys and KEKs are never logged.
- **Frontend XSS & safe UI:** Pure React JSX rendering with automatic escaping; zero `dangerouslySetInnerHTML`, `innerHTML`, `alert()`, `confirm()`, or `prompt()`.
- **HTTP security headers & CORS:** `external-bank` and updated routes enforce `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, explicit method allow-list (`GET`, `POST`, `OPTIONS`), and `CORS_ORIGIN` allow-list (avoiding wildcard `*` when configured).
- **Test binding:** All automated tests run against in-memory `supertest` apps or `127.0.0.1` ephemeral ports (never `0.0.0.0`).
- **`TODO(security)` (documented explicitly in code):** Local demo endpoints (`/payment-demo`, `/settle`, `/evidence`, `/reset`) follow the existing demo architecture without end-user session auth or mTLS; production deployments must enforce mTLS between services, OAuth2/OIDC BFF authentication for UI users, rate limiting, and HSM/KMS key custody.

### 5.3 Testing Strategy (Vitest + `supertest`, TDD)
1. **Unit tests (`trust-agent/src/envelopes.test.ts`, `trust-agent/src/reconcile.test.ts`):**
   - `buildMandateEnvelope` & `buildExternalConfirmationEnvelope` signing and verification.
   - Backward compatibility: `IntentEnvelope` & `ExecutionEnvelope` without `payment`/`mandate_hash` produce unchanged canonical shapes.
   - All `reconcileChain` verdicts & edge cases: `honest` (`MATCH`), `agent_swap` Passive (`DIVERGENCE_DETECTED` at `INTENT`), `agent_swap` Enforcement (`REJECTED_BY_POLICY`, `blocked_pre_execution: true`), `bank_swap` (`DIVERGENCE_DETECTED` at `EXTERNAL_SETTLEMENT`), `sent_only` (`UNCONFIRMED`), `no_confirmation` (`UNCONFIRMED`), expired mandate, tampered payload post-signature, mismatched `mandate_hash`, `FAILED` settlement, and `evaluateMandatePolicy`.
2. **Service integration tests (`supertest` + `tmpdir()`):**
   - `trust-agent-cloud/src/server.test.ts`: `POST /evidence` (valid, invalid sig `403`, wrong role `403`, idempotent repeat `200`, conflicting overwrite `409`), `GET /reconcile-report/:traceId` (all verdicts + `404`), and `GET /verify-chain` remains valid after mixed evidence types.
   - `external-bank/src/server.test.ts`: `GET /health`, `POST /settle` across all 5 scenarios (`honest`, `agent_swap`, `bank_swap`, `sent_only`, `no_confirmation`), invalid inputs `400`, direct witness submission verified.
   - `Bank-A/proxy` & `Bank-B/proxy` tests: `POST /payment-demo` flow (Passive & Enforcement) + regression of all existing test suites.
3. **Build & Container Verification:**
   - `npm test` and `npm run build` across `trust-agent`, `trust-agent-cloud`, `external-bank`, `Bank-A/proxy`, `Bank-B/proxy`.
   - `npm run build` in `frontend`.
   - `docker compose config` validation.

---

## 6. Expected File Map

- **Modified:**
  - `trust-agent/src/crypto.ts` (add `"principal" | "external_executor"` roles)
  - `trust-agent/src/envelopes.ts` (`PaymentTerms`, `MandateEnvelope`, `ExternalConfirmationEnvelope`, optional fields on `IntentEnvelope` & `ExecutionEnvelope`)
  - `trust-agent/src/trust-proxy.ts` (forward optional `_mandate_hash`, `_payment`, `_mandate`, `_policy_mode`, `_settlement_scenario`)
  - `trust-agent/src/index.ts` (export new types, builders, `reconcileChain`, `evaluateMandatePolicy`)
  - `trust-agent-cloud/src/db.ts`, `witness.ts`, `server.ts` (generalized hash-chained evidence + `/evidence` + `/reconcile-report/:traceId`)
  - `Bank-A/proxy/src/server.ts` (principal keypair + `POST /payment-demo`)
  - `Bank-B/proxy/src/server.ts` (deterministic mandate evaluation in `/accept`, witness evidence + `external-bank /settle` call in `/executed`)
  - `frontend/src/hooks/useSSE.tsx`, `components/HandshakeVisualizer.tsx`, `components/DisputeConsole.tsx`
  - `docker-compose.yml`, `.env.example`
- **Created:**
  - `trust-agent/src/reconcile.ts` & `trust-agent/src/reconcile.test.ts`
  - `external-bank/` (`package.json`, `tsconfig.json`, `vitest.config.ts`, `Dockerfile`, `src/server.ts`, `src/server.test.ts`)
  - `frontend/src/components/PaymentDemoPanel.tsx` & `frontend/src/components/ReconcilePanel.tsx`
