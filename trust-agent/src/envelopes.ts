/**
 * TrustAgentAI — Envelope Builders
 * Constructs and signs Intent / Acceptance / Execution envelopes
 * per A2A Accountability Protocol v0.5
 */

import { v4 as uuidv4 } from "uuid";
import { generateNonce, signEnvelope, sha256Json, computeEnvelopeHash } from "./crypto.js";
import type { KeyPair, SignatureBlock } from "./crypto.js";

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
  const cents = Math.round(scaled);
  if (Math.abs(scaled - cents) > 1e-6) {
    throw new Error(`Invalid ${field}: at most 2 decimal places allowed`);
  }
  if (cents <= 0) {
    throw new Error(`Invalid ${field}: must be at least 0.01`);
  }
  return cents / 100;
}

function assertStrictObject(
  input: unknown,
  label: string,
  allowedKeys: ReadonlySet<string>
): Record<string, unknown> {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new Error(`Invalid ${label}: must be an object`);
  }
  const rec = input as Record<string, unknown>;
  for (const key of Object.keys(rec)) {
    if (!allowedKeys.has(key)) throw new Error(`Unexpected ${label} key: ${key}`);
  }
  return rec;
}

function assertAllowedCurrency(v: unknown): string {
  const currency = assertNonEmptyText(v, "currency").toUpperCase();
  if (!ALLOWED_CURRENCIES.has(currency)) throw new Error(`Unsupported currency: ${currency}`);
  return currency;
}

export function toCents(amountUsd: number): number {
  return Math.round(assertPositiveMoney(amountUsd, "amount_usd") * 100);
}

export function validatePaymentTerms(input: unknown): PaymentTerms {
  const rec = assertStrictObject(input, "payment", PAYMENT_KEYS);
  return {
    recipient: assertNonEmptyText(rec.recipient, "recipient"),
    account: assertNonEmptyText(rec.account, "account"),
    amount_usd: assertPositiveMoney(rec.amount_usd, "amount_usd"),
    currency: assertAllowedCurrency(rec.currency),
  };
}

export function validateMandateScope(input: unknown): MandateScope {
  const rec = assertStrictObject(input, "mandate scope", SCOPE_KEYS);
  return {
    tool_name: assertNonEmptyText(rec.tool_name, "tool_name"),
    recipient: assertNonEmptyText(rec.recipient, "recipient"),
    account: assertNonEmptyText(rec.account, "account"),
    max_amount_usd: assertPositiveMoney(rec.max_amount_usd, "max_amount_usd"),
    currency: assertAllowedCurrency(rec.currency),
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

// ─── Intent Envelope ─────────────────────────────────────────────────────────

export interface IntentEnvelopeParams {
  initiatorDid: string;
  vcRef: string;
  targetDid: string;
  mcpDeploymentId: string;
  toolName: string;
  toolSchemaHash: string;
  mcpSessionId: string;
  args: unknown;          // will be hashed, NOT stored
  ttlSeconds?: number;    // default 30s
  proxyKey: KeyPair;
  agentKey?: KeyPair;     // for Dual-Sign (high-value actions)
  attestationRef?: string;
  mandateHash?: string;
  payment?: PaymentTerms;
}

export interface IntentEnvelope {
  envelope_type: "IntentEnvelope";
  spec_version: "0.5";
  trace_id: string;
  timestamp: string;
  expires_at: string;
  initiator: { did: string; vc_ref: string };
  target: {
    did: string;
    mcp_deployment_id: string;
    tool_name: string;
    tool_schema_hash: string;
    mcp_session_id: string;
  };
  payload: { args_hash: string; nonce: string };
  mandate_hash?: string;
  payment?: PaymentTerms;
  signatures: SignatureBlock[];
}

export async function buildIntentEnvelope(
  p: IntentEnvelopeParams
): Promise<{ envelope: IntentEnvelope; traceId: string }> {
  const now = new Date();
  const expiresAt = new Date(now.getTime() + (p.ttlSeconds ?? 30) * 1000);
  const traceId = `urn:uuid:${uuidv4()}`;

  const base: Omit<IntentEnvelope, "signatures"> = {
    envelope_type: "IntentEnvelope",
    spec_version: "0.5",
    trace_id: traceId,
    timestamp: now.toISOString(),
    expires_at: expiresAt.toISOString(),
    initiator: { did: p.initiatorDid, vc_ref: p.vcRef },
    target: {
      did: p.targetDid,
      mcp_deployment_id: p.mcpDeploymentId,
      tool_name: p.toolName,
      tool_schema_hash: p.toolSchemaHash,
      mcp_session_id: p.mcpSessionId,
    },
    payload: {
      args_hash: sha256Json(p.args),
      nonce: generateNonce(),
    },
  };
  if (p.mandateHash) base.mandate_hash = p.mandateHash;
  if (p.payment) base.payment = validatePaymentTerms(p.payment);

  const signatures: SignatureBlock[] = [];

  // Proxy signature (always required)
  const proxySig = await signEnvelope(
    base as Record<string, unknown>,
    p.proxyKey,
    "proxy",
    p.attestationRef
  );
  signatures.push(proxySig);

  // Agent countersignature (Dual-Sign for high-value)
  if (p.agentKey) {
    const dualBase = { ...base, signatures: [proxySig] };
    const agentSig = await signEnvelope(
      dualBase as Record<string, unknown>,
      p.agentKey,
      "agent"
    );
    signatures.push(agentSig);
  }

  const envelope: IntentEnvelope = { ...base, signatures };
  return { envelope, traceId };
}

// ─── Acceptance Receipt ───────────────────────────────────────────────────────

export interface AcceptanceReceiptParams {
  intentEnvelope: IntentEnvelope;
  policyEvalInput: unknown; // whatever policy was evaluated
  ttlSeconds?: number;
  proxyKey: KeyPair;
  decision?: "ACCEPTED" | "REJECTED";
}

export interface AcceptanceReceipt {
  envelope_type: "AcceptanceReceipt";
  spec_version: "0.5";
  trace_id: string;
  timestamp: string;
  expires_at: string;
  intent_hash: string;
  policy_eval_hash: string;
  decision: "ACCEPTED" | "REJECTED";
  signatures: SignatureBlock[];
}

export async function buildAcceptanceReceipt(
  p: AcceptanceReceiptParams
): Promise<AcceptanceReceipt> {
  const now = new Date();
  const expiresAt = new Date(now.getTime() + (p.ttlSeconds ?? 30) * 1000);

  const base: Omit<AcceptanceReceipt, "signatures"> = {
    envelope_type: "AcceptanceReceipt",
    spec_version: "0.5",
    trace_id: p.intentEnvelope.trace_id,
    timestamp: now.toISOString(),
    expires_at: expiresAt.toISOString(),
    intent_hash: computeEnvelopeHash(p.intentEnvelope as unknown as Record<string, unknown>),
    policy_eval_hash: sha256Json(p.policyEvalInput),
    decision: p.decision ?? "ACCEPTED",
  };

  const sig = await signEnvelope(base as Record<string, unknown>, p.proxyKey, "proxy");
  return { ...base, signatures: [sig] };
}

// ─── Execution Envelope ───────────────────────────────────────────────────────

export interface ExecutionEnvelopeParams {
  intentEnvelope: IntentEnvelope;
  acceptanceReceipt: AcceptanceReceipt;
  status: "COMPLETED" | "FAILED";
  outputData: unknown;   // will be hashed, NOT stored
  proxyKey?: KeyPair;    // omit to leave unsigned — Proxy B is the exclusive signer per spec
  payment?: PaymentTerms;
}

export interface ExecutionEnvelope {
  envelope_type: "ExecutionEnvelope";
  spec_version: "0.5";
  trace_id: string;
  timestamp: string;
  intent_hash: string;
  acceptance_hash: string;
  status: "COMPLETED" | "FAILED";
  result: { output_hash: string };
  payment?: PaymentTerms;
  signatures: SignatureBlock[];
}

export async function buildExecutionEnvelope(
  p: ExecutionEnvelopeParams
): Promise<ExecutionEnvelope> {
  const base: Omit<ExecutionEnvelope, "signatures"> = {
    envelope_type: "ExecutionEnvelope",
    spec_version: "0.5",
    trace_id: p.intentEnvelope.trace_id,
    timestamp: new Date().toISOString(),
    intent_hash: computeEnvelopeHash(
      p.intentEnvelope as unknown as Record<string, unknown>
    ),
    acceptance_hash: computeEnvelopeHash(
      p.acceptanceReceipt as unknown as Record<string, unknown>
    ),
    status: p.status,
    result: { output_hash: sha256Json(p.outputData) },
  };
  if (p.payment) base.payment = validatePaymentTerms(p.payment);

  if (!p.proxyKey) return { ...base, signatures: [] };
  const sig = await signEnvelope(base as Record<string, unknown>, p.proxyKey, "proxy");
  return { ...base, signatures: [sig] };
}

// ─────────────────────────────────────────────────────────────────────────────
// Content Provenance Receipt (v0.5)
// ─────────────────────────────────────────────────────────────────────────────
// Purpose: prove the existence/origin of a generated artifact WITHOUT storing it.
// Stores only hashes + minimal metadata, bound to an ExecutionEnvelope.

export interface ContentProvenanceReceiptParams {
  executionEnvelope: ExecutionEnvelope;

  content_type: "text" | "image" | "audio" | "video" | "code" | "other";
  content_hash: string;          // sha256 of raw artifact bytes (NOT JSON)
  content_size_bytes?: number;

  // Optional context
  model_id?: string;             // e.g. "gpt-5", "claude", "local-llm"
  tool_name?: string;            // MCP tool name
  prompt_hash?: string;          // sha256(prompt text)
  policy_eval_hash?: string;     // snapshot hash if available

  ttlSeconds?: number;           // default 30s
  proxyKey: KeyPair;             // signer key
}

export interface ContentProvenanceReceipt {
  envelope_type: "ContentProvenanceReceipt";
  spec_version: "0.5";
  trace_id: string;
  timestamp: string;
  expires_at: string;

  // Strong binding to execution
  execution_hash: string;
  intent_hash: string;
  acceptance_hash: string;
  output_hash: string;

  content: {
    content_type: "text" | "image" | "audio" | "video" | "code" | "other";
    content_hash: string;
    content_size_bytes?: number;
  };

  context?: {
    model_id?: string;
    tool_name?: string;
    prompt_hash?: string;
    policy_eval_hash?: string;
  };

  signatures: SignatureBlock[];
}

export async function buildContentProvenanceReceipt(
  p: ContentProvenanceReceiptParams
): Promise<ContentProvenanceReceipt> {
  const now = new Date();
  const expiresAt = new Date(now.getTime() + (p.ttlSeconds ?? 30) * 1000);

  const execution_hash = computeEnvelopeHash(
    p.executionEnvelope as unknown as Record<string, unknown>
  );

  const base: Omit<ContentProvenanceReceipt, "signatures"> = {
    envelope_type: "ContentProvenanceReceipt",
    spec_version: "0.5",
    trace_id: p.executionEnvelope.trace_id,
    timestamp: now.toISOString(),
    expires_at: expiresAt.toISOString(),

    execution_hash,
    intent_hash: p.executionEnvelope.intent_hash,
    acceptance_hash: p.executionEnvelope.acceptance_hash,
    output_hash: p.executionEnvelope.result.output_hash,

    content: {
      content_type: p.content_type,
      content_hash: p.content_hash,
      ...(p.content_size_bytes != null ? { content_size_bytes: p.content_size_bytes } : {}),
    },

    ...(p.model_id || p.tool_name || p.prompt_hash || p.policy_eval_hash
      ? {
          context: {
            ...(p.model_id ? { model_id: p.model_id } : {}),
            ...(p.tool_name ? { tool_name: p.tool_name } : {}),
            ...(p.prompt_hash ? { prompt_hash: p.prompt_hash } : {}),
            ...(p.policy_eval_hash ? { policy_eval_hash: p.policy_eval_hash } : {}),
          },
        }
      : {}),
  };

  const sig = await signEnvelope(base as Record<string, unknown>, p.proxyKey, "proxy");
  return { ...base, signatures: [sig] };
}

