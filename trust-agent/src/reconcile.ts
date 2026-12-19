/**
 * TrustAgentAI — Pure Reconciliation Engine & Mandate Policy Evaluator
 *
 * Zero-I/O, deterministic verification across all 5 causal stages:
 *   MANDATE -> INTENT -> ACCEPTANCE -> EXECUTION -> EXTERNAL_SETTLEMENT
 */

import { computeEnvelopeHash, sha256Json, verifySignature } from "./crypto.js";
import type { SignatureBlock, SignerRole } from "./crypto.js";
import { didFromKid } from "./key-registry.js";
import {
  validatePaymentTerms,
  validateMandateScope,
  toCents,
  VALID_SETTLEMENT_STATUSES,
} from "./envelopes.js";
import type {
  MandateEnvelope,
  MandateScope,
  IntentEnvelope,
  AcceptanceReceipt,
  ExecutionEnvelope,
  ExternalConfirmationEnvelope,
  PaymentTerms,
  SettlementStatus,
} from "./envelopes.js";
import type { CoSignReceipt } from "./co-sign.js";

// ─── Types ────────────────────────────────────────────────────────────────────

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

export type ReconciliationReasonCode =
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
  reason_code: ReconciliationReasonCode;
  payment_comparison: {
    mandate: { recipient: string; account: string; max_amount_usd: number; currency: string } | null;
    intent: PaymentTerms | null;
    execution: PaymentTerms | null;
    external: (PaymentTerms & { settlement_status: SettlementStatus }) | null;
  };
  stages: StageReport[];
  summary: string;
}

export type ReconciliationKeyResolver = (
  kid: string,
  atTimestamp: string,
  expectedRole: SignerRole
) => Uint8Array | undefined;

export interface ReconcileChainInput {
  traceId: string;
  mandate?: MandateEnvelope;
  intent?: IntentEnvelope;
  acceptance?: AcceptanceReceipt;
  cosign?: CoSignReceipt;
  execution?: ExecutionEnvelope;
  externalConfirmation?: ExternalConfirmationEnvelope;
  resolveKey: ReconciliationKeyResolver;
  trustedExternalExecutorDids: ReadonlySet<string>;
  observedAt: {
    mandate?: string;
    intent?: string;
    acceptance?: string;
    execution?: string;
    external?: string;
  };
  mandateConsumedByTrace?: string | null;
}

// ─── Internal Helpers ─────────────────────────────────────────────────────────

function parseIsoMs(value: unknown): number {
  const ms = typeof value === "string" ? Date.parse(value) : Number.NaN;
  return Number.isFinite(ms) ? ms : Number.NaN;
}

function tryOrNull<T>(fn: () => T): T | null {
  try {
    return fn();
  } catch {
    return null;
  }
}

function safeSignatures(envelope: { signatures?: unknown } | undefined): SignatureBlock[] {
  if (!Array.isArray(envelope?.signatures)) return [];
  return envelope.signatures.filter(
    (s): s is SignatureBlock =>
      s !== null && typeof s === "object" && !Array.isArray(s) && typeof (s as SignatureBlock).kid === "string"
  );
}

function makeStage(
  stage: ReconciliationStageName,
  status: StageReport["status"],
  summary: string,
  opts: Partial<Pick<StageReport, "present" | "signature_valid" | "signer_kid" | "diffs">> = {}
): StageReport {
  return {
    stage,
    present: opts.present ?? status !== "MISSING",
    signature_valid: opts.signature_valid ?? null,
    signer_kid: opts.signer_kid ?? null,
    status,
    diffs: opts.diffs ?? [],
    summary,
  };
}

async function verifySingleSig(
  envelope: Record<string, unknown>,
  sig: SignatureBlock | undefined,
  expectedRole: SignerRole,
  expectedDid: string | undefined,
  atTimestamp: string | undefined,
  resolveKey: ReconciliationKeyResolver
): Promise<boolean> {
  if (!sig || sig.alg !== "EdDSA" || sig.role !== expectedRole || typeof sig.kid !== "string" || typeof sig.value !== "string" || typeof sig.signed_digest !== "string") {
    return false;
  }
  if (!Number.isFinite(parseIsoMs(atTimestamp))) return false;
  if (expectedDid !== undefined && didFromKid(sig.kid) !== expectedDid) return false;
  const publicKey = resolveKey(sig.kid, atTimestamp!, expectedRole);
  if (!publicKey) return false;
  try {
    await verifySignature(envelope, sig, publicKey);
    return true;
  } catch {
    return false;
  }
}

function comparePayment(
  actual: PaymentTerms,
  expected: { recipient: string; account: string; currency: string; amount: number },
  maxOnly: boolean
): FieldDiff[] {
  const diffs: FieldDiff[] = [];
  if (actual.recipient !== expected.recipient) diffs.push({ field: "recipient", expected: expected.recipient, actual: actual.recipient });
  if (actual.account !== expected.account) diffs.push({ field: "account", expected: expected.account, actual: actual.account });
  if (actual.currency !== expected.currency) diffs.push({ field: "currency", expected: expected.currency, actual: actual.currency });
  const aCents = toCents(actual.amount_usd);
  const eCents = toCents(expected.amount);
  if (maxOnly ? aCents > eCents : aCents !== eCents) {
    diffs.push({ field: "amount_usd", expected: expected.amount, actual: actual.amount_usd });
  }
  return diffs;
}

const compareToScope = (p: PaymentTerms, s: MandateScope) =>
  comparePayment(p, { recipient: s.recipient, account: s.account, currency: s.currency, amount: s.max_amount_usd }, true);
const compareExact = (a: PaymentTerms, b: PaymentTerms) =>
  comparePayment(a, { recipient: b.recipient, account: b.account, currency: b.currency, amount: b.amount_usd }, false);

async function verifyMandateBasics(mandate: MandateEnvelope, atTimestamp: string | undefined, resolveKey: ReconciliationKeyResolver) {
  const validType = mandate?.envelope_type === "MandateEnvelope";
  const scope = validType ? tryOrNull(() => validateMandateScope(mandate.scope)) : null;
  const sig = safeSignatures(mandate).find((s) => s.role === "principal");
  const sigValid =
    validType &&
    typeof mandate.principal?.did === "string" &&
    (await verifySingleSig(mandate as unknown as Record<string, unknown>, sig, "principal", mandate.principal.did, atTimestamp, resolveKey));
  const mandateHash = validType ? tryOrNull(() => computeEnvelopeHash(mandate as unknown as Record<string, unknown>)) : null;
  return { scope, mandateHash, sig, sigValid, validTypeAndScope: validType && scope !== null };
}

function evaluateIntentAgainstMandate(
  intent: IntentEnvelope,
  payment: PaymentTerms | null,
  mandate: MandateEnvelope | undefined,
  scope: MandateScope | null
): FieldDiff[] {
  if (!payment) return [{ field: "args_hash", expected: "valid PaymentTerms", actual: null }];
  const diffs: FieldDiff[] = [];
  const expectedArgsHash = sha256Json(payment);
  if (intent.payload?.args_hash !== expectedArgsHash) {
    diffs.push({ field: "args_hash", expected: expectedArgsHash, actual: intent.payload?.args_hash ?? null });
  }
  if (scope && mandate) {
    if (intent.target?.tool_name !== scope.tool_name) diffs.push({ field: "tool_name", expected: scope.tool_name, actual: intent.target?.tool_name ?? null });
    if (intent.initiator?.did !== mandate.authorized_agent_did) diffs.push({ field: "signature", expected: mandate.authorized_agent_did, actual: intent.initiator?.did ?? null });
    diffs.push(...compareToScope(payment, scope));
  }
  return diffs;
}

function checkMandateExpiry(expiresAt: unknown, checkTimestamp: string | undefined): boolean {
  const expiresMs = parseIsoMs(expiresAt);
  if (!Number.isFinite(expiresMs)) return false;
  if (checkTimestamp === undefined) return true;
  const checkMs = parseIsoMs(checkTimestamp);
  return Number.isFinite(checkMs) && checkMs <= expiresMs;
}

// ─── Mandate Policy Evaluator (shared with Bank-B proxy) ─────────────────────

export async function evaluateMandatePolicy(
  mandate: MandateEnvelope,
  intent: IntentEnvelope,
  resolveKey: ReconciliationKeyResolver,
  nowIso: string
): Promise<{ valid: boolean; reasonCode?: ReconciliationReasonCode; diffs: FieldDiff[]; summary: string }> {
  const { scope, mandateHash, sig, sigValid, validTypeAndScope } = await verifyMandateBasics(mandate, nowIso, resolveKey);
  if (!validTypeAndScope || !scope || !mandateHash || !sigValid) {
    return {
      valid: false,
      reasonCode: "MANDATE_INVALID_SIGNATURE",
      diffs: [{ field: "signature", expected: mandate?.principal?.did ?? "valid MandateEnvelope", actual: sig?.kid ?? mandate?.envelope_type ?? null }],
      summary: "Mandate envelope structure or principal signature is invalid",
    };
  }
  if (intent.mandate_hash !== mandateHash) {
    return {
      valid: false,
      reasonCode: "MANDATE_HASH_MISMATCH",
      diffs: [{ field: "mandate_hash", expected: mandateHash, actual: intent.mandate_hash ?? null }],
      summary: "Intent mandate_hash does not match mandate envelope hash",
    };
  }
  if (!checkMandateExpiry(mandate.expires_at, nowIso)) {
    return {
      valid: false,
      reasonCode: "MANDATE_EXPIRED",
      diffs: [{ field: "expires_at", expected: mandate.expires_at ?? null, actual: nowIso }],
      summary: "Mandate is expired or has an invalid expiry timestamp",
    };
  }
  const payment = tryOrNull(() => validatePaymentTerms(intent.payment));
  const diffs = evaluateIntentAgainstMandate(intent, payment, mandate, scope);
  if (diffs.length > 0) {
    return { valid: false, reasonCode: "INTENT_MISMATCH", diffs, summary: `Intent violates mandate policy (${diffs.map((d) => d.field).join(", ")})` };
  }
  return { valid: true, diffs: [], summary: "Intent satisfies mandate policy" };
}

// ─── 5-Stage Reconciliation Engine ────────────────────────────────────────────

export async function reconcileChain(input: ReconcileChainInput): Promise<ReconciliationReport> {
  const { traceId, mandate, intent, acceptance, execution, externalConfirmation, resolveKey, trustedExternalExecutorDids, observedAt, mandateConsumedByTrace } = input;
  const stageReason: Partial<Record<ReconciliationStageName, ReconciliationReasonCode>> = {};

  // ── Stage 1: MANDATE ──
  let mandateScope: MandateScope | null = null;
  let mandateHash: string | null = null;
  let mandateStage: StageReport;

  if (!mandate) {
    stageReason.MANDATE = "MANDATE_MISSING";
    mandateStage = makeStage("MANDATE", "MISSING", "Mandate envelope is missing");
  } else {
    const basics = await verifyMandateBasics(mandate, observedAt.mandate ?? mandate.timestamp, resolveKey);
    mandateScope = basics.validTypeAndScope && basics.sigValid && basics.mandateHash ? basics.scope : null;
    mandateHash = basics.mandateHash;
    const signerKid = basics.sig?.kid ?? safeSignatures(mandate)[0]?.kid ?? null;
    const expiryCheckTs = observedAt.intent ?? intent?.timestamp;

    if (!basics.validTypeAndScope || !basics.sigValid || !mandateHash) {
      stageReason.MANDATE = "MANDATE_INVALID_SIGNATURE";
      mandateStage = makeStage("MANDATE", "MISMATCH", "Mandate failed structural or principal signature verification", {
        signature_valid: basics.sigValid, signer_kid: signerKid,
        diffs: [{ field: "signature", expected: mandate.principal?.did ?? "principal", actual: signerKid }],
      });
    } else if (intent && intent.mandate_hash !== mandateHash) {
      stageReason.MANDATE = "MANDATE_HASH_MISMATCH";
      mandateStage = makeStage("MANDATE", "MISMATCH", "Intent mandate_hash does not match mandate hash", {
        signature_valid: true, signer_kid: signerKid,
        diffs: [{ field: "mandate_hash", expected: mandateHash, actual: intent.mandate_hash ?? null }],
      });
    } else if (mandateConsumedByTrace && mandateConsumedByTrace !== traceId) {
      stageReason.MANDATE = "MANDATE_REPLAYED";
      mandateStage = makeStage("MANDATE", "MISMATCH", `Mandate was already consumed by trace ${mandateConsumedByTrace}`, {
        signature_valid: true, signer_kid: signerKid,
        diffs: [{ field: "mandate_replay", expected: traceId, actual: mandateConsumedByTrace }],
      });
    } else if (!checkMandateExpiry(mandate.expires_at, expiryCheckTs)) {
      stageReason.MANDATE = "MANDATE_EXPIRED";
      mandateStage = makeStage("MANDATE", "MISMATCH", "Mandate is expired or has an invalid expiry timestamp", {
        signature_valid: true, signer_kid: signerKid,
        diffs: [{ field: "expires_at", expected: mandate.expires_at ?? null, actual: expiryCheckTs ?? null }],
      });
    } else {
      mandateStage = makeStage("MANDATE", "OK", "Mandate verified and within validity window", { signature_valid: true, signer_kid: signerKid });
    }
  }

  // ── Stage 2: INTENT ──
  let intentHash: string | null = null;
  let intentProxyDid: string | null = null;
  let intentPayment: PaymentTerms | null = null;
  let intentStage: StageReport;

  if (!intent) {
    intentStage = makeStage("INTENT", "MISSING", "Intent envelope is missing");
  } else {
    const sigs = safeSignatures(intent);
    const sig = sigs.find((s) => s.role === "proxy");
    const signerKid = sig?.kid ?? sigs[0]?.kid ?? null;
    const validMeta = intent.envelope_type === "IntentEnvelope" && intent.trace_id === traceId;
    const sigValid = validMeta && (await verifySingleSig(intent as unknown as Record<string, unknown>, sig, "proxy", undefined, observedAt.intent ?? intent.timestamp, resolveKey));
    intentHash = validMeta ? tryOrNull(() => computeEnvelopeHash(intent as unknown as Record<string, unknown>)) : null;
    intentProxyDid = sigValid && sig ? didFromKid(sig.kid) : null;
    intentPayment = validMeta && sigValid && intentHash ? tryOrNull(() => validatePaymentTerms(intent.payment)) : null;

    if (!validMeta || !sigValid || !intentHash) {
      stageReason.INTENT = "INTENT_INVALID_SIGNATURE";
      intentStage = makeStage("INTENT", "MISMATCH", "Intent failed structural, trace_id, or proxy signature verification", {
        signature_valid: sigValid, signer_kid: signerKid,
        diffs: [{ field: "signature", expected: "valid proxy signature on IntentEnvelope", actual: signerKid }],
      });
    } else {
      const diffs = evaluateIntentAgainstMandate(intent, intentPayment, mandate, mandateScope);
      if (diffs.length > 0) {
        stageReason.INTENT = "INTENT_MISMATCH";
        intentStage = makeStage("INTENT", "MISMATCH", `Intent diverges from mandate or payment terms (${diffs.map((d) => d.field).join(", ")})`, {
          signature_valid: true, signer_kid: signerKid, diffs,
        });
      } else {
        intentStage = makeStage("INTENT", "OK", "Intent verified and matches mandate scope", { signature_valid: true, signer_kid: signerKid });
      }
    }
  }

  // ── Stage 3: ACCEPTANCE ──
  const expectedTargetDid = intent?.target?.did;
  let acceptanceHash: string | null = null;
  let acceptanceStage: StageReport;

  if (!acceptance) {
    acceptanceStage = makeStage("ACCEPTANCE", "MISSING", "Acceptance receipt is missing");
  } else {
    const sigs = safeSignatures(acceptance);
    const sig = sigs.find((s) => s.role === "proxy");
    const signerKid = sig?.kid ?? sigs[0]?.kid ?? null;
    const validMeta = acceptance.envelope_type === "AcceptanceReceipt" && acceptance.trace_id === traceId && (acceptance.decision === "ACCEPTED" || acceptance.decision === "REJECTED");
    const distinctSigner = Boolean(sig && intentProxyDid && didFromKid(sig.kid) !== intentProxyDid);
    const sigValid = validMeta && distinctSigner && (await verifySingleSig(acceptance as unknown as Record<string, unknown>, sig, "proxy", expectedTargetDid, observedAt.acceptance ?? acceptance.timestamp, resolveKey));
    acceptanceHash = validMeta ? tryOrNull(() => computeEnvelopeHash(acceptance as unknown as Record<string, unknown>)) : null;

    if (!validMeta || !sigValid || !acceptanceHash) {
      stageReason.ACCEPTANCE = "ACCEPTANCE_INVALID_SIGNATURE";
      acceptanceStage = makeStage("ACCEPTANCE", "MISMATCH", "Acceptance receipt failed metadata, distinct target DID, or proxy signature verification", {
        signature_valid: sigValid, signer_kid: signerKid,
        diffs: [{ field: "signature", expected: expectedTargetDid ?? "distinct target proxy", actual: signerKid }],
      });
    } else if (!intentHash || acceptance.intent_hash !== intentHash) {
      stageReason.ACCEPTANCE = "ACCEPTANCE_HASH_MISMATCH";
      acceptanceStage = makeStage("ACCEPTANCE", "MISMATCH", "Acceptance intent_hash does not match intent envelope", {
        signature_valid: true, signer_kid: signerKid,
        diffs: [{ field: "intent_hash", expected: intentHash, actual: acceptance.intent_hash ?? null }],
      });
    } else if (acceptance.decision === "REJECTED") {
      acceptanceStage = makeStage("ACCEPTANCE", "REJECTED", "Policy gate rejected the intent prior to execution", { signature_valid: true, signer_kid: signerKid });
    } else {
      acceptanceStage = makeStage("ACCEPTANCE", "OK", "Acceptance receipt verified", { signature_valid: true, signer_kid: signerKid });
    }
  }

  // ── Stage 4: EXECUTION ──
  let execPayment: PaymentTerms | null = null;
  let executionStage: StageReport;

  if (!execution) {
    executionStage = makeStage("EXECUTION", "MISSING", "Execution envelope is missing");
  } else {
    const execTs = observedAt.execution ?? execution.timestamp;
    const sigs = safeSignatures(execution);
    const proxySigs = sigs.filter((s) => s.role === "proxy");
    const sigA = intentProxyDid ? proxySigs.find((s) => didFromKid(s.kid) === intentProxyDid) : undefined;
    const sigB = expectedTargetDid ? proxySigs.find((s) => didFromKid(s.kid) === expectedTargetDid) : undefined;
    const distinctDids = Boolean(intentProxyDid && expectedTargetDid && intentProxyDid !== expectedTargetDid);
    const execObj = execution as unknown as Record<string, unknown>;
    const sigAValid = distinctDids && (await verifySingleSig(execObj, sigA, "proxy", intentProxyDid ?? undefined, execTs, resolveKey));
    const sigBValid = distinctDids && (await verifySingleSig(execObj, sigB, "proxy", expectedTargetDid, execTs, resolveKey));
    const bothValid = sigAValid && sigBValid;
    const signerKid = [sigA?.kid, sigB?.kid].filter(Boolean).join(", ") || sigs[0]?.kid || null;
    const validMeta = execution.envelope_type === "ExecutionEnvelope" && execution.trace_id === traceId;

    if (!validMeta || !bothValid) {
      stageReason.EXECUTION = "EXECUTION_INVALID_SIGNATURE";
      executionStage = makeStage("EXECUTION", "MISMATCH", "Execution envelope must carry valid proxy signatures from both handshake parties", {
        signature_valid: bothValid, signer_kid: signerKid,
        diffs: [{ field: "signature", expected: distinctDids ? `${intentProxyDid} & ${expectedTargetDid}` : "two distinct proxy signatures", actual: signerKid }],
      });
    } else {
      const diffs: FieldDiff[] = [];
      if (!intentHash || execution.intent_hash !== intentHash) diffs.push({ field: "intent_hash", expected: intentHash, actual: execution.intent_hash ?? null });
      if (!acceptanceHash || execution.acceptance_hash !== acceptanceHash) diffs.push({ field: "acceptance_hash", expected: acceptanceHash, actual: execution.acceptance_hash ?? null });
      if (intentPayment || execution.payment !== undefined) {
        execPayment = tryOrNull(() => validatePaymentTerms(execution.payment));
        if (!execPayment) diffs.push({ field: "recipient", expected: intentPayment?.recipient ?? "valid PaymentTerms", actual: null });
        else if (intentPayment) diffs.push(...compareExact(execPayment, intentPayment));
      }
      const failedStatus = execution.status !== "COMPLETED";
      if (failedStatus) diffs.push({ field: "execution_status", expected: "COMPLETED", actual: execution.status ?? null });

      if (diffs.length > 0) {
        const reason = diffs.length === 1 && failedStatus ? "EXECUTION_FAILED" : "EXECUTION_MISMATCH";
        stageReason.EXECUTION = reason;
        executionStage = makeStage("EXECUTION", "MISMATCH", reason === "EXECUTION_FAILED" ? `Execution reported status ${execution.status}` : `Execution diverges from handshake (${diffs.map((d) => d.field).join(", ")})`, {
          signature_valid: true, signer_kid: signerKid, diffs,
        });
      } else {
        executionStage = makeStage("EXECUTION", "OK", "Dual-signed execution verified and matches intent", { signature_valid: true, signer_kid: signerKid });
      }
    }
  }

  // ── Stage 5: EXTERNAL_SETTLEMENT ──
  let externalPayment: PaymentTerms | null = null;
  let externalStage: StageReport;

  if (!externalConfirmation) {
    externalStage = makeStage("EXTERNAL_SETTLEMENT", "MISSING", "No external bank confirmation received");
  } else {
    const sigs = safeSignatures(externalConfirmation);
    const sig = sigs.find((s) => s.role === "external_executor");
    const signerKid = sig?.kid ?? sigs[0]?.kid ?? null;
    const trustedExecutor = typeof externalConfirmation.executor_did === "string" && trustedExternalExecutorDids.has(externalConfirmation.executor_did);
    const sigValid = trustedExecutor && (await verifySingleSig(externalConfirmation as unknown as Record<string, unknown>, sig, "external_executor", externalConfirmation.executor_did, observedAt.external ?? externalConfirmation.timestamp, resolveKey));
    const validMeta = externalConfirmation.envelope_type === "ExternalConfirmationEnvelope" && externalConfirmation.trace_id === traceId && VALID_SETTLEMENT_STATUSES.has(externalConfirmation.settlement_status);
    const settled = validMeta ? tryOrNull(() => validatePaymentTerms(externalConfirmation.settled)) : null;

    if (!sigValid || !validMeta || !settled) {
      stageReason.EXTERNAL_SETTLEMENT = "EXTERNAL_INVALID_SIGNATURE";
      externalStage = makeStage("EXTERNAL_SETTLEMENT", "MISMATCH", "External confirmation failed trust, metadata, payment format, or signature verification", {
        signature_valid: sigValid, signer_kid: signerKid,
        diffs: [{ field: "signature", expected: trustedExecutor ? externalConfirmation.executor_did : "trusted external_executor DID", actual: signerKid ?? externalConfirmation.executor_did ?? null }],
      });
    } else {
      externalPayment = settled;
      const diffs = mandateScope ? compareToScope(settled, mandateScope) : [];
      if (intentPayment) {
        const seen = new Set(diffs.map((d) => d.field));
        diffs.push(...compareExact(settled, intentPayment).filter((d) => !seen.has(d.field)));
      }

      if (diffs.length > 0) {
        stageReason.EXTERNAL_SETTLEMENT = "EXTERNAL_SETTLEMENT_MISMATCH";
        externalStage = makeStage("EXTERNAL_SETTLEMENT", "MISMATCH", `External settlement diverges from authorized payment (${diffs.map((d) => d.field).join(", ")})`, {
          signature_valid: true, signer_kid: signerKid, diffs,
        });
      } else if (externalConfirmation.settlement_status === "FAILED") {
        stageReason.EXTERNAL_SETTLEMENT = "EXTERNAL_SETTLEMENT_FAILED";
        externalStage = makeStage("EXTERNAL_SETTLEMENT", "MISMATCH", "External bank reported settlement FAILED", {
          signature_valid: true, signer_kid: signerKid, diffs: [{ field: "settlement_status", expected: "CREDITED", actual: "FAILED" }],
        });
      } else if (externalConfirmation.settlement_status === "SENT") {
        stageReason.EXTERNAL_SETTLEMENT = "SENT_NOT_CREDITED";
        externalStage = makeStage("EXTERNAL_SETTLEMENT", "UNCONFIRMED", "Payment sent by external bank but not yet credited", {
          signature_valid: true, signer_kid: signerKid, diffs: [{ field: "settlement_status", expected: "CREDITED", actual: "SENT" }],
        });
      } else {
        externalStage = makeStage("EXTERNAL_SETTLEMENT", "OK", "External settlement credited and matched mandate and intent", { signature_valid: true, signer_kid: signerKid });
      }
    }
  }

  // ── Verdict Resolution ──
  const stages: StageReport[] = [mandateStage, intentStage, acceptanceStage, executionStage, externalStage];
  const firstMismatch = stages.find((s) => s.status === "MISMATCH");
  const blockedPreExecution = Boolean(acceptance?.decision === "REJECTED" && acceptanceStage.status === "REJECTED" && !execution && !externalConfirmation);

  let verdict: ReconciliationVerdict;
  let firstDivergenceStage: ReconciliationStageName | null = null;
  let reasonCode: ReconciliationReasonCode;
  let summary: string;

  if (blockedPreExecution) {
    verdict = "REJECTED_BY_POLICY";
    if (mandateStage.status === "MISSING") {
      firstDivergenceStage = "MANDATE";
      reasonCode = "MANDATE_MISSING";
    } else {
      firstDivergenceStage = firstMismatch?.stage ?? null;
      reasonCode = firstMismatch?.stage === "MANDATE" ? stageReason.MANDATE! : "POLICY_BLOCKED_INTENT_MISMATCH";
    }
    summary = `Blocked pre-execution at ${firstDivergenceStage ?? "ACCEPTANCE"} (${reasonCode}).`;
  } else if (mandateStage.status === "MISSING") {
    verdict = "DIVERGENCE_DETECTED";
    firstDivergenceStage = "MANDATE";
    reasonCode = "MANDATE_MISSING";
    summary = "Divergence detected at MANDATE (MANDATE_MISSING): Mandate envelope is missing.";
  } else if (firstMismatch) {
    verdict = "DIVERGENCE_DETECTED";
    firstDivergenceStage = firstMismatch.stage;
    reasonCode = stageReason[firstMismatch.stage]!;
    summary = `Divergence detected at ${firstDivergenceStage} (${reasonCode}): ${firstMismatch.summary}.`;
  } else if (externalStage.status === "UNCONFIRMED") {
    verdict = "UNCONFIRMED";
    reasonCode = "SENT_NOT_CREDITED";
    summary = `Unconfirmed settlement (SENT_NOT_CREDITED): ${externalStage.summary}.`;
  } else if (externalStage.status === "MISSING") {
    verdict = "UNCONFIRMED";
    reasonCode = "NO_EXTERNAL_CONFIRMATION";
    summary = "Unconfirmed settlement (NO_EXTERNAL_CONFIRMATION): No external bank confirmation received.";
  } else if (stages.every((s) => s.status === "OK")) {
    verdict = "MATCH";
    reasonCode = "VERIFIED_MATCH";
    summary = "Verified match across all 5 stages from mandate to external settlement.";
  } else {
    verdict = "UNCONFIRMED";
    reasonCode = "NO_EXTERNAL_CONFIRMATION";
    summary = "Unconfirmed chain: one or more intermediate stages are missing.";
  }

  return {
    trace_id: traceId,
    mandate_hash: mandateHash ?? intent?.mandate_hash ?? null,
    verdict,
    first_divergence_stage: firstDivergenceStage,
    blocked_pre_execution: blockedPreExecution,
    reason_code: reasonCode,
    payment_comparison: {
      mandate: mandateScope ? { recipient: mandateScope.recipient, account: mandateScope.account, max_amount_usd: mandateScope.max_amount_usd, currency: mandateScope.currency } : null,
      intent: intentPayment,
      execution: execPayment,
      external: externalPayment && externalConfirmation && VALID_SETTLEMENT_STATUSES.has(externalConfirmation.settlement_status) ? { ...externalPayment, settlement_status: externalConfirmation.settlement_status } : null,
    },
    stages,
    summary,
  };
}
