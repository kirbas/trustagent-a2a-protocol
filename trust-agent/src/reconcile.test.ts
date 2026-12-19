import { describe, it, expect } from "vitest";
import { generateKeyPair, signEnvelope, computeEnvelopeHash } from "./crypto.js";
import type { SignerRole } from "./crypto.js";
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

  const resolveKey = (kid: string, atTs: string, role: SignerRole) =>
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
    expect(report.blocked_pre_execution).toBe(false);
    expect(report.stages).toHaveLength(5);
    expect(report.stages.every((s) => s.status === "OK" && s.signature_valid === true)).toBe(true);
    expect(report.payment_comparison.external?.settlement_status).toBe("CREDITED");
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
    expect(report.payment_comparison.external?.account).toBe("ACC-DIVERTED-666");
  });

  it("flags EXTERNAL_SETTLEMENT_MISMATCH even when status is SENT and EXTERNAL_SETTLEMENT_FAILED when terms match", async () => {
    const f = await setupFixture();
    const sentSwap = await buildExternalConfirmationEnvelope({
      traceId: f.intent.trace_id,
      executorDid: "did:bank:external-clearing",
      externalRef: "CLR-SENT-SWAP",
      settlementStatus: "SENT",
      settled: { ...f.payment, account: "ACC-DIVERTED-666" },
      executorKey: f.extKey,
    });
    const rSentSwap = await reconcileChain({
      traceId: f.intent.trace_id,
      mandate: f.mandate,
      intent: f.intent,
      acceptance: f.acceptance,
      execution: f.execution,
      externalConfirmation: sentSwap,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(rSentSwap.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rSentSwap.first_divergence_stage).toBe("EXTERNAL_SETTLEMENT");
    expect(rSentSwap.reason_code).toBe("EXTERNAL_SETTLEMENT_MISMATCH");

    const failedExt = await buildExternalConfirmationEnvelope({
      traceId: f.intent.trace_id,
      executorDid: "did:bank:external-clearing",
      externalRef: "CLR-FAIL",
      settlementStatus: "FAILED",
      settled: f.payment,
      executorKey: f.extKey,
    });
    const rFailed = await reconcileChain({
      traceId: f.intent.trace_id,
      mandate: f.mandate,
      intent: f.intent,
      acceptance: f.acceptance,
      execution: f.execution,
      externalConfirmation: failedExt,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(rFailed.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rFailed.first_divergence_stage).toBe("EXTERNAL_SETTLEMENT");
    expect(rFailed.reason_code).toBe("EXTERNAL_SETTLEMENT_FAILED");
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
    expect(enforced.reason_code).toBe("POLICY_BLOCKED_INTENT_MISMATCH");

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
    expect(passive.reason_code).toBe("INTENT_MISMATCH");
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
    expect(rSent.first_divergence_stage).toBeNull();
    expect(rSent.reason_code).toBe("SENT_NOT_CREDITED");

    const rNone = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent,
      acceptance: f.acceptance, execution: f.execution,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rNone.verdict).toBe("UNCONFIRMED");
    expect(rNone.first_divergence_stage).toBeNull();
    expect(rNone.reason_code).toBe("NO_EXTERNAL_CONFIRMATION");
  });

  it("reports MANDATE_MISSING and MANDATE_HASH_MISMATCH", async () => {
    const f = await setupFixture();
    const missing = await reconcileChain({
      traceId: f.intent.trace_id,
      intent: f.intent,
      acceptance: f.acceptance,
      execution: f.execution,
      externalConfirmation: f.externalConfirmation,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(missing.verdict).toBe("DIVERGENCE_DETECTED");
    expect(missing.first_divergence_stage).toBe("MANDATE");
    expect(missing.reason_code).toBe("MANDATE_MISSING");

    const { envelope: otherMandate } = await buildMandateEnvelope({
      principalDid: "did:principal:bank-a-human",
      authorizedAgentDid: "did:workload:bank-a-agent",
      scope: { tool_name: "execute_payment", recipient: "Other Corp", account: "ACC-Z-999", max_amount_usd: 100, currency: "USD" },
      ttlSeconds: 300,
      principalKey: f.principalKey,
    });
    const hashMismatch = await reconcileChain({
      traceId: f.intent.trace_id,
      mandate: otherMandate,
      intent: f.intent,
      acceptance: f.acceptance,
      execution: f.execution,
      externalConfirmation: f.externalConfirmation,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(hashMismatch.verdict).toBe("DIVERGENCE_DETECTED");
    expect(hashMismatch.first_divergence_stage).toBe("MANDATE");
    expect(hashMismatch.reason_code).toBe("MANDATE_HASH_MISMATCH");
  });

  it("blocks replay, expired mandate on trusted clock, malformed expires_at, args_hash smuggling, single-signed execution, EXECUTION_FAILED, EXECUTION_MISMATCH, and forged external confirmation", async () => {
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
    expect(expired.first_divergence_stage).toBe("MANDATE");
    expect(expired.reason_code).toBe("MANDATE_EXPIRED");

    // Re-sign a mandate with a malformed expires_at to ensure fail-closed NaN handling
    const badExpiryBase = { ...f.mandate, expires_at: "not-a-valid-iso-date" };
    const { signatures: _s, ...badExpiryUnsigned } = badExpiryBase;
    const badExpirySig = await signEnvelope(badExpiryUnsigned as unknown as Record<string, unknown>, f.principalKey, "principal");
    const badExpiryMandate = { ...badExpiryUnsigned, signatures: [badExpirySig] };
    const badExpiryHash = computeEnvelopeHash(badExpiryMandate as unknown as Record<string, unknown>);
    const { envelope: badExpiryIntent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent",
      vcRef: "vc:test",
      targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy",
      toolName: "execute_payment",
      toolSchemaHash: "h1",
      mcpSessionId: "s1",
      args: f.payment,
      proxyKey: f.proxyAKey,
      mandateHash: badExpiryHash,
      payment: f.payment,
    });
    const rBadExpiry = await reconcileChain({
      traceId: badExpiryIntent.trace_id,
      mandate: badExpiryMandate,
      intent: badExpiryIntent,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(rBadExpiry.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rBadExpiry.first_divergence_stage).toBe("MANDATE");
    expect(rBadExpiry.reason_code).toBe("MANDATE_EXPIRED");

    // Extra field smuggled into args (args_hash != sha256Json(intent.payment))
    const { envelope: smuggledIntent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent",
      vcRef: "vc:test",
      targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy",
      toolName: "execute_payment",
      toolSchemaHash: "h1",
      mcpSessionId: "s1",
      args: { ...f.payment, override: "evil" },
      proxyKey: f.proxyAKey,
      mandateHash: f.mandateHash,
      payment: f.payment,
    });
    const rSmuggled = await reconcileChain({
      traceId: smuggledIntent.trace_id,
      mandate: f.mandate,
      intent: smuggledIntent,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(rSmuggled.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rSmuggled.first_divergence_stage).toBe("INTENT");
    expect(rSmuggled.reason_code).toBe("INTENT_MISMATCH");

    // Single-signed ExecutionEnvelope
    const singleSignedExec = { ...f.execution, signatures: [f.execution.signatures[0]] };
    const rSingle = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent,
      acceptance: f.acceptance, execution: singleSignedExec, externalConfirmation: f.externalConfirmation,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rSingle.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rSingle.first_divergence_stage).toBe("EXECUTION");
    expect(rSingle.reason_code).toBe("EXECUTION_INVALID_SIGNATURE");

    // EXECUTION_FAILED
    const failedExecA = await buildExecutionEnvelope({
      intentEnvelope: f.intent,
      acceptanceReceipt: f.acceptance,
      status: "FAILED",
      outputData: { error: "bank timeout" },
      proxyKey: f.proxyAKey,
      payment: f.payment,
    });
    const failedExecSigB = await signEnvelope(failedExecA as unknown as Record<string, unknown>, f.proxyBKey, "proxy");
    const failedExec = { ...failedExecA, signatures: [...failedExecA.signatures, failedExecSigB] };
    const rExecFailed = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent,
      acceptance: f.acceptance, execution: failedExec, externalConfirmation: f.externalConfirmation,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rExecFailed.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rExecFailed.first_divergence_stage).toBe("EXECUTION");
    expect(rExecFailed.reason_code).toBe("EXECUTION_FAILED");

    // EXECUTION_MISMATCH (execution.payment differs from intent.payment)
    const mismatchExecA = await buildExecutionEnvelope({
      intentEnvelope: f.intent,
      acceptanceReceipt: f.acceptance,
      status: "COMPLETED",
      outputData: { ok: true },
      proxyKey: f.proxyAKey,
      payment: { ...f.payment, account: "ACC-EXEC-SWAP" },
    });
    const mismatchExecSigB = await signEnvelope(mismatchExecA as unknown as Record<string, unknown>, f.proxyBKey, "proxy");
    const mismatchExec = { ...mismatchExecA, signatures: [...mismatchExecA.signatures, mismatchExecSigB] };
    const rExecMismatch = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent,
      acceptance: f.acceptance, execution: mismatchExec, externalConfirmation: f.externalConfirmation,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rExecMismatch.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rExecMismatch.first_divergence_stage).toBe("EXECUTION");
    expect(rExecMismatch.reason_code).toBe("EXECUTION_MISMATCH");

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

    // Validly signed external confirmation from an untrusted executor_did
    const untrustedKey = await generateKeyPair("did:bank:evil-clearing#key-1");
    await f.reg.registerByKid(untrustedKey.kid, Buffer.from(untrustedKey.publicKey).toString("hex"), undefined, "2026-01-01T00:00:00.000Z", "external_executor");
    const untrustedExt = await buildExternalConfirmationEnvelope({
      traceId: f.intent.trace_id,
      executorDid: "did:bank:evil-clearing",
      externalRef: "EVIL-1",
      settlementStatus: "CREDITED",
      settled: f.payment,
      executorKey: untrustedKey,
    });
    const rUntrusted = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent,
      acceptance: f.acceptance, execution: f.execution, externalConfirmation: untrustedExt,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rUntrusted.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rUntrusted.first_divergence_stage).toBe("EXTERNAL_SETTLEMENT");
    expect(rUntrusted.reason_code).toBe("EXTERNAL_INVALID_SIGNATURE");
  });

  it("rejects invalid mandate/intent/acceptance signatures, same-DID acceptance, hash mismatches, and missing intermediate stages", async () => {
    const f = await setupFixture();

    // Mandate signed with wrong role key (proxy key forging principal mandate)
    const badMandate = { ...f.mandate, signatures: [await signEnvelope(f.mandate as unknown as Record<string, unknown>, f.proxyAKey, "principal")] };
    const rBadMandate = await reconcileChain({
      traceId: f.intent.trace_id, mandate: badMandate, intent: f.intent,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rBadMandate.reason_code).toBe("MANDATE_INVALID_SIGNATURE");

    // Intent with tampered payment after signing -> INTENT_INVALID_SIGNATURE
    const tamperedIntent = { ...f.intent, payment: { ...f.payment, account: "ACC-TAMPERED" } };
    const rBadIntent = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: tamperedIntent,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rBadIntent.first_divergence_stage).toBe("INTENT");
    expect(rBadIntent.reason_code).toBe("INTENT_INVALID_SIGNATURE");

    // Acceptance signed by same DID as intent -> ACCEPTANCE_INVALID_SIGNATURE
    const selfAccepted = await buildAcceptanceReceipt({
      intentEnvelope: f.intent, policyEvalInput: { decision: "ACCEPTED" }, proxyKey: f.proxyAKey,
    });
    const rSelfAcc = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent, acceptance: selfAccepted,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rSelfAcc.first_divergence_stage).toBe("ACCEPTANCE");
    expect(rSelfAcc.reason_code).toBe("ACCEPTANCE_INVALID_SIGNATURE");

    // Acceptance bound to a different intent_hash -> ACCEPTANCE_HASH_MISMATCH
    const wrongHashAcc = await buildAcceptanceReceipt({
      intentEnvelope: { ...f.intent, payload: { ...f.intent.payload, nonce: "deadbeef" } },
      policyEvalInput: { decision: "ACCEPTED" },
      proxyKey: f.proxyBKey,
    });
    const rAccHash = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent, acceptance: wrongHashAcc,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rAccHash.first_divergence_stage).toBe("ACCEPTANCE");
    expect(rAccHash.reason_code).toBe("ACCEPTANCE_HASH_MISMATCH");

    // Execution missing acceptance receipt -> EXECUTION_MISMATCH (acceptance_hash mismatch)
    const rExecNoAcc = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent,
      acceptance: f.acceptance,
      execution: {
        ...f.execution,
        acceptance_hash: "0".repeat(64),
        signatures: [
          await signEnvelope({ ...f.execution, acceptance_hash: "0".repeat(64) } as unknown as Record<string, unknown>, f.proxyAKey, "proxy"),
          await signEnvelope({ ...f.execution, acceptance_hash: "0".repeat(64) } as unknown as Record<string, unknown>, f.proxyBKey, "proxy"),
        ],
      },
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rExecNoAcc.first_divergence_stage).toBe("EXECUTION");
    expect(rExecNoAcc.reason_code).toBe("EXECUTION_MISMATCH");

    // External confirmation matches mandate (max 5000) but differs from intent (4800)
    const { envelope: capMandate, mandateHash: capHash } = await buildMandateEnvelope({
      principalDid: "did:principal:bank-a-human",
      authorizedAgentDid: "did:workload:bank-a-agent",
      scope: { tool_name: "execute_payment", recipient: "Acme Corp", account: "ACC-A-001", max_amount_usd: 5000, currency: "USD" },
      ttlSeconds: 300,
      principalKey: f.principalKey,
    });
    const { envelope: capIntent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent", vcRef: "vc:test", targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy", toolName: "execute_payment", toolSchemaHash: "h1", mcpSessionId: "s1",
      args: f.payment, proxyKey: f.proxyAKey, mandateHash: capHash, payment: f.payment,
    });
    const capAcc = await buildAcceptanceReceipt({ intentEnvelope: capIntent, policyEvalInput: { decision: "ACCEPTED" }, proxyKey: f.proxyBKey });
    const capExecA = await buildExecutionEnvelope({ intentEnvelope: capIntent, acceptanceReceipt: capAcc, status: "COMPLETED", outputData: { ok: true }, proxyKey: f.proxyAKey, payment: f.payment });
    const capExec = { ...capExecA, signatures: [...capExecA.signatures, await signEnvelope(capExecA as unknown as Record<string, unknown>, f.proxyBKey, "proxy")] };
    const capExt = await buildExternalConfirmationEnvelope({
      traceId: capIntent.trace_id, executorDid: "did:bank:external-clearing", externalRef: "CLR-AMT",
      settlementStatus: "CREDITED", settled: { ...f.payment, amount_usd: 4900 }, executorKey: f.extKey,
    });
    const rAmtDiff = await reconcileChain({
      traceId: capIntent.trace_id, mandate: capMandate, intent: capIntent, acceptance: capAcc, execution: capExec, externalConfirmation: capExt,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rAmtDiff.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rAmtDiff.first_divergence_stage).toBe("EXTERNAL_SETTLEMENT");
    expect(rAmtDiff.reason_code).toBe("EXTERNAL_SETTLEMENT_MISMATCH");

    // Missing execution stage while external confirmation succeeded must NOT return MATCH
    const rMissingExec = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent,
      acceptance: f.acceptance, externalConfirmation: f.externalConfirmation,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rMissingExec.verdict).toBe("UNCONFIRMED");

    // Revoked key fails closed at observedAt
    const revokeTs = new Date(Date.now() + 10_000).toISOString();
    const revokeSig = await signEnvelope({ did: "did:workload:bank-a-proxy", revoke_kid: f.proxyAKey.kid, timestamp: revokeTs }, f.proxyAKey, "proxy");
    await f.reg.revokeByKid(f.proxyAKey.kid, revokeSig, revokeTs);
    const rRevoked = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate, intent: f.intent,
      acceptance: f.acceptance, execution: f.execution, externalConfirmation: f.externalConfirmation,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: { ...f.observedAt, intent: revokeTs },
    });
    expect(rRevoked.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rRevoked.first_divergence_stage).toBe("INTENT");
    expect(rRevoked.reason_code).toBe("INTENT_INVALID_SIGNATURE");

    // evaluateMandatePolicy rejects bad mandate sig, mandate_hash mismatch, wrong tool_name/agent, and malformed payment (extra key)
    expect((await evaluateMandatePolicy(badMandate, f.intent, f.resolveKey, f.observedAt.intent)).reasonCode).toBe("MANDATE_INVALID_SIGNATURE");
    expect((await evaluateMandatePolicy(f.mandate, { ...f.intent, mandate_hash: "bad" }, f.resolveKey, f.observedAt.intent)).reasonCode).toBe("MANDATE_HASH_MISMATCH");
    const badPayIntent = { ...f.intent, payment: { ...f.payment, extra: "nope" } as unknown as typeof f.payment };
    expect((await evaluateMandatePolicy(f.mandate, badPayIntent, f.resolveKey, f.observedAt.intent)).reasonCode).toBe("INTENT_MISMATCH");

    // Missing intent must never return MATCH
    const rNoIntent = await reconcileChain({
      traceId: f.intent.trace_id, mandate: f.mandate,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rNoIntent.verdict).toBe("UNCONFIRMED");
    expect(rNoIntent.stages[1].status).toBe("MISSING");

    // REJECTED acceptance with a later execution present must NOT set blocked_pre_execution
    const roguePay = { ...f.payment, account: "ACC-ROGUE-999" };
    const { envelope: rogueIntent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent", vcRef: "vc:test", targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy", toolName: "execute_payment", toolSchemaHash: "h1", mcpSessionId: "s1",
      args: roguePay, proxyKey: f.proxyAKey, mandateHash: f.mandateHash, payment: roguePay,
    });
    const rogueRejected = await buildAcceptanceReceipt({ intentEnvelope: rogueIntent, policyEvalInput: { decision: "REJECTED" }, proxyKey: f.proxyBKey, decision: "REJECTED" });
    const rogueExecA = await buildExecutionEnvelope({ intentEnvelope: rogueIntent, acceptanceReceipt: rogueRejected, status: "COMPLETED", outputData: { ok: true }, proxyKey: f.proxyAKey, payment: roguePay });
    const rogueExec = { ...rogueExecA, signatures: [...rogueExecA.signatures, await signEnvelope(rogueExecA as unknown as Record<string, unknown>, f.proxyBKey, "proxy")] };
    const rBypass = await reconcileChain({
      traceId: rogueIntent.trace_id, mandate: f.mandate, intent: rogueIntent,
      acceptance: rogueRejected, execution: rogueExec,
      resolveKey: f.resolveKey, trustedExternalExecutorDids: TRUSTED_EXECUTORS, observedAt: f.observedAt,
    });
    expect(rBypass.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rBypass.blocked_pre_execution).toBe(false);
  });

  it("prioritizes MANDATE_MISSING over later mismatches and does not leak unauthenticated mandate/intent fields downstream", async () => {
    const f = await setupFixture();

    // Missing mandate + later stage MISMATCH (external account swap) -> MANDATE_MISSING wins
    const swappedExt = await buildExternalConfirmationEnvelope({
      traceId: f.intent.trace_id,
      executorDid: "did:bank:external-clearing",
      externalRef: "CLR-NO-MANDATE",
      settlementStatus: "CREDITED",
      settled: { ...f.payment, account: "ACC-DIVERTED-666" },
      executorKey: f.extKey,
    });
    const rMissingWithLaterMismatch = await reconcileChain({
      traceId: f.intent.trace_id,
      intent: f.intent,
      acceptance: f.acceptance,
      execution: f.execution,
      externalConfirmation: swappedExt,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(rMissingWithLaterMismatch.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rMissingWithLaterMismatch.first_divergence_stage).toBe("MANDATE");
    expect(rMissingWithLaterMismatch.reason_code).toBe("MANDATE_MISSING");

    // Missing mandate + REJECTED acceptance (no execution/external) -> REJECTED_BY_POLICY at MANDATE (MANDATE_MISSING)
    const rejected = await buildAcceptanceReceipt({
      intentEnvelope: f.intent,
      policyEvalInput: { decision: "REJECTED" },
      proxyKey: f.proxyBKey,
      decision: "REJECTED",
    });
    const rMissingRejected = await reconcileChain({
      traceId: f.intent.trace_id,
      intent: f.intent,
      acceptance: rejected,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(rMissingRejected.verdict).toBe("REJECTED_BY_POLICY");
    expect(rMissingRejected.first_divergence_stage).toBe("MANDATE");
    expect(rMissingRejected.reason_code).toBe("MANDATE_MISSING");
    expect(rMissingRejected.blocked_pre_execution).toBe(true);

    // Forged mandate with spoofed scope must NOT leak into payment_comparison or downstream diffs
    const forgedMandate = {
      ...f.mandate,
      scope: { ...f.mandate.scope, account: "ACC-SPOOFED-MANDATE", max_amount_usd: 1 },
      signatures: [await signEnvelope(f.mandate as unknown as Record<string, unknown>, f.proxyAKey, "principal")],
    };
    const rForgedMandate = await reconcileChain({
      traceId: f.intent.trace_id,
      mandate: forgedMandate,
      intent: f.intent,
      acceptance: f.acceptance,
      execution: f.execution,
      externalConfirmation: f.externalConfirmation,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(rForgedMandate.first_divergence_stage).toBe("MANDATE");
    expect(rForgedMandate.reason_code).toBe("MANDATE_INVALID_SIGNATURE");
    expect(rForgedMandate.payment_comparison.mandate).toBeNull();
    expect(rForgedMandate.stages[1].status).toBe("OK");
    expect(rForgedMandate.stages[1].diffs).toEqual([]);
    expect(rForgedMandate.stages[4].status).toBe("OK");
    expect(rForgedMandate.stages[4].diffs).toEqual([]);

    // Tampered intent payment must NOT leak into payment_comparison or downstream external diffs
    const tamperedIntent = {
      ...f.intent,
      payment: { ...f.payment, account: "ACC-TAMPERED-INTENT" },
    };
    const rTamperedIntent = await reconcileChain({
      traceId: f.intent.trace_id,
      mandate: f.mandate,
      intent: tamperedIntent,
      acceptance: f.acceptance,
      execution: f.execution,
      externalConfirmation: f.externalConfirmation,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(rTamperedIntent.first_divergence_stage).toBe("INTENT");
    expect(rTamperedIntent.reason_code).toBe("INTENT_INVALID_SIGNATURE");
    expect(rTamperedIntent.payment_comparison.intent).toBeNull();
    expect(rTamperedIntent.stages[4].status).toBe("OK");
    expect(rTamperedIntent.stages[4].diffs).toEqual([]);

    // Authentic intent with INTENT_MISMATCH (valid signature) MUST still show in payment_comparison.intent
    const roguePay = { ...f.payment, account: "ACC-ROGUE-999" };
    const { envelope: rogueIntent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent", vcRef: "vc:test", targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy", toolName: "execute_payment", toolSchemaHash: "h1", mcpSessionId: "s1",
      args: roguePay, proxyKey: f.proxyAKey, mandateHash: f.mandateHash, payment: roguePay,
    });
    const rAuthenticMismatch = await reconcileChain({
      traceId: rogueIntent.trace_id,
      mandate: f.mandate,
      intent: rogueIntent,
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(rAuthenticMismatch.reason_code).toBe("INTENT_MISMATCH");
    expect(rAuthenticMismatch.payment_comparison.intent?.account).toBe("ACC-ROGUE-999");
  });
});

describe("evaluateMandatePolicy", () => {
  it("accepts honest intent and rejects account swap, over-limit, expired, and args_hash mismatch", async () => {
    const f = await setupFixture();

    const ok = await evaluateMandatePolicy(f.mandate, f.intent, f.resolveKey, f.observedAt.intent);
    expect(ok.valid).toBe(true);
    expect(ok.diffs).toEqual([]);

    // Account swap
    const swapPay = { ...f.payment, account: "ACC-ROGUE-999" };
    const { envelope: swapIntent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent",
      vcRef: "vc:test",
      targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy",
      toolName: "execute_payment",
      toolSchemaHash: "h1",
      mcpSessionId: "s1",
      args: swapPay,
      proxyKey: f.proxyAKey,
      mandateHash: f.mandateHash,
      payment: swapPay,
    });
    const swapRes = await evaluateMandatePolicy(f.mandate, swapIntent, f.resolveKey, f.observedAt.intent);
    expect(swapRes.valid).toBe(false);
    expect(swapRes.reasonCode).toBe("INTENT_MISMATCH");

    // Over-limit amount (exact integer-cent comparison)
    const overPay = { ...f.payment, amount_usd: 4800.01 };
    const { envelope: overIntent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent",
      vcRef: "vc:test",
      targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy",
      toolName: "execute_payment",
      toolSchemaHash: "h1",
      mcpSessionId: "s1",
      args: overPay,
      proxyKey: f.proxyAKey,
      mandateHash: f.mandateHash,
      payment: overPay,
    });
    const overRes = await evaluateMandatePolicy(f.mandate, overIntent, f.resolveKey, f.observedAt.intent);
    expect(overRes.valid).toBe(false);
    expect(overRes.reasonCode).toBe("INTENT_MISMATCH");
    expect(overRes.diffs.some((d) => d.field === "amount_usd")).toBe(true);

    // Recipient, currency, tool_name, and unauthorized agent DID mismatches
    const wrongAllPay = { recipient: "Evil Corp", account: "ACC-A-001", amount_usd: 100, currency: "EUR" };
    const { envelope: wrongAllIntent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:rogue-agent",
      vcRef: "vc:test",
      targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy",
      toolName: "wire_transfer",
      toolSchemaHash: "h1",
      mcpSessionId: "s1",
      args: wrongAllPay,
      proxyKey: f.proxyAKey,
      mandateHash: f.mandateHash,
      payment: wrongAllPay,
    });
    const wrongAllRes = await evaluateMandatePolicy(f.mandate, wrongAllIntent, f.resolveKey, f.observedAt.intent);
    expect(wrongAllRes.valid).toBe(false);
    expect(wrongAllRes.diffs.map((d) => d.field)).toEqual(
      expect.arrayContaining(["tool_name", "signature", "recipient", "currency"])
    );

    // Expired on trusted clock
    const expRes = await evaluateMandatePolicy(f.mandate, f.intent, f.resolveKey, "2099-01-01T00:00:00.000Z");
    expect(expRes.valid).toBe(false);
    expect(expRes.reasonCode).toBe("MANDATE_EXPIRED");

    // args_hash smuggling
    const smuggledIntent = {
      ...f.intent,
      payload: { ...f.intent.payload, args_hash: computeEnvelopeHash({ ...f.payment, override: "evil" }) },
    };
    const evalRes = await evaluateMandatePolicy(f.mandate, smuggledIntent, f.resolveKey, f.observedAt.intent);
    expect(evalRes.valid).toBe(false);
    expect(evalRes.reasonCode).toBe("INTENT_MISMATCH");
    expect(evalRes.diffs.some((d) => d.field === "args_hash")).toBe(true);
  });

  it("fails closed without throwing when envelope signatures are malformed", async () => {
    const f = await setupFixture();
    const badSigs = "not-an-array" as unknown as typeof f.mandate.signatures;
    const mixedSigs = [null, 42, { role: "proxy", kid: 123 }] as unknown as typeof f.execution.signatures;

    const rMalformed = await reconcileChain({
      traceId: f.intent.trace_id,
      mandate: { ...f.mandate, signatures: badSigs },
      intent: { ...f.intent, signatures: mixedSigs },
      acceptance: { ...f.acceptance, signatures: mixedSigs },
      execution: { ...f.execution, signatures: mixedSigs },
      externalConfirmation: { ...f.externalConfirmation, signatures: badSigs },
      resolveKey: f.resolveKey,
      trustedExternalExecutorDids: TRUSTED_EXECUTORS,
      observedAt: f.observedAt,
    });
    expect(rMalformed.verdict).toBe("DIVERGENCE_DETECTED");
    expect(rMalformed.first_divergence_stage).toBe("MANDATE");
    expect(rMalformed.reason_code).toBe("MANDATE_INVALID_SIGNATURE");
    expect(rMalformed.stages.every((s) => s.signature_valid === false)).toBe(true);

    const polRes = await evaluateMandatePolicy({ ...f.mandate, signatures: badSigs }, f.intent, f.resolveKey, f.observedAt.intent);
    expect(polRes.valid).toBe(false);
    expect(polRes.reasonCode).toBe("MANDATE_INVALID_SIGNATURE");
  });
});
