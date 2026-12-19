import express from "express";
import cors from "cors";
import { createHash } from "crypto";
import { fileURLToPath } from "url";
import {
  loadOrCreateKeyPair,
  ProxyBGateway,
  DAGLedger,
  NonceRegistry,
  RiskBudgetEngine,
  KeyRegistry,
  type PublicKeySource,
  type IntentEnvelope,
  type AcceptanceReceipt,
  type ExecutionEnvelope,
  type MandateEnvelope,
  type KeyPair,
  type SignatureBlock,
  type SignerRole,
  VALID_SIGNER_ROLES,
  evaluateMandatePolicy,
  validatePaymentTerms,
  toCents,
  computeEnvelopeHash,
  verifySignature,
  didFromKid,
} from "@trustagentai/a2a-core";
import {
  initDb,
  setSseBus,
  saveEnvelope,
  getEnvelopes, 
  clearEnvelopes, 
  getEnvelopesByTraceId, 
  getAnchorByTxHash, 
  getAnchorByTraceId, 
  getAnchorLeaves, 
  getDisputePackByTraceId,
  saveThought,
  getThoughts,
  getAnchors,
  verifyEnvelopeChain
} from "./db.js";
import { SseBus } from "./sse.js";
import { registerWithWitness } from "./key-exchange.js";

const PORT = Number(process.env.PORT ?? 3002);
const DB_PATH = process.env.DB_PATH ?? "/data/bank-b.db";
const TRUSTAGENT_URL = process.env.TRUSTAGENT_URL;
const KEYSTORE_PATH = process.env.KEYSTORE_PATH ?? "/data/bank-b-keystore.json";
const KEYSTORE_KEK = process.env.KEYSTORE_KEK;
const PROXY_KID = "did:workload:bank-b-proxy#key-1";
const BANK_A_DID = "did:workload:bank-a-agent";
const ANCHOR_URL = process.env.ANCHOR_URL ?? "http://bank-b-anchor:5001";
const BASESCAN_TX_URL = "https://sepolia.basescan.org/tx/0x";

// ── Merkle helpers ─────────────────────────────────────────────────────────

function sha256buf(data: Buffer): Buffer {
  return Buffer.from(createHash("sha256").update(data).digest());
}

function verifyProof(leafHash: string, proofPath: Array<{ hash: string; position: string }>, expectedRoot: string): boolean {
  let current = leafHash;
  for (const step of proofPath) {
    const combined = step.position === "right"
      ? Buffer.from(current + step.hash, "hex")
      : Buffer.from(step.hash + current, "hex");
    current = sha256buf(combined).toString("hex");
  }
  return current === expectedRoot;
}

// Module-level state so /reset can recreate it without restarting the server
let ledger: DAGLedger;
let nonceRegistry: NonceRegistry;
let budgetEngine: RiskBudgetEngine;
let proxyB: ProxyBGateway;

function initProxyB(proxyBKey: KeyPair, proxyAPublicKeys: PublicKeySource) {
  ledger = new DAGLedger();
  nonceRegistry = new NonceRegistry();
  budgetEngine = new RiskBudgetEngine();
  budgetEngine.registerPolicy({
    did: BANK_A_DID,
    maxSingleActionUsd: 1_000_000, // Loosened: Agent decides
    dailyBudgetUsd: 1_000_000, // Loosened: Agent decides
    allowedTools: [
      "get_security_report", "security_posture_report", "get_security_posture_report", "get_document", "execute_wire_transfer", "execute_payment",
      "GetSecurityReport", "SecurityPostureReport", "GetSecurityPostureReport", "GetDocument", "ExecuteWireTransfer",
      "get-security-report", "security-posture-report", "execute-wire-transfer"
    ],
  });
  proxyB = new ProxyBGateway({
    proxyKey: proxyBKey,
    proxyAPublicKeys,
    nonceRegistry,
    budgetEngine,
    ledger,
  });
}

export interface ServerConfig {
  dbPath: string;
  keystorePath: string;
  keystoreKek: string;
  externalBankUrl?: string;
  trustAgentUrl?: string;
  policyMode?: "passive" | "enforcement";
  demoMode?: boolean;
}

export async function buildServer(config: ServerConfig): Promise<{ app: express.Express }> {
  const proxyKey = await loadOrCreateKeyPair(PROXY_KID, config.keystorePath, config.keystoreKek);
  initDb(config.dbPath);
  const sseBus = new SseBus();
  setSseBus(sseBus);

  const witnessUrl = config.trustAgentUrl ?? process.env.TRUSTAGENT_URL ?? TRUSTAGENT_URL;
  const externalBankUrl = config.externalBankUrl ?? process.env.EXTERNAL_BANK_URL;
  const serverPolicyMode: "passive" | "enforcement" =
    config.policyMode ?? (process.env.POLICY_MODE === "passive" ? "passive" : "enforcement");
  const demoMode = config.demoMode ?? process.env.DEMO_MODE === "true";

  const proxyAPublicKeys = new KeyRegistry();
  const activeProxyKeys: PublicKeySource = {
    get: (kid) => proxyAPublicKeys.resolveActiveByKid(kid, new Date().toISOString(), "proxy"),
  };
  initProxyB(proxyKey, activeProxyKeys);

  // Delta #3: register our key with the independent witness so it can verify
  // our Acceptance signature before co-signing. Best-effort in the background.
  if (witnessUrl) {
    const pubHex = Buffer.from(proxyKey.publicKey).toString("hex");
    registerWithWitness(witnessUrl, PROXY_KID, pubHex).catch((e) =>
      console.warn("[key-exchange] witness registration failed", e)
    );
  }

  const pendingAnchorTraces = new Set<string>();
  const acceptedHandshakes = new Map<
    string,
    { intent: IntentEnvelope; acceptance: AcceptanceReceipt; settlementScenario: string; executed: boolean }
  >();
  const consumedMandates = new Map<string, string>();
  const inFlightMandates = new Set<string>();

  async function postWitnessEvidence(envelope: unknown): Promise<void> {
    if (!witnessUrl) return;
    try {
      const resp = await fetch(`${witnessUrl}/evidence`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ envelope }),
        signal: AbortSignal.timeout(5000),
      });
      if (!resp.ok) {
        console.warn(`[bank-b-proxy] witness /evidence returned ${resp.status}`);
      }
    } catch (err) {
      console.warn("[bank-b-proxy] witness /evidence request failed:", err);
    }
  }

  async function runAnchor(traceIds: string[]) {
    try {
      traceIds.forEach((tid) =>
        sseBus.broadcast("anchor-pending", { traceId: tid, ts: new Date().toISOString() })
      );
      const response = await fetch(`${ANCHOR_URL}/anchor`, { method: "POST" });
      const data = await response.json();
      if (response.ok && data.status === "success") {
        const anchored: string[] = [...new Set<string>(data.traceIds || traceIds)];
        anchored.forEach((tid) => {
          sseBus.broadcast("anchor-complete", {
            traceId: tid,
            merkleRoot: data.merkleRoot,
            txHash: data.txHash,
            blockNumber: data.blockNumber,
            basescanUrl: data.basescanUrl,
            ts: new Date().toISOString()
          });
          console.log(`[bank-b-proxy] ANCHORED ${tid} — block ${data.blockNumber}`);
        });
      } else if (response.ok && data.status === "noop") {
        console.log(`[bank-b-proxy] Anchor noop (nothing pending)`);
      } else {
        const errorMsg = data.error || data.message || "Unknown error";
        console.error(`[bank-b-proxy] Anchor failed:`, errorMsg);
        traceIds.forEach((tid) =>
          sseBus.broadcast("anchor-failed", { traceId: tid, error: errorMsg, ts: new Date().toISOString() })
        );
      }
    } catch (err) {
      console.error(`[bank-b-proxy] Anchor request failed:`, err);
      traceIds.forEach((tid) =>
        sseBus.broadcast("anchor-failed", { traceId: tid, error: String(err), ts: new Date().toISOString() })
      );
    }
  }

  const app = express();
  app.use(express.json());
  app.use(cors({ origin: "*" }));
  app.use((req, _res, next) => {
    console.log(`[bank-b-proxy] ${req.method} ${req.url}`);
    next();
  });

  app.get("/health", (_req, res) => res.json({ ok: true }));

  app.post("/register-peer-key", async (req, res) => {
    const { kid, publicKeyHex, endorsement, timestamp, role } = req.body as {
      kid?: string;
      publicKeyHex?: string;
      endorsement?: SignatureBlock;
      /** Required alongside `endorsement` — the exact timestamp the caller
       *  signed into the rotation attestation. */
      timestamp?: string;
      role?: SignerRole;
    };
    if (!kid || !publicKeyHex) {
      res.status(400).json({ error: "kid and publicKeyHex are required" });
      return;
    }
    if (endorsement && !timestamp) {
      res.status(400).json({ error: "timestamp is required alongside endorsement" });
      return;
    }
    const resolvedRole: SignerRole = role ?? "proxy";
    if (!VALID_SIGNER_ROLES.has(resolvedRole)) {
      res.status(400).json({ error: "Invalid signer role" });
      return;
    }
    try {
      await proxyAPublicKeys.registerByKid(kid, publicKeyHex, endorsement, timestamp, resolvedRole);
      console.log(`[bank-b-proxy] registered peer key: ${kid} (role=${resolvedRole})`);
      res.json({ ok: true });
    } catch (err) {
      console.warn(`[bank-b-proxy] key registration refused for ${kid}`, err);
      res.status(400).json({ error: err instanceof Error ? err.message : "Key registration refused" });
    }
  });

  // Delta #6: revoke the currently active key for a DID (any of its kids),
  // and read back its full epoch history (the transparency log).
  app.post("/revoke-peer-key", async (req, res) => {
    const { kid, endorsement, timestamp } = req.body as {
      kid?: string;
      endorsement?: SignatureBlock;
      timestamp?: string;
    };
    if (!kid || !endorsement || !timestamp) {
      res.status(400).json({ error: "kid, endorsement, and timestamp are required" });
      return;
    }
    try {
      await proxyAPublicKeys.revokeByKid(kid, endorsement, timestamp);
      console.log(`[bank-b-proxy] revoked key: ${kid}`);
      res.json({ ok: true });
    } catch (err) {
      console.warn(`[bank-b-proxy] key revocation refused for ${kid}`, err);
      res.status(400).json({ error: String(err) });
    }
  });

  app.get("/key-history/:kid", (req, res) => {
    const history = proxyAPublicKeys.historyByKid(req.params.kid).map((e) => ({
      kid: e.kid,
      publicKeyHex: Buffer.from(e.publicKey).toString("hex"),
      validFrom: e.validFrom,
      validUntil: e.validUntil,
    }));
    res.json(history);
  });

  // TODO(security): unauthenticated demo endpoint — gated behind DEMO_MODE=true; add service auth before production.
  app.post("/reset", (_req, res) => {
    if (!demoMode) {
      res.status(403).json({ error: "reset is disabled unless DEMO_MODE=true" });
      return;
    }
    pendingAnchorTraces.clear();
    acceptedHandshakes.clear();
    consumedMandates.clear();
    inFlightMandates.clear();
    initProxyB(proxyKey, activeProxyKeys);
    clearEnvelopes();
    sseBus.broadcast("demo-reset", { ts: new Date().toISOString() });
    console.log("[bank-b-proxy] state reset");
    res.json({ ok: true });
  });

  app.post("/thought", (req, res) => {
    const { source = "bank-b", text } = req.body;
    const ts = new Date().toISOString();
    saveThought(source, text);
    sseBus.broadcast("thought", { source, text, ts });
    res.json({ ok: true });
  });

  app.get("/events", (_req, res) => sseBus.addClient(res));
  app.get("/envelopes", (_req, res) => res.json(getEnvelopes()));
  app.get("/thoughts", (_req, res) => res.json(getThoughts()));
  app.get("/anchors", (_req, res) => res.json(getAnchors()));
  app.get("/verify-chain", (_req, res) => res.json(verifyEnvelopeChain()));

  app.get("/dispute/:id", (req, res) => {
    // Try in-memory ledger first, fallback to DB
    let pack = ledger.getDisputePack(req.params.id);
    if (!pack || pack.entries.length === 0) {
      pack = getDisputePackByTraceId(req.params.id) as any;
    }
    res.json(pack);
  });

  app.post("/flush", (_req, res) => {
    const batch = ledger.flush();
    res.json({ ok: true, batch });
  });

  app.post("/accept", async (req, res) => {
    const { intent, estimated_cost_usd = 0, mandate, policy_mode, settlement_scenario } = req.body as {
      intent?: IntentEnvelope;
      estimated_cost_usd?: number;
      mandate?: MandateEnvelope;
      policy_mode?: string;
      settlement_scenario?: string;
    };

    if (!intent || typeof intent !== "object" || typeof intent.trace_id !== "string" || !Array.isArray(intent.signatures)) {
      res.status(400).json({ error: "Invalid intent envelope" });
      return;
    }

    let reservedMandateHash: string | undefined;
    try {
      const ts = new Date().toISOString();
      const tool = intent.target?.tool_name;
      const traceId = intent.trace_id;
      const mandateHash =
        typeof intent.mandate_hash === "string" && intent.mandate_hash.length > 0
          ? intent.mandate_hash
          : undefined;

      if (acceptedHandshakes.has(traceId)) {
        res.status(409).json({ error: "Duplicate trace_id: handshake already accepted" });
        return;
      }

      // TODO(security): caller-supplied policy_mode and settlement_scenario overrides are demo-only (DEMO_MODE=true).
      const effectivePolicyMode: "passive" | "enforcement" =
        demoMode && (policy_mode === "passive" || policy_mode === "enforcement")
          ? policy_mode
          : serverPolicyMode;
      const effectiveScenario =
        demoMode && typeof settlement_scenario === "string" ? settlement_scenario : "honest";

      let manualRejection: { reason: string; errorCode: number } | undefined;
      if (mandate !== undefined) {
        let failureReason: string | undefined;
        if (effectivePolicyMode === "enforcement" && mandateHash) {
          const existingTrace = consumedMandates.get(mandateHash);
          if ((existingTrace && existingTrace !== traceId) || inFlightMandates.has(mandateHash)) {
            failureReason = "MANDATE_REPLAYED: mandate_hash already consumed by another trace";
          } else {
            inFlightMandates.add(mandateHash);
            reservedMandateHash = mandateHash;
          }
        }
        if (!failureReason) {
          const evalRes = await evaluateMandatePolicy(
            mandate,
            intent,
            (kid, at, role) => proxyAPublicKeys.resolveActiveByKid(kid, at, role),
            ts
          );
          if (!evalRes.valid) failureReason = evalRes.summary;
        }
        if (effectivePolicyMode === "enforcement" && failureReason) {
          manualRejection = { reason: failureReason, errorCode: -32001 };
        }
      } else {
        // ── Call Bank-B Decision Agent (Real Agent Loop) ──
        try {
          const agentResp = await fetch("http://bank-b-agent:4002/decide", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ intent, cost: estimated_cost_usd }),
          });
          if (agentResp.ok) {
            const decision = await agentResp.json() as { decision: string; reason: string; errorCode?: string };
            if (decision.decision === "reject") {
              manualRejection = {
                reason: decision.reason,
                errorCode: decision.errorCode === "ERR_BUDGET_EXCEEDED" ? -32002 : -32001,
              };
            }
          }
        } catch (err) {
          console.error("[bank-b-proxy] Decision Agent unreachable, falling back to static policy:", err);
        }
      }

      const result = await proxyB.handleIntent(intent, estimated_cost_usd, manualRejection);

      if (result.error || !result.acceptance) {
        saveEnvelope(traceId + ":intent", "INTENT", traceId, intent, JSON.stringify(intent.signatures));
        if (result.denial) {
          saveEnvelope(traceId + ":denied", "DENIED", traceId, result.denial, JSON.stringify(result.denial.signatures));
          if (mandate !== undefined) {
            // Witness requires INTENT before ACCEPTANCE for causal ordering.
            await postWitnessEvidence(intent);
            await postWitnessEvidence(result.denial);
          }
        }

        sseBus.broadcast("intent-rejected", {
          traceId,
          tool,
          cost: estimated_cost_usd,
          errorCode: result.errorCode,
          reason: result.error,
          ts,
        });

        console.log(`[bank-b-proxy] REJECTED ${traceId} — ${result.error}`);
        res.status(400).json({
          error: result.error,
          errorCode: result.errorCode,
          ...(result.denial ? { acceptance: result.denial } : {}),
        });
        pendingAnchorTraces.add(traceId);
        return;
      }

      // Synchronous post-await re-checks prevent handshake overwrite and mandate TOCTOU races.
      if (acceptedHandshakes.has(traceId)) {
        res.status(409).json({ error: "Duplicate trace_id: handshake already accepted" });
        return;
      }
      if (mandate !== undefined && effectivePolicyMode === "enforcement" && mandateHash) {
        const existingTrace = consumedMandates.get(mandateHash);
        if (existingTrace && existingTrace !== traceId) {
          res.status(409).json({ error: "MANDATE_REPLAYED: mandate_hash already consumed by another trace" });
          return;
        }
      }

      acceptedHandshakes.set(traceId, {
        intent,
        acceptance: result.acceptance,
        settlementScenario: effectiveScenario,
        executed: false,
      });
      if (mandateHash && !consumedMandates.has(mandateHash)) {
        consumedMandates.set(mandateHash, traceId);
      }

      saveEnvelope(traceId + ":intent", "INTENT", traceId, intent, JSON.stringify(intent.signatures));
      saveEnvelope(traceId + ":acceptance", "ACCEPTANCE", traceId, result.acceptance, JSON.stringify(result.acceptance.signatures));

      sseBus.broadcast("intent-accepted", {
        traceId,
        tool,
        cost: estimated_cost_usd,
        ts,
      });

      console.log(`[bank-b-proxy] ACCEPTED ${traceId} — tool=${tool} cost=${estimated_cost_usd}`);
      res.json({ acceptance: result.acceptance });
    } catch (err) {
      console.error("[bank-b-proxy] /accept failed:", err);
      res.status(500).json({ error: "Internal server error" });
    } finally {
      if (reservedMandateHash) inFlightMandates.delete(reservedMandateHash);
    }
  });

  app.post("/anchor", async (_req, res) => {
    try {
      const response = await fetch(`${ANCHOR_URL}/anchor`, { method: "POST" });
      const data = await response.json();
      if (!response.ok) {
        res.status(500).json(data);
        return;
      }
      res.json(data);
    } catch (err) {
      res.status(500).json({ error: String(err) });
    }
  });

  app.get("/envelopes-by-trace/:traceId", (req, res) => {
    sseBus.broadcast("cross-check-result", { traceId: req.params.traceId, ts: new Date().toISOString() });
    res.json(getEnvelopesByTraceId(req.params.traceId));
  });

  app.get("/verify/:txHash", (req, res) => {
    const raw = req.params.txHash;
    const txHash = raw.startsWith("0x") ? raw.slice(2) : raw;
    const anchor = getAnchorByTxHash(txHash);
    if (!anchor) {
      res.status(404).json({ error: `No anchor found for tx ${txHash}` });
      return;
    }

    const leaves = getAnchorLeaves(anchor.batch_id);
    const verifiedLeaves = leaves.map((leaf) => {
      const proofPath = JSON.parse(leaf.proof_path) as Array<{ hash: string; position: string }>;
      
      // Fetch the actual envelope to show full flow verification
      const envelopes = getEnvelopesByTraceId(leaf.trace_id || "");
      const envelope = envelopes.find((e: any) => e.id === leaf.envelope_id);

      return {
        leafIndex: leaf.leaf_index,
        envelopeId: leaf.envelope_id,
        traceId: leaf.trace_id ?? null,
        envelopeType: leaf.envelope_type ?? null,
        leafHash: leaf.leaf_hash,
        proofPath,
        proofValid: verifyProof(leaf.leaf_hash, proofPath, anchor.merkle_root),
        payload: envelope ? JSON.parse((envelope as any).raw_payload) : null,
      };
    });

    res.json({
      ok: true,
      txHash: "0x" + anchor.tx_hash,
      blockNumber: anchor.block_number,
      merkleRoot: "0x" + anchor.merkle_root,
      batchId: anchor.batch_id,
      anchoredAt: anchor.created_at,
      leafCount: verifiedLeaves.length,
      allValid: verifiedLeaves.every((l) => l.proofValid),
      basescanUrl: BASESCAN_TX_URL + anchor.tx_hash,
      leaves: verifiedLeaves,
    });
  });

  app.get("/verify-trace/:traceId", (req, res) => {
    const traceId = req.params.traceId;
    const anchor = getAnchorByTraceId(traceId);
    if (!anchor) {
      res.status(404).json({ error: `No anchor found for trace ${traceId}` });
      return;
    }

    const leaves = getAnchorLeaves(anchor.batch_id);
    const verifiedLeaves = leaves.map((leaf) => {
      const proofPath = JSON.parse(leaf.proof_path) as Array<{ hash: string; position: string }>;
      return {
        leafIndex: leaf.leaf_index,
        envelopeId: leaf.envelope_id,
        traceId: leaf.trace_id ?? null,
        envelopeType: leaf.envelope_type ?? null,
        leafHash: leaf.leaf_hash,
        proofPath,
        proofValid: verifyProof(leaf.leaf_hash, proofPath, anchor.merkle_root),
      };
    });

    res.json({
      ok: true,
      txHash: "0x" + anchor.tx_hash,
      blockNumber: anchor.block_number,
      merkleRoot: "0x" + anchor.merkle_root,
      batchId: anchor.batch_id,
      anchoredAt: anchor.created_at,
      leafCount: verifiedLeaves.length,
      allValid: verifiedLeaves.every((l) => l.proofValid),
      basescanUrl: BASESCAN_TX_URL + anchor.tx_hash,
      leaves: verifiedLeaves,
    });
  });

  app.post("/executed", async (req, res) => {
    const { execution } = req.body as { execution?: ExecutionEnvelope };
    if (
      !execution ||
      typeof execution !== "object" ||
      typeof execution.trace_id !== "string" ||
      typeof execution.intent_hash !== "string" ||
      typeof execution.acceptance_hash !== "string" ||
      !Array.isArray(execution.signatures) ||
      execution.signatures.length !== 1
    ) {
      res.status(400).json({ error: "Invalid execution envelope" });
      return;
    }

    try {
      const accepted = acceptedHandshakes.get(execution.trace_id);
      if (!accepted || accepted.executed) {
        res.status(403).json({ error: "No unexecuted ACCEPTED handshake for trace_id" });
        return;
      }

      const intentProxySig = accepted.intent.signatures.find((s) => s.role === "proxy");
      const execProxySig = intentProxySig
        ? execution.signatures.find(
            (s) => s.role === "proxy" && s.kid === intentProxySig.kid && didFromKid(s.kid) === didFromKid(intentProxySig.kid)
          )
        : undefined;
      const proxyAPubKey = execProxySig
        ? proxyAPublicKeys.resolveActiveByKid(execProxySig.kid, new Date().toISOString(), "proxy")
        : undefined;
      if (!execProxySig || !proxyAPubKey) {
        res.status(403).json({ error: "Invalid execution proxy signature" });
        return;
      }
      try {
        await verifySignature(execution as unknown as Record<string, unknown>, execProxySig, proxyAPubKey);
      } catch {
        res.status(403).json({ error: "Invalid execution proxy signature" });
        return;
      }

      // Re-check after await to prevent concurrent double execution.
      if (accepted.executed) {
        res.status(403).json({ error: "No unexecuted ACCEPTED handshake for trace_id" });
        return;
      }

      const expectedIntentHash = computeEnvelopeHash(accepted.intent as unknown as Record<string, unknown>);
      const expectedAcceptanceHash = computeEnvelopeHash(accepted.acceptance as unknown as Record<string, unknown>);
      if (execution.intent_hash !== expectedIntentHash || execution.acceptance_hash !== expectedAcceptanceHash) {
        res.status(400).json({ error: "Execution envelope hash binding mismatch" });
        return;
      }

      if (accepted.intent.payment !== undefined) {
        let acceptedPay;
        let execPay;
        try {
          acceptedPay = validatePaymentTerms(accepted.intent.payment);
          execPay = validatePaymentTerms(execution.payment);
        } catch {
          res.status(400).json({ error: "Invalid payment terms in execution envelope" });
          return;
        }
        if (
          execPay.recipient !== acceptedPay.recipient ||
          execPay.account !== acceptedPay.account ||
          execPay.currency !== acceptedPay.currency ||
          toCents(execPay.amount_usd) !== toCents(acceptedPay.amount_usd)
        ) {
          res.status(400).json({ error: "Execution payment terms do not match accepted intent" });
          return;
        }
      } else if (execution.payment !== undefined) {
        res.status(400).json({ error: "Unexpected payment terms in non-payment execution envelope" });
        return;
      }

      accepted.executed = true;

      // Counter-sign once via ProxyBGateway so dualSigned.signatures.length === 2.
      const dualSigned = await proxyB.handleExecution(execution);

      saveEnvelope(
        dualSigned.trace_id + ":execution",
        "EXECUTION",
        dualSigned.trace_id,
        dualSigned,
        JSON.stringify(dualSigned.signatures)
      );

      sseBus.broadcast("execution-complete", {
        traceId: dualSigned.trace_id,
        status: dualSigned.status,
        ts: new Date().toISOString(),
      });

      if (dualSigned.payment) {
        await postWitnessEvidence(dualSigned);
        if (externalBankUrl && dualSigned.status === "COMPLETED") {
          try {
            const settleResp = await fetch(`${externalBankUrl}/settle`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                trace_id: dualSigned.trace_id,
                payment: dualSigned.payment,
                scenario: accepted.settlementScenario,
              }),
              signal: AbortSignal.timeout(5000),
            });
            if (!settleResp.ok) {
              console.warn(`[bank-b-proxy] external-bank /settle returned ${settleResp.status} for ${dualSigned.trace_id}`);
            }
          } catch (err) {
            console.warn(`[bank-b-proxy] external-bank /settle failed for ${dualSigned.trace_id}:`, err);
          }
        }
      }

      console.log(`[bank-b-proxy] EXECUTED ${dualSigned.trace_id} — ${dualSigned.status}`);
      res.json({ ok: true, execution: dualSigned });

      pendingAnchorTraces.add(dualSigned.trace_id);
    } catch (err) {
      console.error("[bank-b-proxy] /executed failed:", err);
      res.status(500).json({ error: "Internal server error" });
    }
  });

  app.post("/anchor-now", async (_req, res) => {
    const traces = [...pendingAnchorTraces];
    pendingAnchorTraces.clear();
    res.json({ ok: true, queued: traces.length });
    if (traces.length > 0) {
      await runAnchor(traces);
    } else {
      console.log("[bank-b-proxy] /anchor-now called but no pending traces");
    }
  });

  return { app };
}

async function main(): Promise<void> {
  if (!KEYSTORE_KEK) {
    throw new Error("KEYSTORE_KEK env var is required to load/create the proxy identity keystore");
  }
  const { app } = await buildServer({
    dbPath: DB_PATH,
    keystorePath: KEYSTORE_PATH,
    keystoreKek: KEYSTORE_KEK,
  });
  app.listen(PORT, () => console.log(`TrustAgentAI Proxy B listening on :${PORT}`));
}

// Only run the server when this file is executed directly (not when imported, e.g. by tests).
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
