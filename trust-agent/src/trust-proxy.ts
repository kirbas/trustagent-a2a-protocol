/**
 * TrustAgentAI — Trust Proxy (MCP Middleware)
 *
 * Intercepts MCP JSON-RPC tool_call requests and enforces the A2A protocol:
 *
 *   INBOUND  (Proxy A side — the initiating agent):
 *     1. Receive MCP tool_call from Agent A
 *     2. Build & sign IntentEnvelope
 *     3. Forward envelope to Proxy B
 *     4. Receive AcceptanceReceipt, verify it
 *     5. Allow the actual MCP call to proceed
 *     6. Receive result, forward ExecutionEnvelope back
 *
 *   OUTBOUND (Proxy B side — the executing agent/MCP server):
 *     1. Receive IntentEnvelope from Proxy A
 *     2. Check TTL (expiry)         — stateless, no side-effects; fast-fail first
 *     3. Check nonce (anti-replay)  — stateful write; only consume after TTL passes
 *     4. Verify Proxy A signature
 *     5. Check risk budget (D4)
 *     6. Sign & return AcceptanceReceipt
 *     7. After execution: counter-sign ExecutionEnvelope (D1) & return it
 *
 * Transport: The proxy communicates over HTTP/JSON (easily adaptable to
 * WebSockets or stdio for native MCP transport).
 *
 * This file is the CORE LOGIC. The HTTP server wrapper is in proxy-server.ts.
 */

import { verifySignature, signEnvelope } from "./crypto.js";
import type { KeyPair } from "./crypto.js";
import { buildIntentEnvelope, buildAcceptanceReceipt, buildExecutionEnvelope } from "./envelopes.js";
import type {
  IntentEnvelope,
  AcceptanceReceipt,
  ExecutionEnvelope,
  ContentProvenanceReceipt,
  MandateEnvelope,
  PaymentTerms,
} from "./envelopes.js";
import type { CoSignReceipt } from "./co-sign.js";
import { DegradedModeGate } from "./degraded-mode.js";
import type { DegradedRecord } from "./degraded-mode.js";
import { DAGLedger } from "./ledger.js";
import { NonceRegistry } from "./nonce-registry.js";
import { RiskBudgetEngine } from "./risk-budget.js";

// ─── MCP JSON-RPC types (minimal subset) ──────────────────────────────────────

export interface McpToolCall {
  jsonrpc: "2.0";
  id: string | number;
  method: "tools/call";
  params: {
    name: string;
    arguments: Record<string, unknown>;
    /** Injected by Proxy A: DID of the calling agent */
    _initiator_did: string;
    /** Injected by Proxy A: VC reference */
    _vc_ref: string;
    /** Injected by Proxy A: MCP deployment identifier */
    _mcp_deployment_id: string;
    /** Injected by Proxy A: schema hash of the tool */
    _tool_schema_hash: string;
    /** Injected by Proxy A: session ID */
    _mcp_session_id: string;
    /** Injected by Proxy A: estimated cost in USD (for budget check) */
    _estimated_cost_usd?: number;
    /** Injected by Proxy A: SHA-256 hash of authorizing MandateEnvelope */
    _mandate_hash?: string;
    /** Injected by Proxy A: structured payment terms */
    _payment?: PaymentTerms;
    /** Injected by Proxy A: authorizing MandateEnvelope forwarded to Proxy B */
    _mandate?: MandateEnvelope;
    /** Injected by Proxy A: mandate policy mode */
    _policy_mode?: "passive" | "enforcement";
    /** Injected by Proxy A: simulated settlement scenario */
    _settlement_scenario?: string;
  };
}

export interface McpToolResult {
  jsonrpc: "2.0";
  id: string | number;
  result?: {
    content: Array<{ type: string; text: string }>;
    _a2a?: {
      intent_envelope: IntentEnvelope;
      acceptance_receipt: AcceptanceReceipt;
      execution_envelope: ExecutionEnvelope;
      /** Delta #3: inline witness co-signature. Present when a witness is configured. */
      cosign_receipt?: CoSignReceipt;
      /** Delta #7: present instead of cosign_receipt when the witness was
       *  unreachable and degraded-mode fallback was configured and allowed. */
      degraded_record?: DegradedRecord;
    };
  };
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

// MCP error codes
export const ERR_UNAUTHORIZED = -32001;
export const ERR_BUDGET_EXCEEDED = -32002;
export const ERR_REPLAY = -32003;
export const ERR_EXPIRED = -32004;
export const ERR_INVALID_SIGNATURE = -32005;
export const ERR_WITNESS_UNAVAILABLE = -32006;

// ─── Proxy A (Initiator Side) ─────────────────────────────────────────────────

export interface ProxyAConfig {
  proxyKey: KeyPair;
  agentKey?: KeyPair;         // for Dual-Sign
  attestationRef?: string;
  proxyBEndpoint: string;     // URL of Proxy B's /accept endpoint
  /** Delta #3: independent witness (TrustAgentAI Cloud) /co-sign endpoint. When
   *  set, a valid inline co-signature is REQUIRED for the transaction to
   *  finalize; when unset, the gate is skipped (backward compatible). */
  witnessEndpoint?: string;
  /** Delta #7: when set, a witness failure falls back to a capped, tracked
   *  degraded record instead of hard-failing the transaction (Decision #8). */
  degradedMode?: DegradedModeGate;
  ttlSeconds?: number;
}

/**
 * ProxyA wraps an outgoing MCP tool_call.
 * It builds the IntentEnvelope, sends it to Proxy B for acceptance,
 * and if accepted, allows the call to proceed.
 *
 * Usage:
 *   const proxyA = new ProxyAGateway(config);
 *   const result = await proxyA.forwardToolCall(mcpCall, executeToolFn);
 */
export class ProxyAGateway {
  constructor(private cfg: ProxyAConfig) {}

  async forwardToolCall(
    call: McpToolCall,
    /**
     * The actual function that executes the MCP tool and returns raw output.
     * Proxy A calls this only after Proxy B has accepted.
     */
    executeTool: (call: McpToolCall) => Promise<unknown>
  ): Promise<McpToolResult> {
    const p = call.params;

    // 1. Build IntentEnvelope
    const { envelope: intentEnv } = await buildIntentEnvelope({
      initiatorDid: p._initiator_did,
      vcRef: p._vc_ref,
      targetDid: p._mcp_deployment_id,
      mcpDeploymentId: p._mcp_deployment_id,
      toolName: p.name,
      toolSchemaHash: p._tool_schema_hash,
      mcpSessionId: p._mcp_session_id,
      args: p.name === "execute_payment" && p._payment ? p._payment : p.arguments,
      ttlSeconds: this.cfg.ttlSeconds,
      proxyKey: this.cfg.proxyKey,
      agentKey: this.cfg.agentKey,
      attestationRef: this.cfg.attestationRef,
      mandateHash: p._mandate_hash,
      payment: p._payment,
    });

    // 2. Send IntentEnvelope to Proxy B → get AcceptanceReceipt
    let acceptance: AcceptanceReceipt;
    try {
      const resp = await fetch(`${this.cfg.proxyBEndpoint}/accept`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          intent: intentEnv,
          estimated_cost_usd: p._estimated_cost_usd,
          ...(p._mandate !== undefined ? { mandate: p._mandate } : {}),
          ...(p._policy_mode !== undefined ? { policy_mode: p._policy_mode } : {}),
          ...(p._settlement_scenario !== undefined ? { settlement_scenario: p._settlement_scenario } : {}),
        }),
      });
      const body = await resp.json() as { acceptance?: AcceptanceReceipt; error?: string };
      if (!resp.ok || !body.acceptance) {
        return this._mcpError(call.id, ERR_UNAUTHORIZED, body.error ?? "Proxy B rejected intent", { traceId: intentEnv.trace_id });
      }
      acceptance = body.acceptance;
    } catch (err) {
      return this._mcpError(call.id, ERR_UNAUTHORIZED, `Proxy B unreachable: ${err}`);
    }

    // 2.5 Independent witness co-signature (Delta #3). Inline between Phase 2
    // (Acceptance) and Phase 3 (Execution): the witness verifies both proxy
    // signatures and co-signs. Without a valid co-signature the transaction is
    // NOT finalized and the tool is NOT executed — the finality gate.
    let cosign: CoSignReceipt | undefined;
    let degraded: DegradedRecord | undefined;
    if (this.cfg.witnessEndpoint) {
      try {
        const resp = await fetch(`${this.cfg.witnessEndpoint}/co-sign`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ intent: intentEnv, acceptance }),
        });
        const body = await resp.json() as { cosign_receipt?: CoSignReceipt; error?: string };
        if (!resp.ok || !body.cosign_receipt) {
          degraded = this._tryDegraded(intentEnv.trace_id, p._estimated_cost_usd ?? 0, body.error ?? "Witness declined to co-sign");
          if (!degraded) {
            return this._mcpError(call.id, ERR_WITNESS_UNAVAILABLE, body.error ?? "Witness declined to co-sign", { traceId: intentEnv.trace_id });
          }
        } else {
          cosign = body.cosign_receipt;
        }
      } catch (err) {
        degraded = this._tryDegraded(intentEnv.trace_id, p._estimated_cost_usd ?? 0, `Witness unreachable: ${err}`);
        if (!degraded) {
          return this._mcpError(call.id, ERR_WITNESS_UNAVAILABLE, `Witness unreachable: ${err}`, { traceId: intentEnv.trace_id });
        }
      }
    }

    // 3. Execute the actual tool
    let outputData: unknown;
    let status: "COMPLETED" | "FAILED" = "COMPLETED";
    try {
      outputData = await executeTool(call);
    } catch (err) {
      status = "FAILED";
      outputData = { error: String(err) };
    }

    // 4. Build ExecutionEnvelope, signed by Proxy A (first leg of D1 dual-sign)
    const executionEnv = await buildExecutionEnvelope({
      intentEnvelope: intentEnv,
      acceptanceReceipt: acceptance,
      status,
      outputData,
      proxyKey: this.cfg.proxyKey,
      payment: p._payment,
    });

    // 5. Notify Proxy B of execution result and receive dual-signed receipt
    let finalExecutionEnv = executionEnv;
    try {
      const resp = await fetch(`${this.cfg.proxyBEndpoint}/executed`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ execution: executionEnv }),
      });
      if (resp.ok) {
        const body = await resp.json() as { execution?: ExecutionEnvelope };
        if (body.execution) {
          finalExecutionEnv = body.execution;
        }
      }
    } catch (e) {
      // best-effort fallback
    }

    if (status === "FAILED") {
      return this._mcpError(call.id, -32000, "Tool execution failed");
    }

    return {
      jsonrpc: "2.0",
      id: call.id,
      result: {
        content: [{ type: "text", text: JSON.stringify(outputData) }],
        _a2a: {
          intent_envelope: intentEnv,
          acceptance_receipt: acceptance,
          execution_envelope: finalExecutionEnv,
          ...(cosign ? { cosign_receipt: cosign } : {}),
          ...(degraded ? { degraded_record: degraded } : {}),
        },
      },
    };
  }

  /**
   * Decide whether a witness failure may fall back to degraded mode.
   * Returns undefined (caller must hard-fail) when degraded mode isn't
   * configured or the gate refuses (value/rate cap) — preserving today's
   * behavior by default.
   */
  private _tryDegraded(traceId: string, valueUsd: number, reason: string): DegradedRecord | undefined {
    if (!this.cfg.degradedMode) return undefined;
    const now = new Date().toISOString();
    const decision = this.cfg.degradedMode.evaluate(valueUsd, now);
    if (!decision.allowed) return undefined;
    return { trace_id: traceId, reason, timestamp: now, reconcile_by: decision.reconcileBy };
  }

  private _mcpError(id: string | number, code: number, message: string, data?: unknown): McpToolResult {
    return { jsonrpc: "2.0", id, error: { code, message, data } };
  }
}

// ─── Proxy B (Executor Side) ──────────────────────────────────────────────────

/** Anything that resolves a kid to its public key — a plain `Map` or a
 *  `KeyRegistry` (Delta #6) both satisfy this. */
export interface PublicKeySource {
  get(kid: string): Uint8Array | undefined;
}

export interface ProxyBConfig {
  proxyKey: KeyPair;
  proxyAPublicKeys: PublicKeySource; // kid → publicKey
  nonceRegistry: NonceRegistry;
  budgetEngine: RiskBudgetEngine;
  ledger: DAGLedger;
  ttlSeconds?: number;
}

export interface AcceptResult {
  acceptance?: AcceptanceReceipt;
  denial?: AcceptanceReceipt;
  error?: string;
  errorCode?: number;
}

/**
 * ProxyB validates an incoming IntentEnvelope and — if all checks pass —
 * returns a signed AcceptanceReceipt.
 */
export class ProxyBGateway {
  private intentEntryHashes = new Map<string, string>(); // trace_id → entry_hash
  // Store per-transaction metadata needed at execution time
  private intentMeta = new Map<string, { initiatorDid: string; estimatedCostUsd: number }>();

  constructor(private cfg: ProxyBConfig) {}

  async handleIntent(
    intent: IntentEnvelope,
    estimatedCostUsd = 0,
    manualRejection?: { reason: string; errorCode: number }
  ): Promise<AcceptResult> {

    // Always record the intent first — provides an audit trail even for rejections
    const intentEntry = this.cfg.ledger.append("INTENT_RECORD", intent);

    // Helper: build a signed denial receipt, append to ledger, and return rejection
    const deny = async (error: string, errorCode: number): Promise<AcceptResult> => {
      const denial = await buildAcceptanceReceipt({
        intentEnvelope: intent,
        policyEvalInput: { decision: "REJECTED", reason: error },
        ttlSeconds: this.cfg.ttlSeconds,
        proxyKey: this.cfg.proxyKey,
        decision: "REJECTED",
      });
      this.cfg.ledger.append("ACCEPTANCE_RECORD", denial, [intentEntry.entry_hash]);
      return { error, errorCode, denial };
    };

    // 1. TTL check (never sign a denial receipt for unauthenticated/expired intents)
    if (!this.cfg.nonceRegistry.checkExpiry(intent.expires_at)) {
      return { error: "Intent envelope has expired", errorCode: ERR_EXPIRED };
    }

    // 2. Anti-replay nonce check
    const consumed = this.cfg.nonceRegistry.consume(
      intent.initiator.did,
      intent.payload.nonce,
      intent.expires_at
    );
    if (!consumed) {
      return { error: "Replay detected: nonce already seen", errorCode: ERR_REPLAY };
    }

    // 3. Verify Proxy A signature
    const proxySig = intent.signatures.find((s) => s.role === "proxy");
    if (!proxySig) {
      return { error: "Missing proxy signature in intent", errorCode: ERR_INVALID_SIGNATURE };
    }
    const pubKey = this.cfg.proxyAPublicKeys.get(proxySig.kid);
    if (!pubKey) {
      return { error: `Unknown key id: ${proxySig.kid}`, errorCode: ERR_INVALID_SIGNATURE };
    }
    try {
      await verifySignature(intent as unknown as Record<string, unknown>, proxySig, pubKey);
    } catch (e) {
      return { error: `Signature verification failed: ${e}`, errorCode: ERR_INVALID_SIGNATURE };
    }

    // Policy / mandate rejection only after intent authenticity is verified
    if (manualRejection) {
      return deny(manualRejection.reason, manualRejection.errorCode);
    }

    // 4. Risk budget check (D4)
    const budgetResult = this.cfg.budgetEngine.check(
      intent.initiator.did,
      intent.target.tool_name,
      estimatedCostUsd
    );
    if (!budgetResult.allowed) {
      return deny(budgetResult.reason!, ERR_BUDGET_EXCEEDED);
    }

    // 5. IntentEnvelope already in ledger — store hash for chaining
    this.intentEntryHashes.set(intent.trace_id, intentEntry.entry_hash);

    // 6. Build & sign AcceptanceReceipt
    const policyEval = {
      vc_ref: intent.initiator.vc_ref,
      tool: intent.target.tool_name,
      estimated_cost_usd: estimatedCostUsd,
      budget_remaining_usd: budgetResult.remainingDailyUsd,
      decision: "ACCEPTED",
    };

    const acceptance = await buildAcceptanceReceipt({
      intentEnvelope: intent,
      policyEvalInput: policyEval,
      ttlSeconds: this.cfg.ttlSeconds,
      proxyKey: this.cfg.proxyKey,
    });

    // 7. Record Acceptance in DAG
    this.cfg.ledger.append("ACCEPTANCE_RECORD", acceptance, [intentEntry.entry_hash]);

    // 8. Store metadata for recordSpend at execution time
    this.intentMeta.set(intent.trace_id, {
      initiatorDid: intent.initiator.did,
      estimatedCostUsd: estimatedCostUsd,
    });

    return { acceptance };
  }

  /**
   * Counter-sign the ExecutionEnvelope (D1 dual-sign, second leg) and
   * persist it to the DAG ledger.
   *
   * Both Proxy A's signature (applied before sending) and Proxy B's
   * counter-signature cover the same canonical hash — the JCS of the
   * envelope with the `signatures` field stripped (§4 Hash Target Rule).
   *
   * Returns the dual-signed envelope so the HTTP layer can relay it back
   * to Proxy A, giving both parties an identical binding record.
   */
  async handleExecution(execution: ExecutionEnvelope): Promise<ExecutionEnvelope> {
    // D1: Proxy B counter-signs the envelope
    const counterSig = await signEnvelope(
      execution as unknown as Record<string, unknown>,
      this.cfg.proxyKey,
      "proxy"
    );

    const dualSignedExecution: ExecutionEnvelope = {
      ...execution,
      signatures: [...execution.signatures, counterSig],
    };

    const intentHash = this.intentEntryHashes.get(execution.trace_id);
    this.cfg.ledger.append(
      "EXECUTION_RECORD",
      dualSignedExecution,
      intentHash ? [intentHash] : []
    );

    // D4: Record actual spend only on successful execution
    if (execution.status === "COMPLETED") {
      const meta = this.intentMeta.get(execution.trace_id);
      if (meta) {
        this.cfg.budgetEngine.recordSpend(meta.initiatorDid, meta.estimatedCostUsd);
      }
    }

    // Clean up stored metadata — transaction lifecycle is complete
    this.intentMeta.delete(execution.trace_id);
    this.intentEntryHashes.delete(execution.trace_id);

    return dualSignedExecution;
  }
}
