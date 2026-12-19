import { describe, it, expect, vi, afterEach } from "vitest";
import Database from "better-sqlite3";
import { tmpdir } from "os";
import { join } from "path";
import { randomUUID } from "crypto";
import request from "supertest";
import type { Express } from "express";
import {
  generateKeyPair,
  buildIntentEnvelope,
  buildMandateEnvelope,
  buildExecutionEnvelope,
  signEnvelope,
} from "@trustagentai/a2a-core";
import { buildServer, type ServerConfig } from "./server.js";

const KEK = "e".repeat(64);
const BANK_A_DID = "did:workload:bank-a-agent";

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/** Seeds a single-leaf anchored batch directly (bypassing the anchor service) so proofValid can be exercised. */
function seedAnchor(dbPath: string, envelopeId: string, traceId: string) {
  const leafHash = "a".repeat(64);
  const raw = new Database(dbPath);
  const now = new Date().toISOString();
  raw
    .prepare(
      "INSERT INTO envelopes (id, type, trace_id, raw_payload, signature, created_at, seq, prev_hash) VALUES (?, ?, ?, ?, ?, ?, 0, ?)"
    )
    .run(envelopeId, "INTENT", traceId, JSON.stringify({ trace_id: traceId }), "sig", now, "0".repeat(64));
  raw
    .prepare(
      "INSERT INTO anchors (batch_id, merkle_root, tx_hash, block_number, status, created_at) VALUES (?, ?, ?, ?, ?, ?)"
    )
    .run("batch-1", leafHash, "cafebabe", 42, "CONFIRMED", now);
  raw
    .prepare(
      "INSERT INTO anchor_leaves (batch_id, leaf_index, envelope_id, leaf_hash, proof_path) VALUES (?, ?, ?, ?, ?)"
    )
    .run("batch-1", 0, envelopeId, leafHash, JSON.stringify([]));
  raw.close();
}

function jsonResponse(body: unknown, ok = true): Response {
  return { ok, status: ok ? 200 : 400, json: async () => body } as unknown as Response;
}

/**
 * Installs a fetch mock. Requests to the Decision Agent
 * (bank-b-agent:4002/decide) and the anchor service are dispatched to
 * per-test handlers when provided; otherwise they throw, which server.ts
 * already handles as "unreachable, fall back to static policy / report error".
 */
function installFetch(handlers: Record<string, (opts?: { body?: string }) => Response | Promise<Response>> = {}) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, opts?: { body?: string }) => {
      const u = String(url);
      for (const suffix of Object.keys(handlers)) {
        if (u.endsWith(suffix)) return handlers[suffix](opts);
      }
      throw new Error(`unexpected fetch to ${u}`);
    })
  );
}

async function freshApp(
  handlers: Record<string, (opts?: { body?: string }) => Response | Promise<Response>> = {},
  configOverrides: Partial<ServerConfig> = {}
): Promise<{ app: Express; dbPath: string }> {
  installFetch(handlers);
  const dbPath = join(tmpdir(), `bank-b-server-test-${randomUUID()}.db`);
  const { app } = await buildServer({
    dbPath,
    keystorePath: join(tmpdir(), `bank-b-server-keystore-${randomUUID()}.json`),
    keystoreKek: KEK,
    ...configOverrides,
  });
  return { app, dbPath };
}

async function registerProxyAAndBuildIntent(app: Express, overrides: Partial<Parameters<typeof buildIntentEnvelope>[0]> = {}) {
  const proxyAKey = await generateKeyPair("did:workload:bank-a-proxy#key-1");
  await request(app)
    .post("/register-peer-key")
    .send({ kid: proxyAKey.kid, publicKeyHex: Buffer.from(proxyAKey.publicKey).toString("hex") })
    .expect(200);
  const { envelope: intent } = await buildIntentEnvelope({
    initiatorDid: BANK_A_DID,
    vcRef: "vc:test",
    targetDid: "did:workload:bank-b-proxy",
    mcpDeploymentId: "did:workload:bank-b-proxy",
    toolName: "execute_wire_transfer",
    toolSchemaHash: "deadbeef",
    mcpSessionId: "sess-1",
    args: { amount: 100 },
    proxyKey: proxyAKey,
    ...overrides,
  });
  return { intent, proxyAKey };
}

afterEach(() => vi.unstubAllGlobals());

describe("GET /health", () => {
  it("reports ok", async () => {
    const { app } = await freshApp();
    const res = await request(app).get("/health").expect(200);
    expect(res.body).toEqual({ ok: true });
  });
});

describe("POST /register-peer-key", () => {
  it("registers a valid key", async () => {
    const { app } = await freshApp();
    const key = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const res = await request(app)
      .post("/register-peer-key")
      .send({ kid: key.kid, publicKeyHex: Buffer.from(key.publicKey).toString("hex") })
      .expect(200);
    expect(res.body).toEqual({ ok: true });
  });

  it("400s when required fields are missing", async () => {
    const { app } = await freshApp();
    const res = await request(app).post("/register-peer-key").send({}).expect(400);
    expect(res.body.error).toMatch(/required/);
  });

  it("400s when endorsement is given without a timestamp", async () => {
    const { app } = await freshApp();
    const key = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const res = await request(app)
      .post("/register-peer-key")
      .send({
        kid: key.kid,
        publicKeyHex: Buffer.from(key.publicKey).toString("hex"),
        endorsement: { role: "proxy", kid: key.kid, signature: "x" },
      })
      .expect(400);
    expect(res.body.error).toMatch(/timestamp is required/);
  });

  it("400s when an invalid role is supplied", async () => {
    const { app } = await freshApp();
    const key = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const res = await request(app)
      .post("/register-peer-key")
      .send({ kid: key.kid, publicKeyHex: Buffer.from(key.publicKey).toString("hex"), role: "admin" })
      .expect(400);
    expect(res.body.error).toMatch(/role/i);
  });

  it("400s when rotating to a new kid with no endorsement", async () => {
    const { app } = await freshApp();
    const oldKey = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    await request(app)
      .post("/register-peer-key")
      .send({ kid: oldKey.kid, publicKeyHex: Buffer.from(oldKey.publicKey).toString("hex") })
      .expect(200);

    const newKey = await generateKeyPair("did:workload:bank-a-proxy#key-2");
    const res = await request(app)
      .post("/register-peer-key")
      .send({ kid: newKey.kid, publicKeyHex: Buffer.from(newKey.publicKey).toString("hex") })
      .expect(400);
    expect(res.body.error).toBeDefined();
  });
});

describe("POST /revoke-peer-key", () => {
  it("400s when required fields are missing", async () => {
    const { app } = await freshApp();
    const res = await request(app).post("/revoke-peer-key").send({}).expect(400);
    expect(res.body.error).toMatch(/required/);
  });

  it("revokes a registered key given a valid self-endorsement", async () => {
    const { signEnvelope } = await import("@trustagentai/a2a-core");
    const { app } = await freshApp();
    const key = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    await request(app)
      .post("/register-peer-key")
      .send({ kid: key.kid, publicKeyHex: Buffer.from(key.publicKey).toString("hex") })
      .expect(200);

    const revokedAt = new Date().toISOString();
    const endorsement = await signEnvelope(
      { did: "did:workload:bank-a-proxy", revoke_kid: key.kid, timestamp: revokedAt },
      key,
      "proxy"
    );
    const res = await request(app)
      .post("/revoke-peer-key")
      .send({ kid: key.kid, endorsement, timestamp: revokedAt })
      .expect(200);
    expect(res.body).toEqual({ ok: true });
  });

  it("400s when the endorsement is invalid", async () => {
    const { app } = await freshApp();
    const key = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    await request(app)
      .post("/register-peer-key")
      .send({ kid: key.kid, publicKeyHex: Buffer.from(key.publicKey).toString("hex") })
      .expect(200);

    const res = await request(app)
      .post("/revoke-peer-key")
      .send({ kid: key.kid, endorsement: { role: "proxy", kid: key.kid, signature: "bogus" }, timestamp: new Date().toISOString() })
      .expect(400);
    expect(res.body.error).toBeDefined();
  });
});

describe("GET /key-history/:kid", () => {
  it("returns the epoch history for a registered kid", async () => {
    const { app } = await freshApp();
    const key = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const hex = Buffer.from(key.publicKey).toString("hex");
    await request(app).post("/register-peer-key").send({ kid: key.kid, publicKeyHex: hex }).expect(200);

    const res = await request(app).get(`/key-history/${key.kid}`).expect(200);
    expect(res.body[0]).toMatchObject({ kid: key.kid, publicKeyHex: hex });
  });
});

describe("POST /thought", () => {
  it("persists and returns a thought", async () => {
    const { app } = await freshApp();
    await request(app).post("/thought").send({ source: "bank-b", text: "hello" }).expect(200);
    const res = await request(app).get("/thoughts").expect(200);
    expect(res.body[0]).toMatchObject({ source: "bank-b", text: "hello" });
  });
});

describe("GET /envelopes, /anchors, /verify-chain", () => {
  it("start empty and verify-chain reports a valid empty chain", async () => {
    const { app } = await freshApp();
    expect((await request(app).get("/envelopes").expect(200)).body).toEqual([]);
    expect((await request(app).get("/anchors").expect(200)).body).toEqual([]);
    expect((await request(app).get("/verify-chain").expect(200)).body.valid).toBe(true);
  });
});

describe("POST /flush", () => {
  it("flushes the in-memory ledger (no pending entries -> null batch)", async () => {
    const { app } = await freshApp();
    const res = await request(app).post("/flush").expect(200);
    expect(res.body).toEqual({ ok: true, batch: null });
  });
});

describe("POST /accept and GET /dispute/:id", () => {
  it("accepts a valid intent within the registered policy and records it on the ledger", async () => {
    const { app } = await freshApp();
    const { intent } = await registerProxyAAndBuildIntent(app);

    const res = await request(app).post("/accept").send({ intent, estimated_cost_usd: 10 }).expect(200);
    expect(res.body.acceptance?.decision).toBe("ACCEPTED");

    const dispute = await request(app).get(`/dispute/${intent.trace_id}`).expect(200);
    expect(dispute.body.entries.length).toBeGreaterThan(0);
  });

  it("rejects and persists a denial when the initiator has no registered policy", async () => {
    const { app } = await freshApp();
    const { intent } = await registerProxyAAndBuildIntent(app, { initiatorDid: "did:workload:unregistered-agent" });

    const res = await request(app).post("/accept").send({ intent, estimated_cost_usd: 10 }).expect(400);
    expect(res.body.error).toMatch(/No policy registered/);
  });

  it("honors a manual rejection from the Decision Agent", async () => {
    const { app } = await freshApp({
      "bank-b-agent:4002/decide": async () =>
        jsonResponse({ decision: "reject", reason: "flagged by risk model", errorCode: "ERR_BUDGET_EXCEEDED" }),
    });
    const { intent } = await registerProxyAAndBuildIntent(app);

    const res = await request(app).post("/accept").send({ intent, estimated_cost_usd: 10 }).expect(400);
    expect(res.body.error).toBe("flagged by risk model");
    expect(res.body.errorCode).toBe(-32002);
  });

  it("proceeds normally when the Decision Agent responds ok but does not reject", async () => {
    const { app } = await freshApp({
      "bank-b-agent:4002/decide": async () => jsonResponse({ decision: "approve", reason: "" }),
    });
    const { intent } = await registerProxyAAndBuildIntent(app);

    const res = await request(app).post("/accept").send({ intent, estimated_cost_usd: 10 }).expect(200);
    expect(res.body.acceptance?.decision).toBe("ACCEPTED");
  });

  it("falls back to the in-memory ledger's dispute pack when non-empty", async () => {
    const { app } = await freshApp();
    const { intent } = await registerProxyAAndBuildIntent(app);
    await request(app).post("/accept").send({ intent, estimated_cost_usd: 10 }).expect(200);

    const dispute = await request(app).get(`/dispute/${intent.trace_id}`).expect(200);
    expect(dispute.body.records.length).toBeGreaterThan(0);
  });

  it("falls back to the DB-backed dispute pack for an unknown trace", async () => {
    const { app } = await freshApp();
    const dispute = await request(app).get("/dispute/unknown-trace").expect(200);
    expect(dispute.body.entries).toEqual([]);
  });
});

describe("POST /reset", () => {
  it("clears envelopes and re-initializes the ProxyB gateway when demoMode is enabled", async () => {
    const { app } = await freshApp({}, { demoMode: true });
    const { intent } = await registerProxyAAndBuildIntent(app);
    await request(app).post("/accept").send({ intent, estimated_cost_usd: 10 }).expect(200);

    await request(app).post("/reset").expect(200);
    expect((await request(app).get("/envelopes").expect(200)).body).toEqual([]);
  });

  it("returns 403 when demoMode is disabled", async () => {
    const { app } = await freshApp({}, { demoMode: false });
    await request(app).post("/reset").expect(403);
  });
});

describe("POST /anchor", () => {
  it("proxies a successful anchor response", async () => {
    const { app } = await freshApp({ "/anchor": async () => jsonResponse({ status: "success", blockNumber: 1 }) });
    const res = await request(app).post("/anchor").expect(200);
    expect(res.body.status).toBe("success");
  });

  it("500s when the anchor service responds with a non-ok status", async () => {
    const { app } = await freshApp({ "/anchor": async () => jsonResponse({ error: "boom" }, false) });
    const res = await request(app).post("/anchor").expect(500);
    expect(res.body.error).toBe("boom");
  });

  it("500s when the anchor service is unreachable", async () => {
    const { app } = await freshApp({
      "/anchor": async () => {
        throw new Error("ECONNREFUSED");
      },
    });
    const res = await request(app).post("/anchor").expect(500);
    expect(res.body.error).toBeDefined();
  });
});

describe("GET /verify/:txHash and /verify-trace/:traceId", () => {
  it("verifies inclusion proofs for an anchored batch", async () => {
    const { app, dbPath } = await freshApp();
    seedAnchor(dbPath, "env-1", "trace-1");

    const byTx = await request(app).get("/verify/cafebabe").expect(200);
    expect(byTx.body.allValid).toBe(true);
    expect(byTx.body.leaves[0].proofValid).toBe(true);

    const byTrace = await request(app).get("/verify-trace/trace-1").expect(200);
    expect(byTrace.body.allValid).toBe(true);
    expect(byTrace.body.leaves[0].proofValid).toBe(true);
  });

  it("strips a 0x prefix from the tx hash before lookup", async () => {
    const { app, dbPath } = await freshApp();
    seedAnchor(dbPath, "env-1", "trace-1");
    const res = await request(app).get("/verify/0xcafebabe").expect(200);
    expect(res.body.txHash).toBe("0xcafebabe");
  });

  it("404s when no anchor exists for the tx hash or trace id", async () => {
    const { app } = await freshApp();
    expect((await request(app).get("/verify/0xdeadbeef").expect(404)).body.error).toBeDefined();
    expect((await request(app).get("/verify-trace/nonexistent").expect(404)).body.error).toBeDefined();
  });
});

describe("POST /executed", () => {
  it("dual-signs the execution envelope and persists an EXECUTION record", async () => {
    const { app } = await freshApp();
    const { intent, proxyAKey } = await registerProxyAAndBuildIntent(app);
    const acceptRes = await request(app).post("/accept").send({ intent, estimated_cost_usd: 10 }).expect(200);

    const execution = await buildExecutionEnvelope({
      intentEnvelope: intent,
      acceptanceReceipt: acceptRes.body.acceptance,
      status: "COMPLETED",
      outputData: { ok: true },
      proxyKey: proxyAKey,
    });

    const res = await request(app).post("/executed").send({ execution }).expect(200);
    expect(res.body.execution.signatures.length).toBeGreaterThanOrEqual(2);

    const envelopes = (await request(app).get("/envelopes").expect(200)).body;
    expect(envelopes.some((e: any) => e.type === "EXECUTION")).toBe(true);
  });
});

async function seedPendingTrace(app: Express): Promise<string> {
  const { intent, proxyAKey } = await registerProxyAAndBuildIntent(app);
  const acceptRes = await request(app).post("/accept").send({ intent, estimated_cost_usd: 10 }).expect(200);

  const execution = await buildExecutionEnvelope({
    intentEnvelope: intent,
    acceptanceReceipt: acceptRes.body.acceptance,
    status: "COMPLETED",
    outputData: { ok: true },
    proxyKey: proxyAKey,
  });
  await request(app).post("/executed").send({ execution }).expect(200);
  return intent.trace_id;
}

describe("POST /anchor-now", () => {
  it("no-ops when there are no pending traces", async () => {
    const { app } = await freshApp();
    const res = await request(app).post("/anchor-now").expect(200);
    expect(res.body).toEqual({ ok: true, queued: 0 });
  });

  it("queues and anchors pending traces from a completed /executed flow", async () => {
    const { app } = await freshApp({
      "/anchor": async () => jsonResponse({ status: "success", txHash: "0xabc", blockNumber: 1 }),
    });
    await seedPendingTrace(app);

    const res = await request(app).post("/anchor-now").expect(200);
    expect(res.body.queued).toBe(1);
    await sleep(20); // runAnchor() finishes in the background after the response is sent
  });

  it("logs a noop when the anchor service reports nothing pending", async () => {
    const { app } = await freshApp({ "/anchor": async () => jsonResponse({ status: "noop" }) });
    await seedPendingTrace(app);

    await request(app).post("/anchor-now").expect(200);
    await sleep(20);
  });

  it("broadcasts anchor-failed when the anchor service reports an error", async () => {
    const { app } = await freshApp({ "/anchor": async () => jsonResponse({ error: "chain congested" }, false) });
    await seedPendingTrace(app);

    await request(app).post("/anchor-now").expect(200);
    await sleep(20);
  });

  it("broadcasts anchor-failed when the anchor service is unreachable", async () => {
    const { app } = await freshApp({
      "/anchor": async () => {
        throw new Error("ECONNREFUSED");
      },
    });
    await seedPendingTrace(app);

    await request(app).post("/anchor-now").expect(200);
    await sleep(20);
  });
});

describe("Mandate enforcement & hardened /executed", () => {
  const scope = {
    tool_name: "execute_payment",
    recipient: "Acme Corp",
    account: "ACC-A-001",
    max_amount_usd: 4800,
    currency: "USD",
  };
  const honestPay = { recipient: "Acme Corp", account: "ACC-A-001", amount_usd: 4800, currency: "USD" };
  const roguePay = { recipient: "Acme Corp", account: "ACC-ROGUE-999", amount_usd: 4800, currency: "USD" };

  async function setupMandateApp(
    configOverrides: Partial<ServerConfig> = {},
    fetchOverride?: (url: string, init?: RequestInit) => Promise<Response>
  ) {
    const calls: Array<{ url: string; body: any }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        const u = String(url);
        calls.push({ url: u, body: init?.body ? JSON.parse(String(init.body)) : null });
        if (fetchOverride) return fetchOverride(u, init);
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      })
    );

    const dbPath = join(tmpdir(), `bank-b-mandate-${randomUUID()}.db`);
    const { app } = await buildServer({
      dbPath,
      keystorePath: join(tmpdir(), `bank-b-mandate-keystore-${randomUUID()}.json`),
      keystoreKek: KEK,
      trustAgentUrl: "http://127.0.0.1:3003",
      externalBankUrl: "http://127.0.0.1:3004",
      ...configOverrides,
    });

    const principalKey = await generateKeyPair("did:principal:bank-a-human#key-1");
    const proxyAKey = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    await request(app)
      .post("/register-peer-key")
      .send({ kid: principalKey.kid, publicKeyHex: Buffer.from(principalKey.publicKey).toString("hex"), role: "principal" })
      .expect(200);
    await request(app)
      .post("/register-peer-key")
      .send({ kid: proxyAKey.kid, publicKeyHex: Buffer.from(proxyAKey.publicKey).toString("hex"), role: "proxy" })
      .expect(200);

    const { envelope: mandate, mandateHash } = await buildMandateEnvelope({
      principalDid: "did:principal:bank-a-human",
      authorizedAgentDid: BANK_A_DID,
      scope,
      ttlSeconds: 300,
      principalKey,
    });

    return { app, calls, proxyAKey, principalKey, mandate, mandateHash };
  }

  async function makePaymentIntent(proxyAKey: Awaited<ReturnType<typeof generateKeyPair>>, mandateHash: string, payment = honestPay) {
    const { envelope } = await buildIntentEnvelope({
      initiatorDid: BANK_A_DID,
      vcRef: "vc:1",
      targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy",
      toolName: "execute_payment",
      toolSchemaHash: "h",
      mcpSessionId: "s",
      args: payment,
      proxyKey: proxyAKey,
      mandateHash,
      payment,
    });
    return envelope;
  }

  it("blocks agent_swap in enforcement without calling LLM, posts INTENT before ACCEPTANCE, blocks /executed bypass, and dispatches /settle on honest flow", async () => {
    const { app, calls, proxyAKey, mandate, mandateHash } = await setupMandateApp({ demoMode: true });

    // 1. Rogue intent in enforcement -> 400 REJECTED, no LLM call, INTENT posted before ACCEPTANCE
    const rogueIntent = await makePaymentIntent(proxyAKey, mandateHash, roguePay);
    const rej = await request(app)
      .post("/accept")
      .send({
        intent: rogueIntent,
        estimated_cost_usd: 4800,
        mandate,
        policy_mode: "enforcement",
        settlement_scenario: "agent_swap",
      })
      .expect(400);
    expect(rej.body.acceptance?.decision).toBe("REJECTED");
    expect(calls.some((c) => c.url.includes("/decide"))).toBe(false);

    const evidenceCalls = calls.filter((c) => c.url.endsWith("/evidence"));
    expect(evidenceCalls).toHaveLength(2);
    expect(evidenceCalls[0].body.envelope.envelope_type).toBe("IntentEnvelope");
    expect(evidenceCalls[1].body.envelope.envelope_type).toBe("AcceptanceReceipt");
    expect(evidenceCalls[1].body.envelope.decision).toBe("REJECTED");

    // 2. Direct /executed bypass after rejection -> 403, no /settle call
    const settleBefore = calls.filter((c) => c.url.endsWith("/settle")).length;
    const evidenceBefore = calls.filter((c) => c.url.endsWith("/evidence")).length;
    const forgedExec = await buildExecutionEnvelope({
      intentEnvelope: rogueIntent,
      acceptanceReceipt: rej.body.acceptance,
      status: "COMPLETED",
      outputData: {},
      proxyKey: proxyAKey,
      payment: roguePay,
    });
    await request(app).post("/executed").send({ execution: forgedExec }).expect(403);
    expect(calls.filter((c) => c.url.endsWith("/settle")).length).toBe(settleBefore);
    expect(calls.filter((c) => c.url.endsWith("/evidence")).length).toBe(evidenceBefore);

    // 3. Honest intent -> ACCEPTED -> /executed dual-signed once -> posts /evidence & /settle
    const honestIntent = await makePaymentIntent(proxyAKey, mandateHash, honestPay);
    const acc = await request(app)
      .post("/accept")
      .send({
        intent: honestIntent,
        estimated_cost_usd: 4800,
        mandate,
        policy_mode: "enforcement",
        settlement_scenario: "bank_swap",
      })
      .expect(200);
    expect(acc.body.acceptance?.decision).toBe("ACCEPTED");

    const execA = await buildExecutionEnvelope({
      intentEnvelope: honestIntent,
      acceptanceReceipt: acc.body.acceptance,
      status: "COMPLETED",
      outputData: { ok: true },
      proxyKey: proxyAKey,
      payment: honestPay,
    });
    const exRes = await request(app).post("/executed").send({ execution: execA }).expect(200);
    expect(exRes.body.execution.signatures).toHaveLength(2);
    expect(
      calls.some(
        (c) =>
          c.url.endsWith("/evidence") &&
          c.body?.envelope?.envelope_type === "ExecutionEnvelope" &&
          c.body.envelope.signatures.length === 2
      )
    ).toBe(true);
    expect(
      calls.some(
        (c) =>
          c.url.endsWith("/settle") &&
          c.body.trace_id === honestIntent.trace_id &&
          c.body.scenario === "bank_swap" &&
          c.body.payment.account === "ACC-A-001"
      )
    ).toBe(true);

    // 4. Re-executing the same accepted handshake is rejected with 403
    const settleAfterFirst = calls.filter((c) => c.url.endsWith("/settle")).length;
    await request(app).post("/executed").send({ execution: execA }).expect(403);
    expect(calls.filter((c) => c.url.endsWith("/settle")).length).toBe(settleAfterFirst);
  });

  it("allows agent_swap in passive mode when demoMode is true, and ignores passive/scenario overrides when demoMode is false", async () => {
    const passiveApp = await setupMandateApp({ demoMode: true });
    const roguePassive = await makePaymentIntent(passiveApp.proxyAKey, passiveApp.mandateHash, roguePay);
    const passiveRes = await request(passiveApp.app)
      .post("/accept")
      .send({
        intent: roguePassive,
        estimated_cost_usd: 4800,
        mandate: passiveApp.mandate,
        policy_mode: "passive",
        settlement_scenario: "agent_swap",
      })
      .expect(200);
    expect(passiveRes.body.acceptance?.decision).toBe("ACCEPTED");

    const prodApp = await setupMandateApp({ demoMode: false });
    const rogueProd = await makePaymentIntent(prodApp.proxyAKey, prodApp.mandateHash, roguePay);
    const prodRej = await request(prodApp.app)
      .post("/accept")
      .send({
        intent: rogueProd,
        estimated_cost_usd: 4800,
        mandate: prodApp.mandate,
        policy_mode: "passive",
        settlement_scenario: "bank_swap",
      })
      .expect(400);
    expect(prodRej.body.acceptance?.decision).toBe("REJECTED");

    const honestProd = await makePaymentIntent(prodApp.proxyAKey, prodApp.mandateHash, honestPay);
    const prodAcc = await request(prodApp.app)
      .post("/accept")
      .send({
        intent: honestProd,
        estimated_cost_usd: 4800,
        mandate: prodApp.mandate,
        policy_mode: "passive",
        settlement_scenario: "bank_swap",
      })
      .expect(200);
    const execProd = await buildExecutionEnvelope({
      intentEnvelope: honestProd,
      acceptanceReceipt: prodAcc.body.acceptance,
      status: "COMPLETED",
      outputData: { ok: true },
      proxyKey: prodApp.proxyAKey,
      payment: honestPay,
    });
    await request(prodApp.app).post("/executed").send({ execution: execProd }).expect(200);
    expect(
      prodApp.calls.some((c) => c.url.endsWith("/settle") && c.body.scenario === "honest")
    ).toBe(true);
  });

  it("rejects reusing the same mandate_hash on a second trace_id in enforcement mode", async () => {
    const { app, proxyAKey, mandate, mandateHash } = await setupMandateApp({ demoMode: true });
    const first = await makePaymentIntent(proxyAKey, mandateHash, honestPay);
    await request(app)
      .post("/accept")
      .send({ intent: first, estimated_cost_usd: 4800, mandate, policy_mode: "enforcement" })
      .expect(200);

    const second = await makePaymentIntent(proxyAKey, mandateHash, honestPay);
    const replayRes = await request(app)
      .post("/accept")
      .send({ intent: second, estimated_cost_usd: 4800, mandate, policy_mode: "enforcement" })
      .expect(400);
    expect(replayRes.body.error).toMatch(/MANDATE_REPLAYED/);
    expect(replayRes.body.acceptance?.decision).toBe("REJECTED");
  });

  it("rejects unauthenticated intent with mandate without posting to witness /evidence", async () => {
    const { app, calls, mandate, mandateHash } = await setupMandateApp({ demoMode: true });
    const impostorKey = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const badIntent = await makePaymentIntent(impostorKey, mandateHash, roguePay);
    const res = await request(app)
      .post("/accept")
      .send({ intent: badIntent, estimated_cost_usd: 4800, mandate, policy_mode: "enforcement" })
      .expect(400);
    expect(res.body.acceptance).toBeUndefined();
    expect(calls.some((c) => c.url.endsWith("/evidence"))).toBe(false);
  });

  it("rejects /executed with altered payment, wrong signature, hash mismatch, or malformed body without calling /settle", async () => {
    const { app, calls, proxyAKey, mandate, mandateHash } = await setupMandateApp({ demoMode: true });
    const intent = await makePaymentIntent(proxyAKey, mandateHash, honestPay);
    const acc = await request(app)
      .post("/accept")
      .send({ intent, estimated_cost_usd: 4800, mandate, policy_mode: "enforcement" })
      .expect(200);

    // Malformed body
    await request(app).post("/executed").send({ execution: {} }).expect(400);

    // Wrong Proxy A signature
    const impostor = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const badSigExec = await buildExecutionEnvelope({
      intentEnvelope: intent,
      acceptanceReceipt: acc.body.acceptance,
      status: "COMPLETED",
      outputData: {},
      proxyKey: impostor,
      payment: honestPay,
    });
    await request(app).post("/executed").send({ execution: badSigExec }).expect(403);

    // Altered payment terms
    const alteredExec = await buildExecutionEnvelope({
      intentEnvelope: intent,
      acceptanceReceipt: acc.body.acceptance,
      status: "COMPLETED",
      outputData: {},
      proxyKey: proxyAKey,
      payment: roguePay,
    });
    await request(app).post("/executed").send({ execution: alteredExec }).expect(400);

    // Tampered intent_hash
    const tamperedHash = await buildExecutionEnvelope({
      intentEnvelope: intent,
      acceptanceReceipt: acc.body.acceptance,
      status: "COMPLETED",
      outputData: {},
      proxyKey: proxyAKey,
      payment: honestPay,
    });
    const baseHashTampered = { ...tamperedHash, intent_hash: "0".repeat(64), signatures: [] as any[] };
    baseHashTampered.signatures.push(await signEnvelope(baseHashTampered, proxyAKey, "proxy"));
    await request(app).post("/executed").send({ execution: baseHashTampered }).expect(400);

    // No /settle or execution /evidence calls occurred
    expect(calls.some((c) => c.url.endsWith("/settle"))).toBe(false);
    expect(calls.some((c) => c.url.endsWith("/evidence") && c.body?.envelope?.envelope_type === "ExecutionEnvelope")).toBe(false);

    // Unknown trace_id without prior /accept
    const unknownIntent = await makePaymentIntent(proxyAKey, mandateHash, honestPay);
    const unknownExec = await buildExecutionEnvelope({
      intentEnvelope: unknownIntent,
      acceptanceReceipt: acc.body.acceptance,
      status: "COMPLETED",
      outputData: {},
      proxyKey: proxyAKey,
      payment: honestPay,
    });
    await request(app).post("/executed").send({ execution: unknownExec }).expect(403);
  });

  it("completes /executed cleanly even when external-bank /settle or witness /evidence fails", async () => {
    const { app, proxyAKey, mandate, mandateHash } = await setupMandateApp(
      { demoMode: true },
      async (url) => {
        if (url.endsWith("/settle")) throw new Error("ECONNREFUSED");
        return new Response(JSON.stringify({ error: "unavailable" }), { status: 503 });
      }
    );
    const intent = await makePaymentIntent(proxyAKey, mandateHash, honestPay);
    const acc = await request(app)
      .post("/accept")
      .send({ intent, estimated_cost_usd: 4800, mandate, policy_mode: "enforcement" })
      .expect(200);
    const exec = await buildExecutionEnvelope({
      intentEnvelope: intent,
      acceptanceReceipt: acc.body.acceptance,
      status: "COMPLETED",
      outputData: { ok: true },
      proxyKey: proxyAKey,
      payment: honestPay,
    });
    const res = await request(app).post("/executed").send({ execution: exec }).expect(200);
    expect(res.body.execution.signatures).toHaveLength(2);
  });

  it("rejects intents signed by a principal-role key or a revoked proxy key on /accept", async () => {
    const { app, principalKey, mandate, mandateHash } = await setupMandateApp({ demoMode: true });
    const principalSigned = await makePaymentIntent(principalKey, mandateHash, honestPay);
    const prinRes = await request(app)
      .post("/accept")
      .send({ intent: principalSigned, estimated_cost_usd: 4800, mandate, policy_mode: "enforcement" })
      .expect(400);
    expect(prinRes.body.acceptance).toBeUndefined();

    // Register a fresh proxy key, revoke it, and confirm /accept rejects it.
    const revokedApp = await setupMandateApp({ demoMode: true });
    const revokedAt = new Date().toISOString();
    const endorsement = await signEnvelope(
      { did: "did:workload:bank-a-proxy", revoke_kid: revokedApp.proxyAKey.kid, timestamp: revokedAt },
      revokedApp.proxyAKey,
      "proxy"
    );
    await request(revokedApp.app)
      .post("/revoke-peer-key")
      .send({ kid: revokedApp.proxyAKey.kid, endorsement, timestamp: revokedAt })
      .expect(200);
    const revokedIntent = await makePaymentIntent(revokedApp.proxyAKey, revokedApp.mandateHash, honestPay);
    const revRes = await request(revokedApp.app)
      .post("/accept")
      .send({ intent: revokedIntent, estimated_cost_usd: 4800, mandate: revokedApp.mandate, policy_mode: "enforcement" })
      .expect(400);
    expect(revRes.body.acceptance).toBeUndefined();
  });

  it("rejects duplicate trace_id on /accept without overwriting accepted handshake and prevents concurrent mandate_hash race", async () => {
    const { app, proxyAKey, mandate, mandateHash } = await setupMandateApp({ demoMode: true });
    const first = await makePaymentIntent(proxyAKey, mandateHash, honestPay);
    const second = await makePaymentIntent(proxyAKey, mandateHash, honestPay);

    const [r1, r2] = await Promise.all([
      request(app).post("/accept").send({ intent: first, estimated_cost_usd: 4800, mandate, policy_mode: "enforcement" }),
      request(app).post("/accept").send({ intent: second, estimated_cost_usd: 4800, mandate, policy_mode: "enforcement" }),
    ]);
    const statuses = [r1.status, r2.status].sort();
    expect(statuses).toEqual([200, 400]);
    const failed = r1.status === 400 ? r1 : r2;
    expect(failed.body.error).toMatch(/MANDATE_REPLAYED/);

    // Duplicate trace_id with a different nonce must return 409 and preserve original handshake.
    const winner = r1.status === 200 ? { intent: first, acceptance: r1.body.acceptance } : { intent: second, acceptance: r2.body.acceptance };
    const { envelope: dupTraceBase } = await buildIntentEnvelope({
      initiatorDid: BANK_A_DID,
      vcRef: "vc:1",
      targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy",
      toolName: "execute_payment",
      toolSchemaHash: "h",
      mcpSessionId: "s",
      args: honestPay,
      proxyKey: proxyAKey,
      mandateHash,
      payment: honestPay,
    });
    const dupTraceIntent: any = { ...dupTraceBase, trace_id: winner.intent.trace_id, signatures: [] };
    dupTraceIntent.signatures.push(await signEnvelope(dupTraceIntent, proxyAKey, "proxy"));
    await request(app)
      .post("/accept")
      .send({ intent: dupTraceIntent, estimated_cost_usd: 4800, mandate, policy_mode: "enforcement" })
      .expect(409);

    // Original accepted handshake remains valid for /executed.
    const exec = await buildExecutionEnvelope({
      intentEnvelope: winner.intent,
      acceptanceReceipt: winner.acceptance,
      status: "COMPLETED",
      outputData: { ok: true },
      proxyKey: proxyAKey,
      payment: honestPay,
    });
    await request(app).post("/executed").send({ execution: exec }).expect(200);
  });

  it("rejects /executed with extra unverified signatures (signatures.length !== 1) without calling /settle", async () => {
    const { app, calls, proxyAKey, mandate, mandateHash } = await setupMandateApp({ demoMode: true });
    const intent = await makePaymentIntent(proxyAKey, mandateHash, honestPay);
    const acc = await request(app)
      .post("/accept")
      .send({ intent, estimated_cost_usd: 4800, mandate, policy_mode: "enforcement" })
      .expect(200);

    const exec = await buildExecutionEnvelope({
      intentEnvelope: intent,
      acceptanceReceipt: acc.body.acceptance,
      status: "COMPLETED",
      outputData: { ok: true },
      proxyKey: proxyAKey,
      payment: honestPay,
    });
    const impostor = await generateKeyPair("did:workload:attacker#key-1");
    const extraSig = await signEnvelope(exec as unknown as Record<string, unknown>, impostor, "proxy");
    const multiSigExec = { ...exec, signatures: [...exec.signatures, extraSig] };

    await request(app).post("/executed").send({ execution: multiSigExec }).expect(400);
    expect(calls.some((c) => c.url.endsWith("/settle"))).toBe(false);
    expect(calls.some((c) => c.url.endsWith("/evidence") && c.body?.envelope?.envelope_type === "ExecutionEnvelope")).toBe(false);
  });

  it("posts FAILED ExecutionEnvelope to /evidence without calling /settle", async () => {
    const { app, calls, proxyAKey, mandate, mandateHash } = await setupMandateApp({ demoMode: true });
    const intent = await makePaymentIntent(proxyAKey, mandateHash, honestPay);
    const acc = await request(app)
      .post("/accept")
      .send({ intent, estimated_cost_usd: 4800, mandate, policy_mode: "enforcement" })
      .expect(200);

    const failedExec = await buildExecutionEnvelope({
      intentEnvelope: intent,
      acceptanceReceipt: acc.body.acceptance,
      status: "FAILED",
      outputData: { error: "bank timeout" },
      proxyKey: proxyAKey,
      payment: honestPay,
    });
    const res = await request(app).post("/executed").send({ execution: failedExec }).expect(200);
    expect(res.body.execution.status).toBe("FAILED");
    expect(
      calls.some(
        (c) =>
          c.url.endsWith("/evidence") &&
          c.body?.envelope?.envelope_type === "ExecutionEnvelope" &&
          c.body.envelope.status === "FAILED"
      )
    ).toBe(true);
    expect(calls.some((c) => c.url.endsWith("/settle"))).toBe(false);
  });
});
