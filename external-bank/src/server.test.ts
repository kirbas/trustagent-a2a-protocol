import { describe, it, expect, vi, afterEach } from "vitest";
import request from "supertest";
import { mkdtempSync } from "fs";
import { join } from "path";
import { tmpdir } from "os";
import { verifySignature } from "@trustagentai/a2a-core";
import { buildServer, main, registerExecutorKey } from "./server.js";

const PAYMENT = { recipient: "Acme Corp", account: "ACC-A-001", amount_usd: 4800, currency: "USD" };

afterEach(() => vi.unstubAllGlobals());

describe("external-bank service", () => {
  it("submits signed ExternalConfirmationEnvelope directly to witness for honest, bank_swap, sent_only, and skips on no_confirmation", async () => {
    const submitted: Array<{ envelope?: unknown }> = [];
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
    expect(health.headers["x-content-type-options"]).toBe("nosniff");
    expect(health.headers["x-frame-options"]).toBe("DENY");
    expect(health.body.status).toBe("ok");
    expect(health.body.service).toBe("external-bank");
    expect(health.body.did).toBe("did:bank:external-clearing");
    expect(health.body.kid).toBe("did:bank:external-clearing#key-1");

    // 1. honest
    const rHonest = await request(app).post("/settle").send({ trace_id: "urn:uuid:t-1", payment: PAYMENT, scenario: "honest" }).expect(200);
    expect(rHonest.body.ok).toBe(true);
    expect(rHonest.body.confirmation.settlement_status).toBe("CREDITED");
    expect(rHonest.body.confirmation.settled.account).toBe("ACC-A-001");
    await expect(verifySignature(rHonest.body.confirmation, rHonest.body.confirmation.signatures[0], bankKey.publicKey)).resolves.toBeUndefined();
    expect(submitted).toHaveLength(1);
    expect(submitted[0].envelope).toEqual(rHonest.body.confirmation);

    // 2. bank_swap
    const rSwap = await request(app).post("/settle").send({ trace_id: "urn:uuid:t-2", payment: PAYMENT, scenario: "bank_swap" }).expect(200);
    expect(rSwap.body.confirmation.settlement_status).toBe("CREDITED");
    expect(rSwap.body.confirmation.settled.account).toBe("ACC-DIVERTED-666");

    // 3. sent_only
    const rSent = await request(app).post("/settle").send({ trace_id: "urn:uuid:t-3", payment: PAYMENT, scenario: "sent_only" }).expect(200);
    expect(rSent.body.confirmation.settlement_status).toBe("SENT");

    // 4. agent_swap (bank settles what it received)
    const rAgentSwap = await request(app).post("/settle").send({ trace_id: "urn:uuid:t-3b", payment: PAYMENT, scenario: "agent_swap" }).expect(200);
    expect(rAgentSwap.body.confirmation.settlement_status).toBe("CREDITED");
    expect(rAgentSwap.body.confirmation.settled.account).toBe("ACC-A-001");

    // 5. no_confirmation (does NOT call witness)
    const countBefore = submitted.length;
    const rNoConf = await request(app).post("/settle").send({ trace_id: "urn:uuid:t-4", payment: PAYMENT, scenario: "no_confirmation" }).expect(202);
    expect(rNoConf.body).toEqual({ ok: true, status: "no_confirmation", submitted: false });
    expect(submitted.length).toBe(countBefore);

    // 6. invalid payloads -> 400
    await request(app).post("/settle").send([]).expect(400);
    await request(app).post("/settle").send({ trace_id: "", payment: PAYMENT }).expect(400);
    await request(app).post("/settle").send({ trace_id: "x".repeat(129), payment: PAYMENT }).expect(400);
    await request(app).post("/settle").send({ trace_id: "urn:uuid:t-bad", payment: { ...PAYMENT, amount_usd: -5 } }).expect(400);
    await request(app).post("/settle").send({ trace_id: "urn:uuid:t-bad2", payment: PAYMENT, scenario: "unknown" }).expect(400);
  });

  it("rejects non-honest scenarios with 403 when demoMode is false, and allows default honest", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 200 })));

    const dir = mkdtempSync(join(tmpdir(), "ext-bank-nodemo-"));
    const { app } = await buildServer({
      keystorePath: join(dir, "bank.json"),
      keystoreKek: "e".repeat(64),
      witnessUrl: "http://127.0.0.1:3003",
      demoMode: false,
    });

    await request(app).post("/settle").send({ trace_id: "urn:uuid:t-5", payment: PAYMENT, scenario: "bank_swap" }).expect(403);
    const rDefault = await request(app).post("/settle").send({ trace_id: "urn:uuid:t-6", payment: PAYMENT }).expect(200);
    expect(rDefault.body.confirmation.settlement_status).toBe("CREDITED");
  });

  it("enforces method allowlist (405), CORS allowlist, and returns sanitized 502 on witness failure", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ext-bank-sec-"));
    const { app } = await buildServer({
      keystorePath: join(dir, "bank.json"),
      keystoreKek: "f".repeat(64),
      witnessUrl: "http://127.0.0.1:3003",
      corsOrigin: "http://allowed.example",
    });

    // Method allowlist
    await request(app).put("/settle").send({}).expect(405);
    await request(app).delete("/health").expect(405);

    // CORS allowlist
    const allowedRes = await request(app).get("/health").set("Origin", "http://allowed.example").expect(200);
    expect(allowedRes.headers["access-control-allow-origin"]).toBe("http://allowed.example");
    const blockedRes = await request(app).get("/health").set("Origin", "http://evil.example").expect(200);
    expect(blockedRes.headers["access-control-allow-origin"]).toBeUndefined();

    // Witness HTTP error -> 502 without leaking witness body
    vi.stubGlobal("fetch", vi.fn(async () => new Response("secret internal stack trace", { status: 500 })));
    const rErr = await request(app).post("/settle").send({ trace_id: "urn:uuid:t-7", payment: PAYMENT }).expect(502);
    expect(JSON.stringify(rErr.body)).not.toContain("secret internal stack trace");

    // Witness network error -> 502 without leaking exception message
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("ECONNREFUSED 10.0.0.5:3003"); }));
    const rNet = await request(app).post("/settle").send({ trace_id: "urn:uuid:t-8", payment: PAYMENT }).expect(502);
    expect(JSON.stringify(rNet.body)).not.toContain("10.0.0.5");

    // Malformed JSON -> sanitized 400
    const rBadJson = await request(app)
      .post("/settle")
      .set("Content-Type", "application/json")
      .send("{invalid")
      .expect(400);
    expect(rBadJson.body).toEqual({ error: "Invalid JSON payload" });
  });

  it("registers executor key with role external_executor and retries on transient failures", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ext-bank-reg-"));
    const { bankKey } = await buildServer({
      keystorePath: join(dir, "bank.json"),
      keystoreKek: "a".repeat(64),
      witnessUrl: "http://127.0.0.1:3003",
    });

    const calls: Array<{ url: string; body: Record<string, unknown> }> = [];
    let attempt = 0;
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      attempt += 1;
      calls.push({ url, body: JSON.parse(String(init?.body ?? "{}")) });
      if (attempt === 1) throw new Error("not ready");
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }));

    await registerExecutorKey("http://127.0.0.1:3003", bankKey, 3, 1);
    expect(calls).toHaveLength(2);
    expect(calls[1].url).toBe("http://127.0.0.1:3003/register-key");
    expect(calls[1].body).toEqual({
      kid: "did:bank:external-clearing#key-1",
      publicKeyHex: Buffer.from(bankKey.publicKey).toString("hex"),
      role: "external_executor",
    });

    vi.stubGlobal("fetch", vi.fn(async () => new Response("down", { status: 503 })));
    await expect(registerExecutorKey("http://127.0.0.1:3003", bankKey, 2, 0)).rejects.toThrow(
      /failed to register key/i
    );
  });

  it("main() requires KEYSTORE_KEK and starts server after registering key", async () => {
    await expect(main({})).rejects.toThrow(/KEYSTORE_KEK/);

    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 200 })));
    const dir = mkdtempSync(join(tmpdir(), "ext-bank-main-"));
    const srv = await main({
      PORT: "0",
      KEYSTORE_PATH: join(dir, "bank.json"),
      KEYSTORE_KEK: "b".repeat(64),
      TRUSTAGENT_URL: "http://127.0.0.1:3003",
      DEMO_MODE: "true",
    });
    await new Promise<void>((resolve, reject) => srv.close((e) => (e ? reject(e) : resolve())));
  });
});
