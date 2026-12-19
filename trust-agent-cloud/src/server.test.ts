import { describe, it, expect, vi } from "vitest";
import { mkdtempSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import { randomUUID } from "crypto";
import request from "supertest";
import type { Express } from "express";
import {
  generateKeyPair,
  buildMandateEnvelope,
  buildIntentEnvelope,
  buildAcceptanceReceipt,
  buildCoSignReceipt,
  buildExecutionEnvelope,
  buildExternalConfirmationEnvelope,
  buildRotationAttestation,
  signRotation,
  signEnvelope,
} from "@trustagentai/a2a-core";
import type { KeyPair } from "@trustagentai/a2a-core";
import { buildServer } from "./server.js";
import * as db from "./db.js";

const KEK = "b".repeat(64); // 32-byte hex, test-only

async function freshApp(): Promise<{ app: Express; witnessKey: KeyPair }> {
  const { app, witnessKey } = await buildServer({
    dbPath: join(tmpdir(), `cloud-server-test-${randomUUID()}.db`),
    keystorePath: join(tmpdir(), `cloud-server-keystore-${randomUUID()}.json`),
    keystoreKek: KEK,
  });
  return { app, witnessKey };
}

async function registeredHandshake(app: Express) {
  const proxyAKey = await generateKeyPair("did:workload:bank-a-proxy#key-1");
  const proxyBKey = await generateKeyPair("did:workload:bank-b-proxy#key-1");
  await request(app)
    .post("/register-key")
    .send({ kid: proxyAKey.kid, publicKeyHex: Buffer.from(proxyAKey.publicKey).toString("hex") })
    .expect(200);
  await request(app)
    .post("/register-key")
    .send({ kid: proxyBKey.kid, publicKeyHex: Buffer.from(proxyBKey.publicKey).toString("hex") })
    .expect(200);

  const { envelope: intent } = await buildIntentEnvelope({
    initiatorDid: "did:workload:bank-a-agent",
    vcRef: "vc:test",
    targetDid: "did:workload:bank-b-proxy",
    mcpDeploymentId: "did:workload:bank-b-proxy",
    toolName: "execute_wire_transfer",
    toolSchemaHash: "deadbeef",
    mcpSessionId: "sess-1",
    args: { amount: 100 },
    proxyKey: proxyAKey,
  });
  const acceptance = await buildAcceptanceReceipt({
    intentEnvelope: intent,
    policyEvalInput: { decision: "ACCEPTED" },
    proxyKey: proxyBKey,
  });
  return { intent, acceptance, proxyAKey, proxyBKey };
}

describe("GET /health", () => {
  it("reports ok and the witness kid", async () => {
    const { app, witnessKey } = await freshApp();
    const res = await request(app).get("/health").expect(200);
    expect(res.body).toEqual({ ok: true, witness_kid: witnessKey.kid });
  });
});

describe("POST /register-key", () => {
  it("registers a valid peer key", async () => {
    const { app } = await freshApp();
    const key = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const res = await request(app)
      .post("/register-key")
      .send({ kid: key.kid, publicKeyHex: Buffer.from(key.publicKey).toString("hex") })
      .expect(200);
    expect(res.body).toEqual({ ok: true });
  });

  it("400s when kid or publicKeyHex is missing", async () => {
    const { app } = await freshApp();
    const res = await request(app).post("/register-key").send({ kid: "x" }).expect(400);
    expect(res.body.error).toMatch(/required/);
  });

  it("400s when endorsement is given without a timestamp", async () => {
    const { app } = await freshApp();
    const key = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const res = await request(app)
      .post("/register-key")
      .send({
        kid: key.kid,
        publicKeyHex: Buffer.from(key.publicKey).toString("hex"),
        endorsement: { role: "proxy", kid: key.kid, signature: "x" },
      })
      .expect(400);
    expect(res.body.error).toMatch(/timestamp is required/);
  });

  it("400s when the service refuses the registration (rotating to a new kid with no endorsement)", async () => {
    const { app } = await freshApp();
    const oldKey = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    await request(app)
      .post("/register-key")
      .send({ kid: oldKey.kid, publicKeyHex: Buffer.from(oldKey.publicKey).toString("hex") })
      .expect(200);

    const newKey = await generateKeyPair("did:workload:bank-a-proxy#key-2");
    const res = await request(app)
      .post("/register-key")
      .send({ kid: newKey.kid, publicKeyHex: Buffer.from(newKey.publicKey).toString("hex") })
      .expect(400);
    expect(res.body.error).toBeDefined();
  });
});

describe("POST /revoke-key", () => {
  it("400s when required fields are missing", async () => {
    const { app } = await freshApp();
    const res = await request(app).post("/revoke-key").send({}).expect(400);
    expect(res.body.error).toMatch(/required/);
  });

  it("revokes a registered key given a valid self-endorsement", async () => {
    const { app } = await freshApp();
    const key = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    await request(app)
      .post("/register-key")
      .send({ kid: key.kid, publicKeyHex: Buffer.from(key.publicKey).toString("hex") })
      .expect(200);

    const revokedAt = new Date().toISOString();
    const revokeAttestation = { did: "did:workload:bank-a-proxy", revoke_kid: key.kid, timestamp: revokedAt };
    const endorsement = await signEnvelope(revokeAttestation, key, "proxy");

    const res = await request(app)
      .post("/revoke-key")
      .send({ kid: key.kid, endorsement, timestamp: revokedAt })
      .expect(200);
    expect(res.body).toEqual({ ok: true });
  });

  it("400s when the endorsement is invalid", async () => {
    const { app } = await freshApp();
    const key = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    await request(app)
      .post("/register-key")
      .send({ kid: key.kid, publicKeyHex: Buffer.from(key.publicKey).toString("hex") })
      .expect(200);

    const res = await request(app)
      .post("/revoke-key")
      .send({ kid: key.kid, endorsement: { role: "proxy", kid: key.kid, signature: "bogus" }, timestamp: new Date().toISOString() })
      .expect(400);
    expect(res.body.error).toBeDefined();
  });
});

describe("GET /key-history/:kid", () => {
  it("returns the rotation/revocation epoch history for a kid", async () => {
    const { app } = await freshApp();
    const key = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const hex = Buffer.from(key.publicKey).toString("hex");
    await request(app).post("/register-key").send({ kid: key.kid, publicKeyHex: hex }).expect(200);

    const res = await request(app).get(`/key-history/${key.kid}`).expect(200);
    expect(Array.isArray(res.body)).toBe(true);
    expect(res.body[0]).toMatchObject({ kid: key.kid, publicKeyHex: hex });
  });
});

describe("POST /co-sign", () => {
  it("400s when intent or acceptance is missing", async () => {
    const { app } = await freshApp();
    const res = await request(app).post("/co-sign").send({}).expect(400);
    expect(res.body.error).toMatch(/required/);
  });

  it("co-signs a valid registered handshake", async () => {
    const { app } = await freshApp();
    const { intent, acceptance } = await registeredHandshake(app);

    const res = await request(app).post("/co-sign").send({ intent, acceptance }).expect(200);
    expect(res.body.cosign_receipt).toBeDefined();
    expect(res.body.seq).toBe(2);
    expect(res.body.idempotent).toBe(false);
  });

  it("400s when the handshake signatures don't verify", async () => {
    const { app } = await freshApp();
    const { intent, acceptance } = await registeredHandshake(app);
    const tampered = { ...intent, payload: { ...intent.payload, args_hash: "0".repeat(64) } };

    const res = await request(app).post("/co-sign").send({ intent: tampered, acceptance }).expect(400);
    expect(res.body.error).toBeDefined();
  });
});

describe("GET /verify-chain", () => {
  it("reports a valid empty chain, then stays valid after a co-sign", async () => {
    const { app } = await freshApp();
    expect((await request(app).get("/verify-chain").expect(200)).body.valid).toBe(true);

    const { intent, acceptance } = await registeredHandshake(app);
    await request(app).post("/co-sign").send({ intent, acceptance }).expect(200);

    expect((await request(app).get("/verify-chain").expect(200)).body.valid).toBe(true);
  });
});

describe("PUT/GET /blob/:contentHash", () => {
  const validBlob = {
    ciphertext: "aa",
    iv: "bb",
    tag: "cc",
    wrappedDeks: { "bank-a": { kek_kid: "bank-a-kek", wrapped_dek: "dd" } },
  };

  it("400s when required blob fields are missing", async () => {
    const { app } = await freshApp();
    const res = await request(app).put("/blob/hash1").send({ ciphertext: "aa" }).expect(400);
    expect(res.body.error).toMatch(/required/);
  });

  it("stores a new blob (201) and reads it back", async () => {
    const { app } = await freshApp();
    const putRes = await request(app).put("/blob/hash1").send(validBlob).expect(201);
    expect(putRes.body).toEqual({ ok: true, created: true });

    const getRes = await request(app).get("/blob/hash1").expect(200);
    expect(getRes.body).toMatchObject(validBlob);
  });

  it("returns 200 (not created) on a write-once idempotent replay", async () => {
    const { app } = await freshApp();
    await request(app).put("/blob/hash1").send(validBlob).expect(201);
    const res = await request(app).put("/blob/hash1").send(validBlob).expect(200);
    expect(res.body).toEqual({ ok: true, created: false });
  });

  it("409s when the same contentHash is written with different content", async () => {
    const { app } = await freshApp();
    await request(app).put("/blob/hash1").send(validBlob).expect(201);
    const res = await request(app)
      .put("/blob/hash1")
      .send({ ...validBlob, ciphertext: "different" })
      .expect(409);
    expect(res.body.error).toBeDefined();
  });

  it("404s when the blob does not exist", async () => {
    const { app } = await freshApp();
    const res = await request(app).get("/blob/does-not-exist").expect(404);
    expect(res.body.error).toBe("blob not found");
  });
});

describe("POST /reset", () => {
  it("returns 403 when demoMode is false (default)", async () => {
    const { app } = await freshApp();
    await request(app).post("/reset").expect(403);
  });

  it("clears the co-sign chain and blob store when demoMode is true", async () => {
    const { app } = await buildServer({
      dbPath: join(tmpdir(), `cloud-server-test-${randomUUID()}.db`),
      keystorePath: join(tmpdir(), `cloud-server-keystore-${randomUUID()}.json`),
      keystoreKek: KEK,
      demoMode: true,
    });
    const { intent, acceptance } = await registeredHandshake(app);
    await request(app).post("/co-sign").send({ intent, acceptance }).expect(200);
    await request(app)
      .put("/blob/hash1")
      .send({ ciphertext: "aa", iv: "bb", tag: "cc", wrappedDeks: { a: { kek_kid: "k", wrapped_dek: "d" } } })
      .expect(201);

    await request(app).post("/reset").expect(200);

    await request(app).get("/blob/hash1").expect(404);
    expect((await request(app).get("/verify-chain").expect(200)).body.valid).toBe(true);
  });
});

describe("evidence ingestion, reconciliation & durable keys", () => {
  it("ingests full chain, blocks forgeries/conflicts, survives restart, preserves keys on reset, and returns MATCH", async () => {
    const dir = mkdtempSync(join(tmpdir(), "witness-rec-"));
    const cfg = {
      dbPath: join(dir, "w.db"),
      keystorePath: join(dir, "w.json"),
      keystoreKek: "c".repeat(64),
      trustedExternalExecutorDids: ["did:bank:external-clearing"],
      demoMode: true,
    };
    const { app, witnessKey } = await buildServer(cfg);

    const principalKey = await generateKeyPair("did:principal:bank-a-human#key-1");
    const proxyAKey = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const proxyBKey = await generateKeyPair("did:workload:bank-b-proxy#key-1");
    const extKey = await generateKeyPair("did:bank:external-clearing#key-1");

    await request(app).post("/register-key").send({ kid: principalKey.kid, publicKeyHex: Buffer.from(principalKey.publicKey).toString("hex"), role: "principal" }).expect(200);
    await request(app).post("/register-key").send({ kid: proxyAKey.kid, publicKeyHex: Buffer.from(proxyAKey.publicKey).toString("hex"), role: "proxy" }).expect(200);
    await request(app).post("/register-key").send({ kid: proxyBKey.kid, publicKeyHex: Buffer.from(proxyBKey.publicKey).toString("hex"), role: "proxy" }).expect(200);
    await request(app).post("/register-key").send({ kid: extKey.kid, publicKeyHex: Buffer.from(extKey.publicKey).toString("hex"), role: "external_executor" }).expect(200);

    await request(app).post("/evidence").send({}).expect(400);
    await request(app).get("/reconcile-report/does-not-exist").expect(404);

    const scope = { tool_name: "execute_payment", recipient: "Acme Corp", account: "ACC-A-001", max_amount_usd: 4800, currency: "USD" };
    const payment = { recipient: "Acme Corp", account: "ACC-A-001", amount_usd: 4800, currency: "USD" };
    const { envelope: mandate, mandateHash } = await buildMandateEnvelope({
      principalDid: "did:principal:bank-a-human", authorizedAgentDid: "did:workload:bank-a-agent",
      scope, ttlSeconds: 300, principalKey,
    });
    await request(app).post("/evidence").send({ envelope: mandate }).expect(200);
    // MANDATE rows must not appear under trace lookup when trace_id === mandateHash
    await request(app).get(`/reconcile-report/${encodeURIComponent(mandateHash)}`).expect(404);

    const { envelope: intent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent", vcRef: "vc:1", targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy", toolName: "execute_payment",
      toolSchemaHash: "h", mcpSessionId: "s", args: payment, proxyKey: proxyAKey, mandateHash, payment,
    });
    const acceptance = await buildAcceptanceReceipt({ intentEnvelope: intent, policyEvalInput: { decision: "ACCEPTED" }, proxyKey: proxyBKey });

    // CoSignReceipt cannot be submitted via /evidence
    const forgedCosign = await buildCoSignReceipt(intent, acceptance, witnessKey);
    await request(app).post("/evidence").send({ envelope: forgedCosign }).expect(400);

    await request(app).post("/co-sign").send({ intent, acceptance }).expect(200);
    // Idempotent replay succeeds; conflicting co-sign returns 409
    const idemCoSign = await request(app).post("/co-sign").send({ intent, acceptance }).expect(200);
    expect(idemCoSign.body.idempotent).toBe(true);
    const altAcceptance = await buildAcceptanceReceipt({ intentEnvelope: intent, policyEvalInput: { decision: "ACCEPTED", note: "other" }, proxyKey: proxyBKey });
    await request(app).post("/co-sign").send({ intent, acceptance: altAcceptance }).expect(409);

    // Single-signed execution must be rejected (403)
    const execA = await buildExecutionEnvelope({ intentEnvelope: intent, acceptanceReceipt: acceptance, status: "COMPLETED", outputData: { ok: true }, proxyKey: proxyAKey, payment });
    await request(app).post("/evidence").send({ envelope: execA }).expect(403);

    // Dual-signed execution succeeds
    const sigB = await signEnvelope(execA as unknown as Record<string, unknown>, proxyBKey, "proxy");
    const dualExec = { ...execA, signatures: [...execA.signatures, sigB] };
    await request(app).post("/evidence").send({ envelope: dualExec }).expect(200);

    // Bank-B forging ExternalConfirmationEnvelope must be rejected (403)
    const forgedExt = await buildExternalConfirmationEnvelope({
      traceId: intent.trace_id, executorDid: "did:bank:external-clearing", externalRef: "F",
      settlementStatus: "CREDITED", settled: payment, executorKey: proxyBKey,
    });
    await request(app).post("/evidence").send({ envelope: forgedExt }).expect(403);

    // Genuine external bank confirmation succeeds; idempotent replay returns 200; conflicting overwrite returns 409
    const realExt = await buildExternalConfirmationEnvelope({
      traceId: intent.trace_id, executorDid: "did:bank:external-clearing", externalRef: "CLR-1",
      settlementStatus: "CREDITED", settled: payment, executorKey: extKey,
    });
    await request(app).post("/evidence").send({ envelope: realExt }).expect(200);
    const dupExt = await request(app).post("/evidence").send({ envelope: realExt }).expect(200);
    expect(dupExt.body.idempotent).toBe(true);
    const swappedExt = await buildExternalConfirmationEnvelope({
      traceId: intent.trace_id, executorDid: "did:bank:external-clearing", externalRef: "CLR-2",
      settlementStatus: "CREDITED", settled: { ...payment, account: "ACC-EVIL" }, executorKey: extKey,
    });
    await request(app).post("/evidence").send({ envelope: swappedExt }).expect(409);

    const rep = await request(app).get(`/reconcile-report/${encodeURIComponent(intent.trace_id)}`).expect(200);
    expect(rep.body.verdict).toBe("MATCH");
    const chain = await request(app).get("/verify-chain").expect(200);
    expect(chain.body.valid).toBe(true);

    // Restart witness on same DB — durable key_epochs keeps reconciliation MATCH
    const { app: restartedApp } = await buildServer(cfg);
    const rep2 = await request(restartedApp).get(`/reconcile-report/${encodeURIComponent(intent.trace_id)}`).expect(200);
    expect(rep2.body.verdict).toBe("MATCH");

    // Reset with demoMode clears cosigns while preserving registered keys
    await request(restartedApp).post("/reset").expect(200);
    await request(restartedApp).get(`/reconcile-report/${encodeURIComponent(intent.trace_id)}`).expect(404);
    const historyAfterReset = await request(restartedApp).get(`/key-history/${encodeURIComponent(proxyAKey.kid)}`).expect(200);
    expect(historyAfterReset.body).toHaveLength(1);
    await request(restartedApp).post("/evidence").send({ envelope: mandate }).expect(200);
  });

  it("enforces role validation, revoked-key rotation blocking, and ±5m attestation skew", async () => {
    const { app } = await freshApp();
    const k1 = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const k2 = await generateKeyPair("did:workload:bank-a-proxy#key-2");
    const hex1 = Buffer.from(k1.publicKey).toString("hex");
    const hex2 = Buffer.from(k2.publicKey).toString("hex");

    await request(app).post("/register-key").send({ kid: k1.kid, publicKeyHex: hex1, role: "invalid_role" }).expect(400);
    await request(app).post("/register-key").send({ kid: k1.kid, publicKeyHex: hex1, role: "proxy" }).expect(200);

    // Stale rotation attestation timestamp rejected (400)
    const staleTs = new Date(Date.now() - 10 * 60_000).toISOString();
    const staleEndorsement = await signRotation(buildRotationAttestation("did:workload:bank-a-proxy", k2.kid, hex2, staleTs), k1);
    await request(app).post("/register-key").send({ kid: k2.kid, publicKeyHex: hex2, endorsement: staleEndorsement, timestamp: staleTs }).expect(400);

    // Revoke k1, then verify rotating k2 returns 403
    const revokeTs = new Date().toISOString();
    const revokeEndorsement = await signEnvelope({ did: "did:workload:bank-a-proxy", revoke_kid: k1.kid, timestamp: revokeTs }, k1, "proxy");
    await request(app).post("/revoke-key").send({ kid: k1.kid, endorsement: revokeEndorsement, timestamp: revokeTs }).expect(200);

    const rotTs = new Date().toISOString();
    const rotEndorsement = await signRotation(buildRotationAttestation("did:workload:bank-a-proxy", k2.kid, hex2, rotTs), k1);
    await request(app).post("/register-key").send({ kid: k2.kid, publicKeyHex: hex2, endorsement: rotEndorsement, timestamp: rotTs }).expect(403);
  });

  it("rejects untrusted external executor, wrong acceptance signer, invalid evidence payloads, and conflicting pre-ingested intent", async () => {
    const dir = mkdtempSync(join(tmpdir(), "witness-edge-"));
    const { app } = await buildServer({
      dbPath: join(dir, "w.db"),
      keystorePath: join(dir, "w.json"),
      keystoreKek: "d".repeat(64),
      trustedExternalExecutorDids: ["did:bank:external-clearing"],
    });

    const proxyA = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const proxyB = await generateKeyPair("did:workload:bank-b-proxy#key-1");
    const rogueExt = await generateKeyPair("did:bank:rogue-clearing#key-1");
    await request(app).post("/register-key").send({ kid: proxyA.kid, publicKeyHex: Buffer.from(proxyA.publicKey).toString("hex"), role: "proxy" }).expect(200);
    await request(app).post("/register-key").send({ kid: proxyB.kid, publicKeyHex: Buffer.from(proxyB.publicKey).toString("hex"), role: "proxy" }).expect(200);
    await request(app).post("/register-key").send({ kid: rogueExt.kid, publicKeyHex: Buffer.from(rogueExt.publicKey).toString("hex"), role: "external_executor" }).expect(200);

    const payment = { recipient: "Acme Corp", account: "ACC-A-001", amount_usd: 100, currency: "USD" };
    const { envelope: intent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent", vcRef: "vc:1", targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy", toolName: "execute_payment",
      toolSchemaHash: "h", mcpSessionId: "s", args: payment, proxyKey: proxyA, payment,
    });
    await request(app).post("/evidence").send({ envelope: intent }).expect(200);

    // Bank-A attempting to self-accept must be rejected (403)
    const selfAccept = await buildAcceptanceReceipt({ intentEnvelope: intent, policyEvalInput: { decision: "ACCEPTED" }, proxyKey: proxyA });
    await request(app).post("/evidence").send({ envelope: selfAccept }).expect(403);

    // Untrusted external executor DID must be rejected (403)
    const rogueConf = await buildExternalConfirmationEnvelope({
      traceId: intent.trace_id, executorDid: "did:bank:rogue-clearing", externalRef: "R-1",
      settlementStatus: "CREDITED", settled: payment, executorKey: rogueExt,
    });
    await request(app).post("/evidence").send({ envelope: rogueConf }).expect(403);

    // Conflicting pre-ingested intent on /co-sign returns 409
    const acceptance = await buildAcceptanceReceipt({ intentEnvelope: intent, policyEvalInput: { decision: "ACCEPTED" }, proxyKey: proxyB });
    const tamperedIntent = { ...intent, payload: { ...intent.payload, args_hash: "0".repeat(64) } };
    // Tampered intent fails signature verification first (400); re-signed same trace_id fails atomic conflict (409)
    await request(app).post("/co-sign").send({ intent: tamperedIntent, acceptance }).expect(400);
    const { signatures: _drop, ...intentBody } = intent;
    const resignedBase = { ...intentBody, payload: { ...intent.payload, args_hash: "f".repeat(64) } };
    const resignedSig = await signEnvelope(resignedBase as Record<string, unknown>, proxyA, "proxy");
    const conflictingIntent = { ...resignedBase, signatures: [resignedSig] };
    const conflictingAcceptance = await buildAcceptanceReceipt({ intentEnvelope: conflictingIntent, policyEvalInput: { decision: "ACCEPTED" }, proxyKey: proxyB });
    await request(app).post("/co-sign").send({ intent: conflictingIntent, acceptance: conflictingAcceptance }).expect(409);

    // Malformed envelope types, invalid mandate scope, and invalid external settled terms return 400
    await request(app).post("/evidence").send({ envelope: "not-an-object" }).expect(400);
    await request(app).post("/evidence").send({ envelope: { envelope_type: "MandateEnvelope", scope: { bad: 1 }, signatures: [] } }).expect(400);
    await request(app).post("/evidence").send({
      envelope: {
        envelope_type: "ExternalConfirmationEnvelope",
        trace_id: intent.trace_id,
        executor_did: "did:bank:external-clearing",
        settled: { ...payment, extra: true },
        signatures: [],
      },
    }).expect(400);

    // Two non-handshake registered proxies cannot submit ExecutionEnvelope for Bank-A/Bank-B's trace (403)
    const proxyC = await generateKeyPair("did:workload:bank-c-proxy#key-1");
    const proxyD = await generateKeyPair("did:workload:bank-d-proxy#key-1");
    await request(app).post("/register-key").send({ kid: proxyC.kid, publicKeyHex: Buffer.from(proxyC.publicKey).toString("hex"), role: "proxy" }).expect(200);
    await request(app).post("/register-key").send({ kid: proxyD.kid, publicKeyHex: Buffer.from(proxyD.publicKey).toString("hex"), role: "proxy" }).expect(200);
    const spoofExecC = await buildExecutionEnvelope({ intentEnvelope: intent, acceptanceReceipt: acceptance, status: "COMPLETED", outputData: { ok: true }, proxyKey: proxyC, payment });
    const spoofSigD = await signEnvelope(spoofExecC as unknown as Record<string, unknown>, proxyD, "proxy");
    await request(app).post("/evidence").send({ envelope: { ...spoofExecC, signatures: [...spoofExecC.signatures, spoofSigD] } }).expect(403);
    const spoofExecA = await buildExecutionEnvelope({ intentEnvelope: intent, acceptanceReceipt: acceptance, status: "COMPLETED", outputData: { ok: true }, proxyKey: proxyA, payment });
    const spoofSigC = await signEnvelope(spoofExecA as unknown as Record<string, unknown>, proxyC, "proxy");
    await request(app).post("/evidence").send({ envelope: { ...spoofExecA, signatures: [...spoofExecA.signatures, spoofSigC] } }).expect(403);

    // Valid execution stored once; same payload with an extra proxy signature conflicts (409)
    const validExec = await buildExecutionEnvelope({ intentEnvelope: intent, acceptanceReceipt: acceptance, status: "COMPLETED", outputData: { ok: true }, proxyKey: proxyA, payment });
    const validSigB = await signEnvelope(validExec as unknown as Record<string, unknown>, proxyB, "proxy");
    const validSigC = await signEnvelope(validExec as unknown as Record<string, unknown>, proxyC, "proxy");
    await request(app).post("/evidence").send({ envelope: { ...validExec, signatures: [...validExec.signatures, validSigB] } }).expect(200);
    await request(app).post("/evidence").send({ envelope: { ...validExec, signatures: [...validExec.signatures, validSigB, validSigC] } }).expect(409);

    // Valid acceptance ingested via /evidence succeeds; stale revocation timestamp returns 400
    const { envelope: intent2 } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent", vcRef: "vc:2", targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy", toolName: "execute_payment",
      toolSchemaHash: "h", mcpSessionId: "s", args: payment, proxyKey: proxyA, payment,
    });
    const accept2 = await buildAcceptanceReceipt({ intentEnvelope: intent2, policyEvalInput: { decision: "REJECTED" }, decision: "REJECTED", proxyKey: proxyB });
    await request(app).post("/evidence").send({ envelope: intent2 }).expect(200);
    await request(app).post("/evidence").send({ envelope: accept2 }).expect(200);
    const staleRevokeTs = new Date(Date.now() - 10 * 60_000).toISOString();
    const staleRevokeSig = await signEnvelope({ did: "did:workload:bank-c-proxy", revoke_kid: proxyC.kid, timestamp: staleRevokeTs }, proxyC, "proxy");
    await request(app).post("/revoke-key").send({ kid: proxyC.kid, endorsement: staleRevokeSig, timestamp: staleRevokeTs }).expect(400);
  });

  it("blocks out-of-order ACCEPTANCE/EXECUTION, invalid settlement_status, and rolls back registry without leaking DB errors", async () => {
    const dir = mkdtempSync(join(tmpdir(), "witness-r1-"));
    const { app } = await buildServer({
      dbPath: join(dir, "w.db"),
      keystorePath: join(dir, "w.json"),
      keystoreKek: "e".repeat(64),
      trustedExternalExecutorDids: ["did:bank:external-clearing"],
    });
    const proxyA = await generateKeyPair("did:workload:bank-a-proxy#key-1");
    const proxyB = await generateKeyPair("did:workload:bank-b-proxy#key-1");
    const proxyUnsaved = await generateKeyPair("did:workload:bank-z-proxy#key-1");
    await request(app).post("/register-key").send({ kid: proxyA.kid, publicKeyHex: Buffer.from(proxyA.publicKey).toString("hex"), role: "proxy" }).expect(200);
    await request(app).post("/register-key").send({ kid: proxyB.kid, publicKeyHex: Buffer.from(proxyB.publicKey).toString("hex"), role: "proxy" }).expect(200);

    // Out-of-order ACCEPTANCE and EXECUTION (no INTENT stored for trace_id) return 400
    const payment = { recipient: "Acme Corp", account: "ACC-A-001", amount_usd: 100, currency: "USD" };
    const { envelope: unseenIntent } = await buildIntentEnvelope({
      initiatorDid: "did:workload:bank-a-agent", vcRef: "vc:1", targetDid: "did:workload:bank-b-proxy",
      mcpDeploymentId: "did:workload:bank-b-proxy", toolName: "execute_payment",
      toolSchemaHash: "h", mcpSessionId: "s", args: payment, proxyKey: proxyA, payment,
    });
    const orphanAccept = await buildAcceptanceReceipt({ intentEnvelope: unseenIntent, policyEvalInput: { decision: "ACCEPTED" }, proxyKey: proxyB });
    await request(app).post("/evidence").send({ envelope: orphanAccept }).expect(400);
    const orphanExecA = await buildExecutionEnvelope({ intentEnvelope: unseenIntent, acceptanceReceipt: orphanAccept, status: "COMPLETED", outputData: { ok: true }, proxyKey: proxyA, payment });
    const orphanExecSigB = await signEnvelope(orphanExecA as unknown as Record<string, unknown>, proxyB, "proxy");
    await request(app).post("/evidence").send({ envelope: { ...orphanExecA, signatures: [...orphanExecA.signatures, orphanExecSigB] } }).expect(400);

    // Invalid settlement_status on ExternalConfirmationEnvelope returns 400
    await request(app).post("/evidence").send({
      envelope: {
        envelope_type: "ExternalConfirmationEnvelope",
        trace_id: unseenIntent.trace_id,
        executor_did: "did:bank:external-clearing",
        settlement_status: "PENDING",
        settled: payment,
        signatures: [],
      },
    }).expect(400);

    // saveKeyEpochs failure on /register-key returns generic 500 and reloads in-memory registry from disk
    const saveSpy = vi.spyOn(db, "saveKeyEpochs").mockImplementationOnce(() => {
      throw new Error("SQLITE_FULL: database or disk is full");
    });
    const regFail = await request(app)
      .post("/register-key")
      .send({ kid: proxyUnsaved.kid, publicKeyHex: Buffer.from(proxyUnsaved.publicKey).toString("hex"), role: "proxy" })
      .expect(500);
    expect(regFail.body).toEqual({ error: "Internal server error" });
    saveSpy.mockRestore();
    const unsavedHistory = await request(app).get(`/key-history/${encodeURIComponent(proxyUnsaved.kid)}`).expect(200);
    expect(unsavedHistory.body).toEqual([]);

    // saveKeyEpochs failure on /revoke-key returns generic 500 and leaves epoch open in memory
    const revokeTs = new Date().toISOString();
    const revokeEndorsement = await signEnvelope({ did: "did:workload:bank-a-proxy", revoke_kid: proxyA.kid, timestamp: revokeTs }, proxyA, "proxy");
    const saveSpy2 = vi.spyOn(db, "saveKeyEpochs").mockImplementationOnce(() => {
      throw new Error("SQLITE_IOERR: disk I/O error");
    });
    const revFail = await request(app)
      .post("/revoke-key")
      .send({ kid: proxyA.kid, endorsement: revokeEndorsement, timestamp: revokeTs })
      .expect(500);
    expect(revFail.body).toEqual({ error: "Internal server error" });
    saveSpy2.mockRestore();
    const aHistory = await request(app).get(`/key-history/${encodeURIComponent(proxyA.kid)}`).expect(200);
    expect(aHistory.body[0].validUntil).toBeNull();

    // Unexpected DB error on /evidence returns generic 500 without leaking raw SQLite message
    const appendSpy = vi.spyOn(db, "appendEvidence").mockImplementationOnce(() => {
      throw new Error("SQLITE_CORRUPT: database disk image is malformed");
    });
    const evFail = await request(app).post("/evidence").send({ envelope: unseenIntent }).expect(500);
    expect(evFail.body).toEqual({ error: "Internal server error" });
    appendSpy.mockRestore();
  });
});
