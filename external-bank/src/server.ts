/**
 * External Bank — independent clearing service (:3004).
 *
 * Settles payment instructions and submits signed ExternalConfirmationEnvelope
 * records directly to the TrustAgentAI Cloud witness (`POST /evidence`).
 * Holds its own Ed25519 key registered with `role: "external_executor"`.
 */

import type { Server } from "http";
import express from "express";
import cors from "cors";
import { randomUUID } from "crypto";
import { fileURLToPath } from "url";
import {
  loadOrCreateKeyPair,
  buildExternalConfirmationEnvelope,
  validatePaymentTerms,
  type KeyPair,
  type PaymentTerms,
} from "@trustagentai/a2a-core";

const EXECUTOR_DID = "did:bank:external-clearing";
const EXECUTOR_KID = "did:bank:external-clearing#key-1";
const ALLOWED_SCENARIOS = new Set([
  "honest",
  "agent_swap",
  "bank_swap",
  "sent_only",
  "no_confirmation",
]);
const ALLOWED_METHODS = new Set(["GET", "POST", "OPTIONS"]);

export interface ExternalBankConfig {
  keystorePath: string;
  keystoreKek: string;
  witnessUrl: string;
  demoMode?: boolean;
  corsOrigin?: string;
}

/** Registers the external-bank public key with the witness (`role: "external_executor"`). */
export async function registerExecutorKey(
  witnessUrl: string,
  bankKey: KeyPair,
  retries = 25,
  retryDelayMs = 1000
): Promise<void> {
  const publicKeyHex = Buffer.from(bankKey.publicKey).toString("hex");
  for (let i = 0; i < retries; i++) {
    try {
      const res = await fetch(`${witnessUrl}/register-key`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          kid: bankKey.kid,
          publicKeyHex,
          role: "external_executor",
        }),
      });
      if (res.ok) {
        console.log(`[external-bank] registered key ${bankKey.kid} with witness`);
        return;
      }
    } catch {
      // Witness may still be starting up
    }
    if (i < retries - 1 && retryDelayMs > 0) {
      await new Promise((r) => setTimeout(r, retryDelayMs));
    }
  }
  throw new Error("[external-bank] failed to register key with witness after max retries");
}

/** Builds the Express app and loads/creates the external-bank Ed25519 key. */
export async function buildServer(
  config: ExternalBankConfig
): Promise<{ app: express.Express; bankKey: KeyPair }> {
  const bankKey = await loadOrCreateKeyPair(
    EXECUTOR_KID,
    config.keystorePath,
    config.keystoreKek
  );
  const demoMode = config.demoMode ?? process.env.DEMO_MODE === "true";
  const allowedOrigins = (
    config.corsOrigin ??
    process.env.CORS_ORIGIN ??
    "http://localhost:3000,http://127.0.0.1:3000"
  )
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const app = express();
  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    if (!ALLOWED_METHODS.has(req.method)) {
      res.status(405).json({ error: "Method not allowed" });
      return;
    }
    next();
  });
  app.use(cors({ origin: allowedOrigins, methods: ["GET", "POST", "OPTIONS"] }));
  app.use(express.json({ limit: "1mb" }));

  app.get("/health", (_req, res) => {
    res.json({
      status: "ok",
      service: "external-bank",
      did: EXECUTOR_DID,
      kid: bankKey.kid,
    });
  });

  // TODO(security): demo-only unauthenticated settlement endpoint; production requires mTLS + bank clearing rail auth
  app.post("/settle", async (req, res) => {
    try {
      const body = req.body as {
        trace_id?: unknown;
        payment?: unknown;
        scenario?: unknown;
      };
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        res.status(400).json({ error: "Invalid settlement request" });
        return;
      }

      const traceId = typeof body.trace_id === "string" ? body.trace_id.trim() : "";
      if (!traceId || traceId.length > 128) {
        res.status(400).json({ error: "trace_id must be a non-empty string (<= 128 chars)" });
        return;
      }

      const scenario = body.scenario === undefined ? "honest" : body.scenario;
      if (typeof scenario !== "string" || !ALLOWED_SCENARIOS.has(scenario)) {
        res.status(400).json({ error: "Invalid scenario" });
        return;
      }

      let payment: PaymentTerms;
      try {
        payment = validatePaymentTerms(body.payment);
      } catch {
        res.status(400).json({ error: "Invalid payment terms" });
        return;
      }

      if (scenario !== "honest" && !demoMode) {
        res.status(403).json({ error: "Non-honest scenarios require DEMO_MODE=true" });
        return;
      }

      if (scenario === "no_confirmation") {
        res.status(202).json({ ok: true, status: "no_confirmation", submitted: false });
        return;
      }

      const settled: PaymentTerms =
        scenario === "bank_swap"
          ? { ...payment, account: "ACC-DIVERTED-666" }
          : payment;
      const settlementStatus = scenario === "sent_only" ? "SENT" : "CREDITED";

      const confirmation = await buildExternalConfirmationEnvelope({
        traceId,
        executorDid: EXECUTOR_DID,
        externalRef: `CLR-${randomUUID().slice(0, 8)}`,
        settlementStatus,
        settled,
        executorKey: bankKey,
      });

      let witnessRes: Response;
      try {
        witnessRes = await fetch(`${config.witnessUrl}/evidence`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ envelope: confirmation }),
        });
      } catch (err) {
        console.error(`[external-bank] witness evidence POST failed for ${traceId}`, err);
        res.status(502).json({ error: "Failed to submit confirmation to witness" });
        return;
      }

      if (!witnessRes.ok) {
        console.error(
          `[external-bank] witness rejected evidence for ${traceId}: HTTP ${witnessRes.status}`
        );
        res.status(502).json({ error: "Witness rejected confirmation evidence" });
        return;
      }

      res.json({ ok: true, confirmation });
    } catch (err) {
      console.error("[external-bank] unexpected /settle error", err);
      res.status(500).json({ error: "Internal server error" });
    }
  });

  // Never leak Express JSON parse or unexpected middleware errors to clients.
  app.use(
    (
      err: unknown,
      _req: express.Request,
      res: express.Response,
      _next: express.NextFunction
    ) => {
      if (err instanceof SyntaxError && "body" in err) {
        res.status(400).json({ error: "Invalid JSON payload" });
        return;
      }
      console.error("[external-bank] unhandled request error", err);
      res.status(500).json({ error: "Internal server error" });
    }
  );

  return { app, bankKey };
}

export async function main(env: NodeJS.ProcessEnv = process.env): Promise<Server> {
  const port = Number(env.PORT ?? 3004);
  const keystorePath = env.KEYSTORE_PATH ?? "/data/external-bank-keystore.json";
  const keystoreKek = env.KEYSTORE_KEK;
  const witnessUrl = env.TRUSTAGENT_URL ?? "http://trust-agent-cloud:3003";

  if (!keystoreKek) {
    throw new Error("KEYSTORE_KEK env var is required to load/create the external-bank keystore");
  }

  const { app, bankKey } = await buildServer({
    keystorePath,
    keystoreKek,
    witnessUrl,
    demoMode: env.DEMO_MODE === "true",
    corsOrigin: env.CORS_ORIGIN,
  });

  await registerExecutorKey(witnessUrl, bankKey);

  return new Promise((resolve) => {
    const server = app.listen(port, () => {
      console.log(`External Bank listening on :${port} (kid=${bankKey.kid})`);
      resolve(server);
    });
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
