import { useState } from "react";
import { getProxyUrl } from "../utils/urls";

const PROXY_A_URL = getProxyUrl(3001, import.meta.env.VITE_PROXY_A_URL);

type Scenario = "honest" | "agent_swap" | "bank_swap" | "sent_only" | "no_confirmation";
type PolicyMode = "passive" | "enforcement";

const SCENARIOS: ReadonlyArray<{ value: Scenario; label: string }> = [
  { value: "honest", label: "Honest (Match)" },
  { value: "agent_swap", label: "Agent Swap" },
  { value: "bank_swap", label: "Bank Swap" },
  { value: "sent_only", label: "Sent Only" },
  { value: "no_confirmation", label: "No Confirm" },
];

const inputStyle: React.CSSProperties = {
  width: "100%",
  background: "#111",
  color: "#ddd",
  border: "1px solid #2a2a3a",
  borderRadius: 3,
  padding: "4px 6px",
  fontFamily: "monospace",
  fontSize: 10,
  outline: "none",
  boxSizing: "border-box",
};

const labelStyle: React.CSSProperties = {
  display: "flex",
  flexDirection: "column",
  gap: 3,
  fontSize: 9,
  color: "#666",
  textTransform: "uppercase",
  letterSpacing: 0.4,
};

export function PaymentDemoPanel({
  onPaymentComplete,
}: {
  onPaymentComplete: (traceId: string) => void;
}) {
  const [recipient, setRecipient] = useState("Acme Corp");
  const [account, setAccount] = useState("ACC-A-001");
  const [maxAmountUsd, setMaxAmountUsd] = useState("4800");
  const [currency, setCurrency] = useState("USD");
  const [ttlSeconds, setTtlSeconds] = useState("300");
  const [scenario, setScenario] = useState<Scenario>("bank_swap");
  const [mode, setMode] = useState<PolicyMode>("enforcement");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runDemo = async () => {
    setError(null);
    const trimmedRecipient = recipient.trim();
    const trimmedAccount = account.trim();
    const trimmedCurrency = currency.trim().toUpperCase();
    const amountNum = Number(maxAmountUsd);
    const ttlNum = Number(ttlSeconds);

    if (!trimmedRecipient || !trimmedAccount) {
      setError("Recipient and account are required.");
      return;
    }
    if (!Number.isFinite(amountNum) || amountNum <= 0 || amountNum > 1_000_000_000) {
      setError("Max amount must be a positive number up to 1,000,000,000.");
      return;
    }
    if (Math.abs(amountNum * 100 - Math.round(amountNum * 100)) > 1e-6) {
      setError("Max amount supports at most 2 decimal places.");
      return;
    }
    if (!Number.isFinite(ttlNum) || ttlNum <= 0 || ttlNum > 86400) {
      setError("TTL must be between 1 and 86400 seconds.");
      return;
    }

    setRunning(true);
    try {
      const resp = await fetch(`${PROXY_A_URL}/payment-demo`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mandate: {
            recipient: trimmedRecipient,
            account: trimmedAccount,
            max_amount_usd: amountNum,
            currency: trimmedCurrency || "USD",
            ttl_seconds: ttlNum,
          },
          scenario,
          mode,
        }),
      });

      const body = await resp.json().catch(() => null) as {
        trace_id?: string | null;
        error?: string;
      } | null;

      if (!resp.ok) {
        setError(body?.error ?? `Payment demo failed (HTTP ${resp.status}).`);
        return;
      }

      if (!body?.trace_id) {
        setError("Payment demo completed without returning a trace ID.");
        return;
      }

      onPaymentComplete(body.trace_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Network error contacting Bank-A proxy.");
    } finally {
      setRunning(false);
    }
  };

  return (
    <div
      style={{
        padding: "10px 12px",
        background: "#07070b",
        borderBottom: "1px solid #1a1a2a",
        display: "flex",
        flexDirection: "column",
        gap: 8,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
        <span style={{ fontSize: 9, fontWeight: "bold", letterSpacing: 1, color: "#7bb3ff" }}>
          PAYMENT MANDATE DEMO
        </span>
        <div style={{ display: "flex", gap: 4 }}>
          {(["passive", "enforcement"] as const).map((m) => {
            const active = mode === m;
            return (
              <button
                key={m}
                type="button"
                onClick={() => setMode(m)}
                style={{
                  padding: "2px 7px",
                  fontSize: 9,
                  fontFamily: "inherit",
                  textTransform: "uppercase",
                  borderRadius: 2,
                  cursor: "pointer",
                  background: active ? (m === "enforcement" ? "#1a2a3a" : "#221a08") : "transparent",
                  border: `1px solid ${active ? (m === "enforcement" ? "#7bb3ff" : "#f0a500") : "#2a2a3a"}`,
                  color: active ? (m === "enforcement" ? "#7bb3ff" : "#f0a500") : "#555",
                }}
              >
                {m}
              </button>
            );
          })}
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1.2fr 1fr 0.8fr 0.55fr 0.6fr", gap: 6 }}>
        <label style={labelStyle}>
          Recipient
          <input
            value={recipient}
            onChange={(e) => setRecipient(e.target.value)}
            style={inputStyle}
            maxLength={128}
          />
        </label>
        <label style={labelStyle}>
          Account
          <input
            value={account}
            onChange={(e) => setAccount(e.target.value)}
            style={inputStyle}
            maxLength={128}
          />
        </label>
        <label style={labelStyle}>
          Max USD
          <input
            type="number"
            min="0.01"
            step="0.01"
            value={maxAmountUsd}
            onChange={(e) => setMaxAmountUsd(e.target.value)}
            style={inputStyle}
          />
        </label>
        <label style={labelStyle}>
          Currency
          <input
            value={currency}
            onChange={(e) => setCurrency(e.target.value.toUpperCase())}
            style={inputStyle}
            maxLength={3}
          />
        </label>
        <label style={labelStyle}>
          TTL (s)
          <input
            type="number"
            min="1"
            max="86400"
            step="1"
            value={ttlSeconds}
            onChange={(e) => setTtlSeconds(e.target.value)}
            style={inputStyle}
          />
        </label>
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 5 }}>
        {SCENARIOS.map((s) => {
          const active = scenario === s.value;
          return (
            <button
              key={s.value}
              type="button"
              onClick={() => setScenario(s.value)}
              style={{
                padding: "3px 7px",
                fontSize: 9,
                fontFamily: "inherit",
                borderRadius: 3,
                cursor: "pointer",
                background: active ? "#1a1a2e" : "#0d0d12",
                border: `1px solid ${active ? "#7bb3ff" : "#222"}`,
                color: active ? "#e0e0e0" : "#666",
              }}
            >
              {s.label}
            </button>
          );
        })}

        <button
          type="button"
          onClick={runDemo}
          disabled={running}
          style={{
            marginLeft: "auto",
            padding: "4px 10px",
            background: running ? "#1b2e1b" : "#4caf50",
            border: "none",
            borderRadius: 3,
            color: running ? "#88aa88" : "#000",
            fontSize: 10,
            fontWeight: "bold",
            fontFamily: "inherit",
            cursor: running ? "default" : "pointer",
            whiteSpace: "nowrap",
          }}
        >
          {running ? "Running…" : "Run Payment Demo"}
        </button>
      </div>

      {error && (
        <div
          role="alert"
          style={{
            padding: "5px 8px",
            background: "#1a0000",
            border: "1px solid #5a2d2d",
            borderRadius: 3,
            color: "#f44336",
            fontSize: 10,
          }}
        >
          {error}
        </div>
      )}
    </div>
  );
}
