import { useState, useEffect, useCallback } from "react";
import { WITNESS_URL } from "../hooks/useSSE";

type ReconciliationStageName =
  | "MANDATE"
  | "INTENT"
  | "ACCEPTANCE"
  | "EXECUTION"
  | "EXTERNAL_SETTLEMENT";

type ReconciliationVerdict =
  | "MATCH"
  | "DIVERGENCE_DETECTED"
  | "REJECTED_BY_POLICY"
  | "UNCONFIRMED";

type SettlementStatus = "SENT" | "CREDITED" | "FAILED";

interface PaymentTerms {
  recipient: string;
  account: string;
  amount_usd: number;
  currency: string;
}

interface StageReport {
  stage: ReconciliationStageName;
  present: boolean;
  signature_valid: boolean | null;
  signer_kid: string | null;
  status: "OK" | "MISMATCH" | "REJECTED" | "UNCONFIRMED" | "MISSING";
  diffs: Array<{ field: string; expected: string | number | null; actual: string | number | null }>;
  summary: string;
}

interface ReconciliationReport {
  trace_id: string;
  mandate_hash: string | null;
  verdict: ReconciliationVerdict;
  first_divergence_stage: ReconciliationStageName | null;
  blocked_pre_execution: boolean;
  reason_code: string;
  payment_comparison: {
    mandate: { recipient: string; account: string; max_amount_usd: number; currency: string } | null;
    intent: PaymentTerms | null;
    execution: PaymentTerms | null;
    external: (PaymentTerms & { settlement_status: SettlementStatus }) | null;
  };
  stages: StageReport[];
  summary: string;
}

const STAGE_ORDER: ReconciliationStageName[] = [
  "MANDATE",
  "INTENT",
  "ACCEPTANCE",
  "EXECUTION",
  "EXTERNAL_SETTLEMENT",
];

const VERDICT_STYLE: Record<ReconciliationVerdict, { bg: string; border: string; color: string; label: string }> = {
  MATCH: { bg: "#001a00", border: "#2d6a2d", color: "#4caf50", label: "MATCH" },
  DIVERGENCE_DETECTED: { bg: "#1a0000", border: "#6a2d2d", color: "#f44336", label: "DIVERGENCE DETECTED" },
  REJECTED_BY_POLICY: { bg: "#1a1200", border: "#6a4f10", color: "#f0a500", label: "REJECTED BY POLICY" },
  UNCONFIRMED: { bg: "#1a0d00", border: "#6a3a10", color: "#ff9800", label: "UNCONFIRMED" },
};

const STAGE_COLOR: Record<StageReport["status"], string> = {
  OK: "#4caf50",
  MISMATCH: "#f44336",
  REJECTED: "#f0a500",
  UNCONFIRMED: "#ff9800",
  MISSING: "#555",
};

const toCents = (n: number) => Math.round(n * 100);

function formatAmount(n: number | undefined | null): string {
  if (typeof n !== "number" || !Number.isFinite(n)) return "—";
  return `$${n.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function findFirstDivergingCol(
  field: "recipient" | "account" | "amount_usd" | "currency",
  cmp: ReconciliationReport["payment_comparison"]
): "intent" | "execution" | "external" | null {
  const m = cmp.mandate;
  if (!m) return null;
  const cols: Array<{ key: "intent" | "execution" | "external"; data: PaymentTerms | null }> = [
    { key: "intent", data: cmp.intent },
    { key: "execution", data: cmp.execution },
    { key: "external", data: cmp.external },
  ];
  for (const col of cols) {
    if (!col.data) continue;
    if (field === "amount_usd") {
      if (toCents(col.data.amount_usd) > toCents(m.max_amount_usd)) return col.key;
      if (col.key !== "intent" && cmp.intent && toCents(col.data.amount_usd) !== toCents(cmp.intent.amount_usd)) {
        return col.key;
      }
    } else if (col.data[field] !== m[field]) {
      return col.key;
    }
  }
  return null;
}

export function ReconcilePanel({
  traceId,
  resetToken = 0,
}: {
  traceId: string | null;
  resetToken?: number;
}) {
  const [inputId, setInputId] = useState(traceId ?? "");
  const [activeId, setActiveId] = useState<string | null>(traceId);
  const [report, setReport] = useState<ReconciliationReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [notFound, setNotFound] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);

  useEffect(() => {
    setInputId("");
    setActiveId(null);
    setReport(null);
    setNotFound(false);
    setError(null);
  }, [resetToken]);

  useEffect(() => {
    if (traceId) {
      setInputId(traceId);
      setActiveId(traceId);
    }
  }, [traceId]);

  useEffect(() => {
    if (!activeId) {
      setReport(null);
      setNotFound(false);
      setError(null);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    setNotFound(false);
    setError(null);

    fetch(`${WITNESS_URL}/reconcile-report/${encodeURIComponent(activeId)}`, {
      signal: controller.signal,
    })
      .then(async (resp) => {
        if (resp.status === 404) {
          setReport(null);
          setNotFound(true);
          return;
        }
        const data = await resp.json().catch(() => null);
        if (!resp.ok) {
          setReport(null);
          setError(data?.error ?? `Witness returned HTTP ${resp.status}.`);
          return;
        }
        if (
          !data ||
          typeof data !== "object" ||
          !Array.isArray(data.stages) ||
          !data.payment_comparison ||
          !Object.prototype.hasOwnProperty.call(VERDICT_STYLE, data.verdict)
        ) {
          setReport(null);
          setError("Witness returned an unexpected report format.");
          return;
        }
        setReport(data as ReconciliationReport);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setReport(null);
        setError(err instanceof Error ? err.message : "Failed to contact witness.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });

    return () => controller.abort();
  }, [activeId, refreshTick]);

  const submitManual = useCallback(() => {
    const trimmed = inputId.trim();
    if (!trimmed) return;
    if (trimmed === activeId) {
      setRefreshTick((n) => n + 1);
    } else {
      setActiveId(trimmed);
    }
  }, [inputId, activeId]);

  const cmp = report?.payment_comparison;
  const verdictStyle = report ? VERDICT_STYLE[report.verdict] : null;
  const settlementMismatch = Boolean(cmp?.external && cmp.external.settlement_status !== "CREDITED");

  const tableRows: Array<{
    label: string;
    mandate: string;
    intent: string;
    execution: string;
    external: string;
    diffCol: "intent" | "execution" | "external" | null;
    diffColor: string;
  }> = cmp
    ? [
        {
          label: "recipient",
          mandate: cmp.mandate?.recipient ?? "—",
          intent: cmp.intent?.recipient ?? "—",
          execution: cmp.execution?.recipient ?? "—",
          external: cmp.external?.recipient ?? "—",
          diffCol: findFirstDivergingCol("recipient", cmp),
          diffColor: "#f44336",
        },
        {
          label: "account",
          mandate: cmp.mandate?.account ?? "—",
          intent: cmp.intent?.account ?? "—",
          execution: cmp.execution?.account ?? "—",
          external: cmp.external?.account ?? "—",
          diffCol: findFirstDivergingCol("account", cmp),
          diffColor: "#f44336",
        },
        {
          label: "amount_usd",
          mandate: cmp.mandate ? `<= ${formatAmount(cmp.mandate.max_amount_usd)}` : "—",
          intent: formatAmount(cmp.intent?.amount_usd),
          execution: formatAmount(cmp.execution?.amount_usd),
          external: formatAmount(cmp.external?.amount_usd),
          diffCol: findFirstDivergingCol("amount_usd", cmp),
          diffColor: "#f44336",
        },
        {
          label: "currency",
          mandate: cmp.mandate?.currency ?? "—",
          intent: cmp.intent?.currency ?? "—",
          execution: cmp.execution?.currency ?? "—",
          external: cmp.external?.currency ?? "—",
          diffCol: findFirstDivergingCol("currency", cmp),
          diffColor: "#f44336",
        },
        {
          label: "settlement_status",
          mandate: "—",
          intent: "—",
          execution: "—",
          external: cmp.external?.settlement_status ?? (report?.blocked_pre_execution ? "—" : "MISSING"),
          diffCol: settlementMismatch || (!cmp.external && !report?.blocked_pre_execution) ? "external" : null,
          diffColor: cmp.external?.settlement_status === "FAILED" ? "#f44336" : "#ff9800",
        },
      ]
    : [];

  return (
    <div style={{ padding: "8px 10px", height: "100%", display: "flex", flexDirection: "column", gap: 10, overflowY: "auto" }}>
      <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
        <input
          value={inputId}
          onChange={(e) => setInputId(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && submitManual()}
          placeholder="Enter trace ID to reconcile…"
          style={{
            flex: 1,
            background: "#111",
            color: "#ccc",
            border: "1px solid #333",
            borderRadius: 3,
            padding: "4px 8px",
            fontFamily: "monospace",
            fontSize: 10,
            outline: "none",
          }}
        />
        <button
          type="button"
          onClick={submitManual}
          disabled={!inputId.trim() || loading}
          style={{
            padding: "4px 10px",
            background: "#1a2a3a",
            border: "1px solid #7bb3ff",
            borderRadius: 3,
            color: "#7bb3ff",
            cursor: !inputId.trim() || loading ? "default" : "pointer",
            opacity: !inputId.trim() || loading ? 0.5 : 1,
            fontFamily: "inherit",
            fontSize: 10,
          }}
        >
          {loading ? "Loading…" : "Refresh"}
        </button>
      </div>

      {!activeId && !loading && (
        <div style={{ color: "#555", fontSize: 11, padding: "12px 2px" }}>
          Run a Payment Demo on the left, or paste a trace ID above to load its independent witness reconciliation report.
        </div>
      )}

      {notFound && (
        <div style={{ background: "#1a0000", border: "1px solid #3a1a1a", borderRadius: 6, padding: "10px 12px", color: "#f44336", fontSize: 11 }}>
          Trace not found on witness cloud ({activeId}).
        </div>
      )}

      {error && (
        <div role="alert" style={{ background: "#1a0000", border: "1px solid #5a2d2d", borderRadius: 6, padding: "10px 12px", color: "#f44336", fontSize: 11 }}>
          Witness request failed: {error}
        </div>
      )}

      {report && verdictStyle && (
        <>
          <div
            style={{
              background: verdictStyle.bg,
              border: `1px solid ${verdictStyle.border}`,
              borderRadius: 6,
              padding: "10px 12px",
              display: "flex",
              flexDirection: "column",
              gap: 5,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <span
                style={{
                  background: verdictStyle.color,
                  color: "#000",
                  padding: "2px 7px",
                  borderRadius: 3,
                  fontSize: 10,
                  fontWeight: "bold",
                  letterSpacing: 0.6,
                }}
              >
                {verdictStyle.label}
              </span>
              <span style={{ color: "#aaa", fontSize: 10, fontFamily: "monospace" }}>
                {report.reason_code}
              </span>
            </div>

            {report.verdict === "DIVERGENCE_DETECTED" && (
              <div style={{ color: "#ff8a80", fontSize: 11, fontWeight: "bold" }}>
                First divergence: {report.first_divergence_stage ?? "UNKNOWN"}
              </div>
            )}

            {report.verdict === "REJECTED_BY_POLICY" && (
              <div style={{ color: "#ffd54f", fontSize: 11, fontWeight: "bold" }}>
                Blocked pre-execution
                {report.first_divergence_stage ? ` · First divergence: ${report.first_divergence_stage}` : ""}
              </div>
            )}

            {report.verdict === "UNCONFIRMED" && (
              <div style={{ color: "#ffb74d", fontSize: 11, fontWeight: "bold" }}>
                Result unknown / unconfirmed ({report.reason_code})
              </div>
            )}

            <div style={{ color: "#ccc", fontSize: 10, lineHeight: 1.4 }}>{report.summary}</div>
            <div style={{ color: "#555", fontSize: 9, fontFamily: "monospace", wordBreak: "break-all" }}>
              trace: {report.trace_id}
            </div>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
            <div style={{ fontSize: 9, color: "#666", textTransform: "uppercase", letterSpacing: 1 }}>
              5-Stage Verification Strip
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", alignItems: "stretch", gap: 4 }}>
              {STAGE_ORDER.map((stageName, idx) => {
                const st = report.stages.find((s) => s.stage === stageName);
                const status = st?.status ?? "MISSING";
                const color = STAGE_COLOR[status];
                const sigLabel =
                  st?.signature_valid === true
                    ? "Ed25519 ✓"
                    : st?.signature_valid === false
                    ? "Ed25519 ✗"
                    : "Ed25519 —";
                return (
                  <div key={stageName} style={{ display: "flex", alignItems: "center", gap: 4, flex: "1 1 110px", minWidth: 100 }}>
                    {idx > 0 && <span style={{ color: "#333", fontSize: 11 }}>→</span>}
                    <div
                      title={st?.summary ?? "Missing stage"}
                      style={{
                        flex: 1,
                        background: "#0b0b0f",
                        border: `1px solid ${color}55`,
                        borderTop: `2px solid ${color}`,
                        borderRadius: 4,
                        padding: "6px 7px",
                        display: "flex",
                        flexDirection: "column",
                        gap: 3,
                        minWidth: 0,
                      }}
                    >
                      <div style={{ fontSize: 9, color: "#ddd", fontWeight: "bold", wordBreak: "break-word" }}>
                        {stageName === "EXTERNAL_SETTLEMENT" ? "EXT. SETTLEMENT" : stageName}
                      </div>
                      <div style={{ fontSize: 9, color, fontWeight: "bold" }}>{status}</div>
                      <div
                        style={{
                          fontSize: 8,
                          color: st?.signature_valid === false ? "#f44336" : "#888",
                        }}
                      >
                        {sigLabel}
                      </div>
                      <div
                        title={st?.signer_kid ?? ""}
                        style={{
                          fontSize: 8,
                          color: "#555",
                          fontFamily: "monospace",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {st?.signer_kid ?? "—"}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
            <div style={{ fontSize: 9, color: "#666", textTransform: "uppercase", letterSpacing: 1 }}>
              Payment Details Comparison
            </div>
            <div style={{ overflowX: "auto", border: "1px solid #222", borderRadius: 4 }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 10, fontFamily: "monospace" }}>
                <thead>
                  <tr style={{ background: "#0e0e14", color: "#7bb3ff", textAlign: "left" }}>
                    <th style={{ padding: "5px 7px", borderBottom: "1px solid #222" }}>Field</th>
                    <th style={{ padding: "5px 7px", borderBottom: "1px solid #222" }}>Mandate</th>
                    <th style={{ padding: "5px 7px", borderBottom: "1px solid #222" }}>Intent</th>
                    <th style={{ padding: "5px 7px", borderBottom: "1px solid #222" }}>Execution</th>
                    <th style={{ padding: "5px 7px", borderBottom: "1px solid #222" }}>External Bank</th>
                  </tr>
                </thead>
                <tbody>
                  {tableRows.map((row) => {
                    const cellStyle = (col: "intent" | "execution" | "external"): React.CSSProperties => {
                      const highlighted = row.diffCol === col;
                      return {
                        padding: "5px 7px",
                        borderBottom: "1px solid #18181f",
                        background: highlighted ? `${row.diffColor}22` : "transparent",
                        color: highlighted ? row.diffColor : "#ccc",
                        fontWeight: highlighted ? "bold" : "normal",
                        borderLeft: highlighted ? `2px solid ${row.diffColor}` : undefined,
                      };
                    };
                    return (
                      <tr key={row.label}>
                        <td style={{ padding: "5px 7px", borderBottom: "1px solid #18181f", color: "#777" }}>
                          {row.label}
                        </td>
                        <td style={{ padding: "5px 7px", borderBottom: "1px solid #18181f", color: "#aaa" }}>
                          {row.mandate}
                        </td>
                        <td style={cellStyle("intent")}>{row.intent}</td>
                        <td style={cellStyle("execution")}>{row.execution}</td>
                        <td style={cellStyle("external")}>{row.external}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
