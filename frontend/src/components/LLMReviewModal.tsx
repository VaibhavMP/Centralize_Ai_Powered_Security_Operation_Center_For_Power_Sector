import React, { useState } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  PlusCircle,
  Send,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { askLLMFollowUp, createIncidentFromDetection } from "../services/api";
import type { LLMReviewResponse } from "../types/soc";

interface LLMReviewModalProps {
  open: boolean;
  onClose: () => void;
  reviewData: LLMReviewResponse | null;
  provider?: string;
  apiKey?: string;
  onIncidentLogged?: () => void;
}

interface ChatTurn {
  role: "user" | "assistant";
  text: string;
  mode?: string;
}

export const LLMReviewModal: React.FC<LLMReviewModalProps> = ({
  open,
  onClose,
  reviewData,
  provider = "auto",
  apiKey = "",
  onIncidentLogged,
}) => {
  const [question, setQuestion] = useState("");
  const [chatHistory, setChatHistory] = useState<ChatTurn[]>([]);
  const [asking, setAsking] = useState(false);
  const [loggingIdx, setLoggingIdx] = useState<number | null>(null);
  const [loggedMsg, setLoggedMsg] = useState<string | null>(null);

  if (!open || !reviewData) return null;

  const { evidence_summary: ev, llm_review: rev, file_name, review_id } = reviewData;

  const riskBadgeClass =
    rev.risk_level === "CRITICAL"
      ? "badge-critical"
      : rev.risk_level === "HIGH"
      ? "badge-high"
      : rev.risk_level === "MEDIUM"
      ? "badge-medium"
      : "badge-ok";

  const handleAsk = async (qText?: string) => {
    const q = (qText ?? question).trim();
    if (!q || asking) return;
    setAsking(true);
    setChatHistory((prev) => [...prev, { role: "user", text: q }]);
    if (!qText) setQuestion("");
    try {
      const res = await askLLMFollowUp({
        reviewId: review_id,
        question: q,
        provider,
        apiKey,
      });
      setChatHistory((prev) => [
        ...prev,
        { role: "assistant", text: res.answer, mode: res.analysis_mode },
      ]);
    } catch (err) {
      setChatHistory((prev) => [
        ...prev,
        {
          role: "assistant",
          text: `Error querying AI Analyst: ${err instanceof Error ? err.message : "Unknown error"}`,
        },
      ]);
    } finally {
      setAsking(false);
    }
  };

  const handleLogIncident = async (sample: Record<string, unknown>, idx: number) => {
    setLoggingIdx(idx);
    setLoggedMsg(null);
    try {
      const is61850 = ev.detected_protocol.includes("61850");
      const scoreVal = is61850
        ? Number(sample.attack_probability ?? 0.5)
        : Number(sample.anomaly_score ?? -0.1);
      const created = await createIncidentFromDetection({
        protocol: is61850 ? "IEC61850-PTP" : "IEC-104",
        attack_type: String(sample.verdict ?? "flagged_dataset_record").toLowerCase().replace(/\s+/g, "_"),
        substation_zone: "OT-Controlled-Import-Review",
        model_used: ev.model_used,
        confidence_or_score: scoreVal,
        score_type: is61850 ? "attack_probability" : "anomaly_score",
        source_dataset: file_name,
        source_record_index: Number(sample.record_index ?? 0),
        evidence: sample,
      });
      setLoggedMsg(`Logged ${created.incident_code} to SQLite SOC database.`);
      onIncidentLogged?.();
    } catch (err) {
      setLoggedMsg(
        `Failed to log incident: ${err instanceof Error ? err.message : "Error"}`
      );
    } finally {
      setLoggingIdx(null);
    }
  };

  return (
    <div
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 90,
        background: "rgba(4, 2, 3, 0.82)",
        backdropFilter: "blur(10px)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: 18,
      }}
      onClick={onClose}
    >
      <div
        className="nf-panel-crimson modal-animate"
        onClick={(e) => e.stopPropagation()}
        style={{
          width: "100%",
          maxWidth: 1120,
          maxHeight: "90vh",
          display: "flex",
          flexDirection: "column",
          overflow: "hidden",
          borderColor: "rgba(229, 9, 20, 0.55)",
        }}
      >
        {/* Cinematic Modal Header */}
        <div
          style={{
            padding: "18px 24px",
            borderBottom: "1px solid rgba(229, 9, 20, 0.3)",
            background:
              "linear-gradient(90deg, rgba(229,9,20,0.22) 0%, rgba(25,8,12,0.9) 65%)",
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div
              style={{
                width: 40,
                height: 40,
                borderRadius: 10,
                background: "linear-gradient(135deg, #e50914, #8c060d)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                boxShadow: "0 0 20px rgba(229,9,20,0.5)",
              }}
            >
              <Sparkles size={20} color="#fff" />
            </div>
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                <span className="font-cinema" style={{ fontSize: "1.45rem" }}>
                  AI SECURITY REVIEW MODAL
                </span>
                <span className={`badge ${riskBadgeClass}`}>{rev.risk_level} RISK</span>
                <span className="badge badge-proto">{ev.detected_protocol}</span>
                <span
                  className="font-mono-code"
                  style={{
                    fontSize: "0.7rem",
                    padding: "3px 8px",
                    borderRadius: 6,
                    background: "rgba(255,255,255,0.08)",
                    color: "#e2d8dc",
                  }}
                >
                  MODE: {rev.analysis_mode}
                </span>
              </div>
              <div style={{ fontSize: "0.8rem", color: "var(--nf-text-muted)", marginTop: 2 }}>
                File: <strong style={{ color: "#fff" }}>{file_name}</strong> • Analyzed{" "}
                {ev.rows_analyzed.toLocaleString()} / {ev.total_rows_uploaded.toLocaleString()} rows •{" "}
                <span style={{ color: "#ff7a82", fontWeight: 700 }}>
                  {ev.flagged_records.toLocaleString()} flagged ({ev.flagged_rate_pct}%)
                </span>
              </div>
            </div>
          </div>

          <button className="nf-btn-ghost" onClick={onClose} aria-label="Close modal">
            <X size={16} /> Close
          </button>
        </div>

        {/* Body */}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(360px, 1fr))",
            gap: 0,
            overflowY: "auto",
            flex: 1,
          }}
        >
          {/* Left Column: Grounded Assessment & Evidence */}
          <div
            style={{
              padding: 24,
              borderRight: "1px solid rgba(255,255,255,0.07)",
              display: "flex",
              flexDirection: "column",
              gap: 18,
            }}
          >
            <div
              style={{
                padding: 16,
                borderRadius: 12,
                background: "rgba(229, 9, 20, 0.1)",
                border: "1px solid rgba(229, 9, 20, 0.32)",
              }}
            >
              <div
                style={{
                  fontSize: "0.74rem",
                  textTransform: "uppercase",
                  letterSpacing: "0.08em",
                  color: "#ff8c93",
                  fontWeight: 700,
                  marginBottom: 6,
                }}
              >
                Executive Threat Assessment (Grounded in Uploaded Data)
              </div>
              <p style={{ margin: 0, lineHeight: 1.55, fontSize: "0.92rem" }}>
                {rev.executive_summary}
              </p>
            </div>

            {ev.validation_errors.length > 0 && (
              <div
                style={{
                  padding: 12,
                  borderRadius: 10,
                  background: "rgba(245, 158, 11, 0.14)",
                  border: "1px solid rgba(245, 158, 11, 0.4)",
                  fontSize: "0.84rem",
                  color: "#fde68a",
                }}
              >
                <AlertTriangle size={15} style={{ verticalAlign: "middle", marginRight: 6 }} />
                {ev.validation_errors.join(" | ")}
              </div>
            )}

            <div>
              <h4 style={{ margin: "0 0 10px", fontSize: "0.86rem", textTransform: "uppercase", color: "var(--nf-text-muted)" }}>
                ML Evidence & Telemetry Findings
              </h4>
              <ul style={{ margin: 0, paddingLeft: 18, display: "flex", flexDirection: "column", gap: 8, fontSize: "0.86rem", lineHeight: 1.5 }}>
                {rev.findings.map((f, i) => (
                  <li key={i}>{f}</li>
                ))}
              </ul>
            </div>

            {ev.ground_truth_summary && (
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(4, 1fr)",
                  gap: 8,
                  padding: 12,
                  borderRadius: 10,
                  background: "rgba(255,255,255,0.04)",
                  border: "1px solid rgba(255,255,255,0.08)",
                  textAlign: "center",
                }}
              >
                <div>
                  <div className="font-mono-code" style={{ color: "#34d399", fontWeight: 700 }}>
                    {ev.ground_truth_summary.tn}
                  </div>
                  <div style={{ fontSize: "0.7rem", color: "var(--nf-text-muted)" }}>TN</div>
                </div>
                <div>
                  <div className="font-mono-code" style={{ color: "#ff7a82", fontWeight: 700 }}>
                    {ev.ground_truth_summary.fp}
                  </div>
                  <div style={{ fontSize: "0.7rem", color: "var(--nf-text-muted)" }}>FP</div>
                </div>
                <div>
                  <div className="font-mono-code" style={{ color: "#fbbf24", fontWeight: 700 }}>
                    {ev.ground_truth_summary.fn}
                  </div>
                  <div style={{ fontSize: "0.7rem", color: "var(--nf-text-muted)" }}>FN</div>
                </div>
                <div>
                  <div className="font-mono-code" style={{ color: "#34d399", fontWeight: 700 }}>
                    {ev.ground_truth_summary.tp}
                  </div>
                  <div style={{ fontSize: "0.7rem", color: "var(--nf-text-muted)" }}>TP</div>
                </div>
              </div>
            )}

            <div>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                <h4 style={{ margin: 0, fontSize: "0.86rem", textTransform: "uppercase", color: "var(--nf-text-muted)" }}>
                  Top Flagged Records ({ev.flagged_samples.length})
                </h4>
                {loggedMsg && (
                  <span style={{ fontSize: "0.76rem", color: "#34d399" }}>
                    <CheckCircle2 size={13} style={{ verticalAlign: "middle", marginRight: 4 }} />
                    {loggedMsg}
                  </span>
                )}
              </div>

              {ev.flagged_samples.length === 0 ? (
                <div style={{ fontSize: "0.85rem", color: "var(--nf-text-muted)" }}>
                  No flagged samples in analyzed slice.
                </div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  {ev.flagged_samples.slice(0, 5).map((sample, idx) => (
                    <div
                      key={idx}
                      style={{
                        padding: "10px 12px",
                        borderRadius: 9,
                        background: "rgba(0,0,0,0.38)",
                        border: "1px solid rgba(255,255,255,0.08)",
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: 10,
                      }}
                    >
                      <div style={{ fontSize: "0.8rem" }}>
                        <span className="font-mono-code" style={{ color: "#ff8c93", fontWeight: 700 }}>
                          Row #{String(sample.record_index)}
                        </span>{" "}
                        • <strong>{String(sample.verdict)}</strong>
                        <div className="font-mono-code" style={{ fontSize: "0.72rem", color: "var(--nf-text-muted)", marginTop: 3 }}>
                          {Object.entries(sample)
                            .filter(([k]) => k !== "record_index" && k !== "verdict")
                            .slice(0, 3)
                            .map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
                            .join(" | ")}
                        </div>
                      </div>
                      <button
                        className="nf-btn-ghost"
                        style={{ padding: "5px 10px", fontSize: "0.74rem", flexShrink: 0 }}
                        disabled={loggingIdx === idx}
                        onClick={() => handleLogIncident(sample, idx)}
                      >
                        <PlusCircle size={13} />
                        {loggingIdx === idx ? "Logging..." : "Log Incident"}
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div>
              <h4 style={{ margin: "0 0 8px", fontSize: "0.86rem", textTransform: "uppercase", color: "var(--nf-text-muted)" }}>
                Recommended Defensive Playbook
              </h4>
              <ol style={{ margin: 0, paddingLeft: 18, display: "flex", flexDirection: "column", gap: 6, fontSize: "0.85rem", lineHeight: 1.5 }}>
                {rev.recommended_actions.map((act, i) => (
                  <li key={i}>{act}</li>
                ))}
              </ol>
              <div style={{ marginTop: 10, fontSize: "0.78rem", color: "#7dd3fc", display: "flex", alignItems: "center", gap: 6 }}>
                <ShieldCheck size={14} />
                {rev.cea_compliance}
              </div>
            </div>
          </div>

          {/* Right Column: Interactive Follow-Up LLM Analyst */}
          <div style={{ padding: 24, display: "flex", flexDirection: "column", gap: 14, background: "rgba(8, 4, 6, 0.55)" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Bot size={18} color="#e50914" />
              <span style={{ fontWeight: 700, fontSize: "0.95rem" }}>
                Ask AI Security Analyst About This Dataset
              </span>
            </div>
            <p style={{ margin: 0, fontSize: "0.8rem", color: "var(--nf-text-muted)" }}>
              All answers are strictly grounded in the computed ML scores, row indices, and statistics from{" "}
              <code className="font-mono-code">{file_name}</code>.
            </p>

            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
              {[
                "Which records scored highest?",
                "What actions under CEA 2021?",
                "Check false positives & threshold",
              ].map((chip) => (
                <button
                  key={chip}
                  className="nf-btn-ghost"
                  style={{ padding: "5px 10px", fontSize: "0.75rem" }}
                  onClick={() => handleAsk(chip)}
                >
                  {chip}
                </button>
              ))}
            </div>

            <div
              style={{
                flex: 1,
                minHeight: 240,
                maxHeight: 390,
                overflowY: "auto",
                padding: 14,
                borderRadius: 12,
                background: "rgba(0,0,0,0.42)",
                border: "1px solid rgba(255,255,255,0.08)",
                display: "flex",
                flexDirection: "column",
                gap: 12,
              }}
            >
              <div
                style={{
                  padding: 12,
                  borderRadius: 10,
                  background: "rgba(229,9,20,0.12)",
                  border: "1px solid rgba(229,9,20,0.28)",
                  fontSize: "0.84rem",
                  whiteSpace: "pre-wrap",
                  lineHeight: 1.5,
                }}
              >
                {rev.full_markdown}
              </div>

              {chatHistory.map((turn, idx) => (
                <div
                  key={idx}
                  style={{
                    alignSelf: turn.role === "user" ? "flex-end" : "flex-start",
                    maxWidth: "90%",
                    padding: "10px 13px",
                    borderRadius: 10,
                    background:
                      turn.role === "user"
                        ? "linear-gradient(135deg, #e50914, #a0060e)"
                        : "rgba(255,255,255,0.06)",
                    border:
                      turn.role === "user"
                        ? "none"
                        : "1px solid rgba(255,255,255,0.1)",
                    fontSize: "0.84rem",
                    whiteSpace: "pre-wrap",
                    lineHeight: 1.5,
                  }}
                >
                  {turn.text}
                </div>
              ))}
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                void handleAsk();
              }}
              style={{ display: "flex", gap: 8 }}
            >
              <input
                className="nf-input"
                placeholder="Ask a follow-up question about flagged rows, scores, or mitigation..."
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
              />
              <button className="nf-btn-primary" type="submit" disabled={asking || !question.trim()}>
                <Send size={15} />
                {asking ? "..." : "Ask"}
              </button>
            </form>
          </div>
        </div>
      </div>
    </div>
  );
};
