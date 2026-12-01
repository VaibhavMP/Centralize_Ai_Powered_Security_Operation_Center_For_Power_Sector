import React, { useEffect, useState } from "react";
import {
  BrainCircuit,
  FileCode2,
  FileUp,
  History,
  KeyRound,
  Sparkles,
  UploadCloud,
} from "lucide-react";
import { LLMReviewModal } from "../components/LLMReviewModal";
import {
  fetchLLMHistory,
  fetchSampleCsvText,
  submitFileForLLMReview,
  submitTextForLLMReview,
} from "../services/api";
import type { LLMReviewResponse } from "../types/soc";

const SAMPLE_OT_SYSLOG = `2026-11-28T04:12:09Z SUBSTATION-NORTH-04 IEC104_GW ALERT: Multiple malformed ASDU fuzzy frames from 10.24.12.88 -> 192.168.104.14:2404
2026-11-28T04:12:11Z SUBSTATION-NORTH-04 PTP_SYNC WARN: Rogue Grandmaster announcement domain=2 priority1=10 spoof detected on eth2
2026-11-28T04:12:14Z SUBSTATION-NORTH-04 FIREWALL DROP: High-rate SYN flood (840 pkt/s) targeting port 2404
2026-11-28T04:12:19Z SUBSTATION-NORTH-04 HMI_AUTH INFO: Operator shift login verified (read-only)
2026-11-28T04:12:25Z SUBSTATION-NORTH-04 RTU_BAY_07 CRITICAL: Potential MITM ARP spoof attempt detected on Control VLAN 14`;

export const DatasetLLMReviewPage: React.FC = () => {
  const [inputMode, setInputMode] = useState<"file" | "paste">("file");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [pastedName, setPastedName] = useState("substation_capture.csv");
  const [pastedText, setPastedText] = useState("");
  const [protocolHint, setProtocolHint] = useState("auto");
  const [threshold, setThreshold] = useState(0.4);
  const [operatorQuestion, setOperatorQuestion] = useState(
    "Identify the highest-risk anomalies, explain protocol impact, and list CEA 2021 containment steps."
  );
  const [provider, setProvider] = useState("auto");
  const [apiKey, setApiKey] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [reviewResult, setReviewResult] = useState<LLMReviewResponse | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [history, setHistory] = useState<
    Array<{
      id: number;
      created_at: string;
      file_name: string;
      protocol: string;
      total_records: number;
      flagged_records: number;
    }>
  >([]);

  const loadHistory = async () => {
    try {
      const h = await fetchLLMHistory();
      setHistory(h);
    } catch {
      // ignore initial offline state
    }
  };

  useEffect(() => {
    void loadHistory();
  }, []);

  const handleLoadPreset = async (kind: "iec61850" | "iec104" | "syslog") => {
    setError(null);
    if (kind === "syslog") {
      setInputMode("paste");
      setPastedName("substation_ot_syslog.log");
      setPastedText(SAMPLE_OT_SYSLOG);
      setProtocolHint("auto");
      return;
    }
    try {
      const csv = await fetchSampleCsvText(kind);
      const blob = new Blob([csv], { type: "text/csv" });
      const file = new File([blob], `${kind}_sample_eval.csv`, { type: "text/csv" });
      setInputMode("file");
      setSelectedFile(file);
      setProtocolHint(kind);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load preset dataset");
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);

    try {
      let res: LLMReviewResponse;
      if (inputMode === "file") {
        if (!selectedFile) {
          throw new Error("Please select or drop a CSV, JSON, or log file first.");
        }
        res = await submitFileForLLMReview({
          file: selectedFile,
          protocolHint,
          threshold,
          operatorQuestion,
          provider,
          apiKey,
        });
      } else {
        if (!pastedText.trim()) {
          throw new Error("Please insert or paste dataset rows / log entries.");
        }
        res = await submitTextForLLMReview({
          datasetName: pastedName.trim() || "inserted_dataset.csv",
          content: pastedText,
          protocolHint,
          threshold,
          operatorQuestion,
          provider,
          apiKey,
        });
      }

      setReviewResult(res);
      setModalOpen(true);
      void loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Review failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 22 }}>
      <div className="nf-panel-crimson" style={{ padding: 26 }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 14 }}>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
              <span className="badge badge-critical">AI DATASET INGESTION STUDIO</span>
              <span className="badge badge-proto">CSV • JSON • OT SYSLOG</span>
            </div>
            <h1 className="font-cinema" style={{ margin: 0, fontSize: "2.15rem" }}>
              DATASET UPLOAD &amp; <span style={{ color: "#e50914" }}>LLM SECURITY REVIEW MODAL</span>
            </h1>
            <p style={{ margin: "6px 0 0", color: "var(--nf-text-muted)", fontSize: "0.92rem", maxWidth: 780 }}>
              Upload a telemetry file or insert dataset rows directly. The backend runs protocol validation &amp; ML inference first, then opens the interactive AI Review Modal grounded strictly in your file&apos;s evidence.
            </p>
          </div>

          <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
            <button type="button" className="nf-btn-ghost" onClick={() => handleLoadPreset("iec61850")}>
              Load IEC 61850-PTP CSV
            </button>
            <button type="button" className="nf-btn-ghost" onClick={() => handleLoadPreset("iec104")}>
              Load IEC-104 CSV
            </button>
            <button type="button" className="nf-btn-ghost" onClick={() => handleLoadPreset("syslog")}>
              Load OT Syslog Sample
            </button>
          </div>
        </div>
      </div>

      <form
        onSubmit={handleSubmit}
        className="nf-panel"
        style={{
          padding: 24,
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
          gap: 22,
        }}
      >
        {/* Left: Dataset Source (Upload or Insert) */}
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div style={{ display: "flex", gap: 8 }}>
            <button
              type="button"
              className={inputMode === "file" ? "nf-btn-primary" : "nf-btn-ghost"}
              style={{ flex: 1 }}
              onClick={() => setInputMode("file")}
            >
              <FileUp size={16} /> Upload Dataset File
            </button>
            <button
              type="button"
              className={inputMode === "paste" ? "nf-btn-primary" : "nf-btn-ghost"}
              style={{ flex: 1 }}
              onClick={() => setInputMode("paste")}
            >
              <FileCode2 size={16} /> Insert / Paste Rows
            </button>
          </div>

          {inputMode === "file" ? (
            <label
              style={{
                border: "2px dashed rgba(229, 9, 20, 0.48)",
                borderRadius: 14,
                padding: "36px 20px",
                textAlign: "center",
                background: "radial-gradient(circle at center, rgba(229,9,20,0.12), rgba(0,0,0,0.35))",
                cursor: "pointer",
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                gap: 10,
              }}
            >
              <UploadCloud size={36} color="#e50914" />
              <div style={{ fontWeight: 700, fontSize: "1rem" }}>
                {selectedFile ? selectedFile.name : "Click to choose CSV, JSON, or Log file"}
              </div>
              <div style={{ fontSize: "0.8rem", color: "var(--nf-text-muted)" }}>
                {selectedFile
                  ? `${(selectedFile.size / 1024).toFixed(1)} KB ready for ML + LLM triage`
                  : "Supports IEC-104 (72 feat), IEC 61850-PTP (15 feat), or custom OT logs (max 15 MB)"}
              </div>
              <input
                type="file"
                accept=".csv,.json,.log,.txt"
                style={{ display: "none" }}
                onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
              />
            </label>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <input
                className="nf-input"
                placeholder="Dataset / capture name (e.g. substation_logs.csv)"
                value={pastedName}
                onChange={(e) => setPastedName(e.target.value)}
              />
              <textarea
                className="nf-textarea font-mono-code"
                rows={9}
                placeholder="Paste CSV rows with headers, JSON records, or raw substation security log lines..."
                value={pastedText}
                onChange={(e) => setPastedText(e.target.value)}
                style={{ fontSize: "0.8rem", lineHeight: 1.5 }}
              />
            </div>
          )}
        </div>

        {/* Right: Review Options & LLM Configuration */}
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
            <div>
              <label style={{ display: "block", fontSize: "0.75rem", color: "var(--nf-text-muted)", marginBottom: 5, fontWeight: 700 }}>
                PROTOCOL DETECTION
              </label>
              <select
                className="nf-select"
                value={protocolHint}
                onChange={(e) => setProtocolHint(e.target.value)}
              >
                <option value="auto">Auto-Detect Schema</option>
                <option value="iec61850">IEC 61850-PTP (15 features)</option>
                <option value="iec104">IEC-104 (72 features)</option>
              </select>
            </div>

            <div>
              <label style={{ display: "block", fontSize: "0.75rem", color: "var(--nf-text-muted)", marginBottom: 5, fontWeight: 700 }}>
                PTP THRESHOLD ({threshold.toFixed(2)})
              </label>
              <input
                className="nf-input"
                type="number"
                min={0.05}
                max={0.95}
                step={0.05}
                value={threshold}
                onChange={(e) => setThreshold(parseFloat(e.target.value) || 0.4)}
              />
            </div>
          </div>

          <div>
            <label style={{ display: "block", fontSize: "0.75rem", color: "var(--nf-text-muted)", marginBottom: 5, fontWeight: 700 }}>
              OPERATOR REVIEW PROMPT / FOCUS QUESTION
            </label>
            <textarea
              className="nf-textarea"
              rows={3}
              value={operatorQuestion}
              onChange={(e) => setOperatorQuestion(e.target.value)}
            />
          </div>

          <div
            style={{
              padding: 12,
              borderRadius: 10,
              background: "rgba(255,255,255,0.03)",
              border: "1px solid rgba(255,255,255,0.08)",
              display: "flex",
              flexDirection: "column",
              gap: 8,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: "0.78rem", color: "var(--nf-text-muted)", fontWeight: 700 }}>
              <KeyRound size={14} color="#e50914" />
              OPTIONAL EXTERNAL LLM KEY (LEAVE BLANK FOR GROUNDED LOCAL ANALYST)
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "140px 1fr", gap: 8 }}>
              <select className="nf-select" value={provider} onChange={(e) => setProvider(e.target.value)}>
                <option value="auto">Auto / Local</option>
                <option value="gemini">Gemini API</option>
                <option value="openai">OpenAI API</option>
              </select>
              <input
                className="nf-input"
                type="password"
                placeholder="Optional API key (never persisted in DB)"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
              />
            </div>
          </div>

          {error && (
            <div style={{ color: "#ff8c93", fontSize: "0.85rem", fontWeight: 600 }}>
              {error}
            </div>
          )}

          <div style={{ display: "flex", gap: 10, marginTop: "auto" }}>
            <button type="submit" className="nf-btn-primary" style={{ flex: 1 }} disabled={submitting}>
              <BrainCircuit size={17} />
              {submitting ? "Analyzing Dataset & Generating Review..." : "Analyze & Open LLM Review Modal"}
            </button>
            {reviewResult && (
              <button
                type="button"
                className="nf-btn-ghost"
                onClick={() => setModalOpen(true)}
              >
                <Sparkles size={15} /> Reopen Modal
              </button>
            )}
          </div>
        </div>
      </form>

      {/* Review History */}
      <div className="nf-panel" style={{ padding: 20 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
          <History size={17} color="#e50914" />
          <h3 className="font-cinema" style={{ margin: 0, fontSize: "1.35rem" }}>
            RECENT DATASET &amp; LLM TRIAGE RUNS
          </h3>
        </div>
        <div className="table-scroll">
          <table className="soc-table">
            <thead>
              <tr>
                <th>Run ID</th>
                <th>Dataset / File</th>
                <th>Detected Protocol</th>
                <th>Analyzed Rows</th>
                <th>Flagged</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              {history.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: "center", color: "var(--nf-text-muted)", padding: 24 }}>
                    No dataset reviews recorded yet. Upload or insert a dataset above to start.
                  </td>
                </tr>
              ) : (
                history.map((h) => (
                  <tr key={h.id}>
                    <td className="font-mono-code">#{h.id}</td>
                    <td style={{ fontWeight: 600 }}>{h.file_name}</td>
                    <td>
                      <span className="badge badge-proto">{h.protocol}</span>
                    </td>
                    <td className="font-mono-code">{h.total_records}</td>
                    <td className="font-mono-code" style={{ color: h.flagged_records > 0 ? "#ff7a82" : "#34d399" }}>
                      {h.flagged_records}
                    </td>
                    <td style={{ fontSize: "0.78rem", color: "var(--nf-text-muted)" }}>
                      {new Date(h.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <LLMReviewModal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        reviewData={reviewResult}
        provider={provider}
        apiKey={apiKey}
      />
    </div>
  );
};
