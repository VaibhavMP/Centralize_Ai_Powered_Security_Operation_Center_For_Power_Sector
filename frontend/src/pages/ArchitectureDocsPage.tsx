import React from "react";
import { ArrowRight, CheckCircle2, Info, Lock, ShieldCheck } from "lucide-react";

export const ArchitectureDocsPage: React.FC = () => {
  const zones = [
    {
      title: "1. OT Substation Zone",
      sub: "IEDs, RTUs, Merging Units (IEC-104 / IEC 61850-PTP)",
      status: "Simulated via Offline Captures",
    },
    {
      title: "2. Controlled Transfer Boundary",
      sub: "One-Way Log Export / Air-Gapped Staging (CEA 2021 Sec 5)",
      status: "Conceptual & File-Upload Enforced",
    },
    {
      title: "3. FastAPI SOC Ingestion",
      sub: "Schema Validation, 100-row Batch Guard, 15MB Cap",
      status: "Implemented & Tested",
    },
    {
      title: "4. Dual ML + LLM Triage",
      sub: "Isolation Forest (72f) + Random Forest (15f) + Grounded AI Modal",
      status: "Implemented & Verified",
    },
    {
      title: "5. SQLite & Operator Console",
      sub: "soc.db Persistence + Incident Investigation + CSV Reports",
      status: "Implemented & Preserved",
    },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 22 }}>
      <div className="nf-panel-crimson" style={{ padding: 24 }}>
        <h1 className="font-cinema" style={{ margin: 0, fontSize: "2rem" }}>
          OT-TO-SOC ARCHITECTURE, CEA 2021 COMPLIANCE &amp; HONEST SCOPE
        </h1>
        <p style={{ margin: "6px 0 0", color: "var(--nf-text-muted)", fontSize: "0.9rem" }}>
          Defensible engineering overview for academic viva: clearly separates verified code behavior from simulated grid components.
        </p>
      </div>

      {/* Pipeline Visual */}
      <div className="nf-panel" style={{ padding: 24 }}>
        <h3 className="font-cinema" style={{ margin: "0 0 16px", fontSize: "1.35rem" }}>
          CONTROLLED OT-TO-SOC DATA FLOW PIPELINE
        </h3>
        <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10 }}>
          {zones.map((z, idx) => (
            <React.Fragment key={z.title}>
              <div
                style={{
                  flex: "1 1 190px",
                  padding: 14,
                  borderRadius: 12,
                  background: "rgba(229,9,20,0.09)",
                  border: "1px solid rgba(229,9,20,0.32)",
                }}
              >
                <div style={{ fontWeight: 700, fontSize: "0.86rem" }}>{z.title}</div>
                <div style={{ fontSize: "0.78rem", color: "var(--nf-text-muted)", marginTop: 4 }}>
                  {z.sub}
                </div>
                <div className="font-mono-code" style={{ fontSize: "0.7rem", color: "#7dd3fc", marginTop: 8 }}>
                  {z.status}
                </div>
              </div>
              {idx < zones.length - 1 && <ArrowRight size={18} color="#e50914" />}
            </React.Fragment>
          ))}
        </div>
      </div>

      {/* Compliance & ML Honesty */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))", gap: 16 }}>
        <div className="nf-panel" style={{ padding: 20 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
            <ShieldCheck size={18} color="#e50914" />
            <h3 className="font-cinema" style={{ margin: 0, fontSize: "1.3rem" }}>
              CEA 2021 &amp; UN SDG ALIGNMENT
            </h3>
          </div>
          <ul style={{ margin: 0, paddingLeft: 18, display: "flex", flexDirection: "column", gap: 9, fontSize: "0.86rem", lineHeight: 1.55 }}>
            <li>
              <strong>CEA Cyber Security Guidelines (2021):</strong> Supports centralised log correlation, OT/IT boundary isolation, time-synchronisation integrity monitoring (PTP), and incident evidence retention.
            </li>
            <li>
              <strong>SDG 9 (Industry, Innovation &amp; Infrastructure):</strong> Enhances resilience of critical energy transmission and substation telemetry systems.
            </li>
            <li>
              <strong>SDG 16 (Peace, Justice &amp; Strong Institutions):</strong> Promotes transparent, auditable, accountable cyber-incident governance.
            </li>
          </ul>
        </div>

        <div className="nf-panel" style={{ padding: 20 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
            <Info size={18} color="#fbbf24" />
            <h3 className="font-cinema" style={{ margin: 0, fontSize: "1.3rem" }}>
              CRITICAL ML AUDIT &amp; LIMITATIONS
            </h3>
          </div>
          <ul style={{ margin: 0, paddingLeft: 18, display: "flex", flexDirection: "column", gap: 9, fontSize: "0.86rem", lineHeight: 1.55 }}>
            <li>
              <strong>No Live SCADA / Physical Data Diode:</strong> The platform operates as a controlled offline log-import and ML/LLM triage prototype, not an inline grid IPS.
            </li>
            <li>
              <strong>Isolation Forest Score Contract:</strong> IEC-104 outputs <code className="font-mono-code">-1</code> (Anomaly) / <code className="font-mono-code">+1</code> (Normal) with decision scores, never calibrated attack probabilities.
            </li>
            <li>
              <strong>Timing Feature Sensitivity (IEC 61850-PTP):</strong> Ablation studies showed <code className="font-mono-code">frame.time_relative</code> carries high split importance; removing it increases false positives, requiring multi-capture validation in future work.
            </li>
            <li>
              <strong>ROC-AUC vs Threshold 0.40:</strong> ROC-AUC evaluates ranking across all thresholds (grouping tied scores via trapezoidal integration), whereas the Confusion Matrix reflects a single operating threshold (<code className="font-mono-code">0.40</code>).
            </li>
          </ul>
        </div>
      </div>

      {/* Verified Deliverables Checklist */}
      <div className="nf-panel" style={{ padding: 20 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
          <Lock size={17} color="#34d399" />
          <h3 className="font-cinema" style={{ margin: 0, fontSize: "1.3rem" }}>
            SECURITY &amp; PRESERVATION SAFEGUARDS
          </h3>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: 12, fontSize: "0.84rem" }}>
          {[
            "SQLite soc.db preserved with soc_backup_before_changes.db snapshot",
            "100-record per-request ML batch cap & 15 MB upload size cap",
            "Dynamic class_ index lookup via model.classes_ (never assumed)",
            "Strict finite numeric & exact 72/15 column validation",
            "Zero hardcoded secrets; external LLM keys optional & never stored",
            "Grounded AI output strictly cites uploaded file indices & scores",
          ].map((item) => (
            <div key={item} style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <CheckCircle2 size={15} color="#34d399" style={{ flexShrink: 0 }} />
              <span>{item}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
