import React, { useState } from "react";
import { Bot, Shield, X } from "lucide-react";
import { explainIncidentWithAI, updateIncidentStatus } from "../services/api";
import type { IncidentRecord } from "../types/soc";

interface IncidentDetailDrawerProps {
  incident: IncidentRecord | null;
  onClose: () => void;
  onUpdated: (updated: IncidentRecord) => void;
}

export const IncidentDetailDrawer: React.FC<IncidentDetailDrawerProps> = ({
  incident,
  onClose,
  onUpdated,
}) => {
  const [updating, setUpdating] = useState(false);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiBriefing, setAiBriefing] = useState<string | null>(null);

  if (!incident) return null;

  const handleStatusChange = async (newStatus: string) => {
    setUpdating(true);
    try {
      const updated = await updateIncidentStatus(incident.id, newStatus);
      onUpdated(updated);
    } finally {
      setUpdating(false);
    }
  };

  const handleAiExplain = async () => {
    setAiLoading(true);
    try {
      const res = await explainIncidentWithAI(incident.id);
      setAiBriefing(res.explanation_markdown);
    } finally {
      setAiLoading(false);
    }
  };

  return (
    <div
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 80,
        background: "rgba(4, 2, 3, 0.72)",
        backdropFilter: "blur(6px)",
        display: "flex",
        justifyContent: "flex-end",
      }}
      onClick={onClose}
    >
      <div
        className="nf-panel-crimson"
        onClick={(e) => e.stopPropagation()}
        style={{
          width: "100%",
          maxWidth: 560,
          height: "100%",
          borderRadius: 0,
          overflowY: "auto",
          padding: 24,
          display: "flex",
          flexDirection: "column",
          gap: 18,
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <div className="font-cinema" style={{ fontSize: "1.55rem" }}>
              {incident.incident_code}
            </div>
            <div style={{ fontSize: "0.8rem", color: "var(--nf-text-muted)" }}>
              {incident.protocol} • {incident.attack_type}
            </div>
          </div>
          <button className="nf-btn-ghost" onClick={onClose}>
            <X size={16} /> Close
          </button>
        </div>

        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
          <span className={`badge ${incident.priority === "Critical" ? "badge-critical" : "badge-high"}`}>
            Priority: {incident.priority}
          </span>
          <span className="badge badge-medium">Severity: {incident.severity}</span>
          <span className="badge badge-proto">Status: {incident.status}</span>
        </div>

        <div className="nf-panel" style={{ padding: 14, fontSize: "0.86rem", lineHeight: 1.55 }}>
          <div style={{ color: "var(--nf-text-muted)", fontSize: "0.74rem", textTransform: "uppercase", marginBottom: 4 }}>
            Incident Description
          </div>
          {incident.description}
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, fontSize: "0.82rem" }}>
          <div className="nf-panel" style={{ padding: 12 }}>
            <div style={{ color: "var(--nf-text-muted)", fontSize: "0.72rem" }}>Source -&gt; Destination</div>
            <div className="font-mono-code" style={{ marginTop: 4 }}>
              {incident.source_ip} -&gt; {incident.destination_ip}
            </div>
          </div>
          <div className="nf-panel" style={{ padding: 12 }}>
            <div style={{ color: "var(--nf-text-muted)", fontSize: "0.72rem" }}>Substation Zone</div>
            <div style={{ marginTop: 4, fontWeight: 600 }}>{incident.substation_zone}</div>
          </div>
          <div className="nf-panel" style={{ padding: 12 }}>
            <div style={{ color: "var(--nf-text-muted)", fontSize: "0.72rem" }}>Detection Signal</div>
            <div className="font-mono-code" style={{ marginTop: 4, color: "#ff8c93" }}>
              {incident.score_type}: {incident.confidence_or_score}
            </div>
          </div>
          <div className="nf-panel" style={{ padding: 12 }}>
            <div style={{ color: "var(--nf-text-muted)", fontSize: "0.72rem" }}>Source Trace</div>
            <div style={{ marginTop: 4 }}>
              {incident.source_dataset ?? "Historical"} (#{incident.source_record_index ?? "N/A"})
            </div>
          </div>
        </div>

        <div className="nf-panel" style={{ padding: 14, fontSize: "0.85rem", lineHeight: 1.5 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6, color: "#7dd3fc", fontWeight: 700, marginBottom: 6 }}>
            <Shield size={15} /> Recommended Action & CEA 2021 Reference
          </div>
          <div>{incident.recommended_action}</div>
          <div style={{ marginTop: 8, fontSize: "0.78rem", color: "var(--nf-text-muted)" }}>
            {incident.cea_guideline_ref}
          </div>
        </div>

        <div>
          <div style={{ fontSize: "0.76rem", color: "var(--nf-text-muted)", marginBottom: 8, textTransform: "uppercase" }}>
            Update Workflow Status
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            {["Open", "Investigating", "Resolved"].map((st) => (
              <button
                key={st}
                className={incident.status === st ? "nf-btn-primary" : "nf-btn-ghost"}
                disabled={updating || incident.status === st}
                onClick={() => handleStatusChange(st)}
                style={{ flex: 1 }}
              >
                {st}
              </button>
            ))}
          </div>
        </div>

        <div>
          <button
            className="nf-btn-primary"
            style={{ width: "100%" }}
            onClick={handleAiExplain}
            disabled={aiLoading}
          >
            <Bot size={16} />
            {aiLoading ? "Generating Grounded Briefing..." : "Generate AI Analyst Explanation"}
          </button>

          {aiBriefing && (
            <div
              style={{
                marginTop: 12,
                padding: 14,
                borderRadius: 10,
                background: "rgba(229,9,20,0.1)",
                border: "1px solid rgba(229,9,20,0.35)",
                fontSize: "0.84rem",
                whiteSpace: "pre-wrap",
                lineHeight: 1.55,
              }}
            >
              {aiBriefing}
            </div>
          )}
        </div>

        <div>
          <div style={{ fontSize: "0.74rem", color: "var(--nf-text-muted)", marginBottom: 6, textTransform: "uppercase" }}>
            Raw Evidence JSON
          </div>
          <pre
            className="font-mono-code"
            style={{
              margin: 0,
              padding: 12,
              borderRadius: 10,
              background: "rgba(0,0,0,0.5)",
              fontSize: "0.74rem",
              overflowX: "auto",
            }}
          >
            {JSON.stringify(incident.evidence ?? {}, null, 2)}
          </pre>
        </div>
      </div>
    </div>
  );
};
