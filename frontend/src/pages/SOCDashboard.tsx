import React, { useEffect, useState } from "react";
import {
  Activity,
  AlertOctagon,
  BrainCircuit,
  Cpu,
  Database,
  RefreshCw,
  ShieldAlert,
} from "lucide-react";
import { DistributionBarChart } from "../components/Charts";
import { fetchIncidentSummary } from "../services/api";
import type { IncidentSummary, PageKey } from "../types/soc";

interface SOCDashboardProps {
  onNavigate: (page: PageKey) => void;
}

export const SOCDashboard: React.FC<SOCDashboardProps> = ({ onNavigate }) => {
  const [summary, setSummary] = useState<IncidentSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchIncidentSummary();
      setSummary(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load SOC summary");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const criticalAndHigh =
    (summary?.by_priority["Critical"] ?? 0) + (summary?.by_priority["High"] ?? 0);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 24 }}>
      {/* Cinematic Red Netflix Hero Banner */}
      <section
        className="nf-panel-crimson"
        style={{
          position: "relative",
          overflow: "hidden",
          padding: "36px 32px",
          background:
            "radial-gradient(circle at 82% 20%, rgba(229, 9, 20, 0.36), transparent 52%), linear-gradient(135deg, rgba(32, 6, 11, 0.96) 0%, rgba(11, 5, 7, 0.98) 100%)",
        }}
      >
        <div style={{ maxWidth: 820, position: "relative", zIndex: 2 }}>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginBottom: 12 }}>
            <span className="badge badge-critical">CEA GUIDELINES 2021 ALIGNED</span>
            <span className="badge badge-proto">IEC-104 &amp; IEC 61850-PTP</span>
            <span className="badge badge-medium">OFFLINE / CONTROLLED LOG-IMPORT PROTOTYPE</span>
          </div>

          <h1
            className="font-cinema"
            style={{
              margin: 0,
              fontSize: "clamp(2.1rem, 4vw, 3.35rem)",
              lineHeight: 1.02,
              textShadow: "0 4px 28px rgba(229, 9, 20, 0.4)",
            }}
          >
            CENTRALISED AI-POWERED <span style={{ color: "#e50914" }}>POWER SECTOR SOC</span>
          </h1>

          <p
            style={{
              margin: "12px 0 22px",
              color: "#dfd4d8",
              fontSize: "0.98rem",
              lineHeight: 1.6,
              maxWidth: 740,
            }}
          >
            Unified Operational Technology (OT) security monitoring, Isolation Forest &amp; Random
            Forest protocol threat detection, SQLite-backed incident prioritisation, and
            evidence-grounded LLM triage for critical substation infrastructure (PRJ_223 • SDG 9 &amp; 16).
          </p>

          <div style={{ display: "flex", flexWrap: "wrap", gap: 12 }}>
            <button className="nf-btn-primary" onClick={() => onNavigate("llm-review")}>
              <BrainCircuit size={17} />
              Upload Dataset &amp; Open LLM Review Modal
            </button>
            <button className="nf-btn-ghost" onClick={() => onNavigate("ml-lab")}>
              <Cpu size={17} />
              Launch ML Detection Lab
            </button>
            <button className="nf-btn-ghost" onClick={() => onNavigate("incidents")}>
              <ShieldAlert size={17} />
              Investigate Incidents ({summary?.total_incidents ?? "—"})
            </button>
          </div>
        </div>
      </section>

      {error && (
        <div
          className="nf-panel"
          style={{
            padding: 16,
            borderColor: "rgba(229,9,20,0.6)",
            color: "#ff9ca2",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
          }}
        >
          <span>Backend connection error: {error}</span>
          <button className="nf-btn-ghost" onClick={load}>
            <RefreshCw size={14} /> Retry
          </button>
        </div>
      )}

      {/* KPI Row */}
      <section
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
          gap: 16,
        }}
      >
        <div className="nf-panel nf-panel-hover" style={{ padding: 20 }}>
          <div style={{ display: "flex", justifyContent: "space-between", color: "var(--nf-text-muted)", fontSize: "0.78rem", textTransform: "uppercase", fontWeight: 700 }}>
            <span>Tracked Incidents</span>
            <Database size={16} color="#e50914" />
          </div>
          <div className="font-cinema" style={{ fontSize: "2.4rem", marginTop: 8 }}>
            {loading ? "..." : summary?.total_incidents ?? 0}
          </div>
          <div style={{ fontSize: "0.78rem", color: "var(--nf-text-muted)" }}>
            Persisted in SQLite <code className="font-mono-code">soc.db</code>
          </div>
        </div>

        <div className="nf-panel nf-panel-hover" style={{ padding: 20 }}>
          <div style={{ display: "flex", justifyContent: "space-between", color: "var(--nf-text-muted)", fontSize: "0.78rem", textTransform: "uppercase", fontWeight: 700 }}>
            <span>Critical &amp; High Priority</span>
            <AlertOctagon size={16} color="#ff4d58" />
          </div>
          <div className="font-cinema" style={{ fontSize: "2.4rem", marginTop: 8, color: "#ff6b74" }}>
            {loading ? "..." : criticalAndHigh}
          </div>
          <div style={{ fontSize: "0.78rem", color: "var(--nf-text-muted)" }}>
            Critical: {summary?.by_priority["Critical"] ?? 0} • High: {summary?.by_priority["High"] ?? 0}
          </div>
        </div>

        <div className="nf-panel nf-panel-hover" style={{ padding: 20 }}>
          <div style={{ display: "flex", justifyContent: "space-between", color: "var(--nf-text-muted)", fontSize: "0.78rem", textTransform: "uppercase", fontWeight: 700 }}>
            <span>Protocol Coverage</span>
            <Activity size={16} color="#38bdf8" />
          </div>
          <div className="font-cinema" style={{ fontSize: "2.4rem", marginTop: 8 }}>
            {loading
              ? "..."
              : `${summary?.by_protocol["IEC-104"] ?? 0} / ${summary?.by_protocol["IEC61850-PTP"] ?? 0}`}
          </div>
          <div style={{ fontSize: "0.78rem", color: "var(--nf-text-muted)" }}>
            IEC-104 (72 feat) / IEC 61850-PTP (15 feat)
          </div>
        </div>

        <div className="nf-panel nf-panel-hover" style={{ padding: 20 }}>
          <div style={{ display: "flex", justifyContent: "space-between", color: "var(--nf-text-muted)", fontSize: "0.78rem", textTransform: "uppercase", fontWeight: 700 }}>
            <span>AI Dataset Reviews</span>
            <BrainCircuit size={16} color="#fbbf24" />
          </div>
          <div className="font-cinema" style={{ fontSize: "2.4rem", marginTop: 8 }}>
            {loading ? "..." : summary?.analysis_runs_count ?? 0}
          </div>
          <div style={{ fontSize: "0.78rem", color: "var(--nf-text-muted)" }}>
            Grounded LLM &amp; ML Triage Runs
          </div>
        </div>
      </section>

      {/* Distribution Charts */}
      {summary && (
        <section
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))",
            gap: 16,
          }}
        >
          <DistributionBarChart title="Attack Vector Breakdown" data={summary.by_attack_type} />
          <DistributionBarChart title="Priority Distribution" data={summary.by_priority} accent="#b20710" />
          <DistributionBarChart title="Workflow Status & Severity" data={{ ...summary.by_status, ...Object.fromEntries(Object.entries(summary.by_severity).map(([k, v]) => [`Severity: ${k}`, v])) }} accent="#d97706" />
        </section>
      )}

      {/* Recent Priority Incidents */}
      {summary && (
        <section className="nf-panel" style={{ padding: 20 }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
            <div>
              <h2 className="font-cinema" style={{ margin: 0, fontSize: "1.45rem" }}>
                RECENT LOGGED SECURITY INCIDENTS
              </h2>
              <div style={{ fontSize: "0.8rem", color: "var(--nf-text-muted)" }}>
                Retrieved directly from SQLite <code className="font-mono-code">soc_incidents</code>
              </div>
            </div>
            <button className="nf-btn-ghost" onClick={() => onNavigate("incidents")}>
              View All Incidents
            </button>
          </div>

          <div className="table-scroll">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Incident ID</th>
                  <th>Protocol</th>
                  <th>Attack Type</th>
                  <th>Substation Zone</th>
                  <th>Priority</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {summary.recent_incidents.map((inc) => (
                  <tr key={inc.id} onClick={() => onNavigate("incidents")} style={{ cursor: "pointer" }}>
                    <td className="font-mono-code" style={{ color: "#ff8c93", fontWeight: 700 }}>
                      {inc.incident_code}
                    </td>
                    <td>
                      <span className="badge badge-proto">{inc.protocol}</span>
                    </td>
                    <td style={{ fontWeight: 600 }}>{inc.attack_type}</td>
                    <td>{inc.substation_zone}</td>
                    <td>
                      <span
                        className={`badge ${
                          inc.priority === "Critical"
                            ? "badge-critical"
                            : inc.priority === "High"
                            ? "badge-high"
                            : inc.priority === "Medium"
                            ? "badge-medium"
                            : "badge-low"
                        }`}
                      >
                        {inc.priority}
                      </span>
                    </td>
                    <td>{inc.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
};
