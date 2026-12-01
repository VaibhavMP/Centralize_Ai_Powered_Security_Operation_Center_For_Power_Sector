import React from "react";
import {
  Activity,
  BrainCircuit,
  Cpu,
  FileSearch,
  Network,
  ShieldAlert,
} from "lucide-react";
import type { PageKey } from "../types/soc";

interface NavbarProps {
  activePage: PageKey;
  onNavigate: (page: PageKey) => void;
  apiOnline: boolean;
}

const NAV_ITEMS: Array<{ key: PageKey; label: string; icon: React.ReactNode }> = [
  { key: "overview", label: "SOC Overview", icon: <Activity size={16} /> },
  { key: "incidents", label: "Incidents", icon: <ShieldAlert size={16} /> },
  { key: "ml-lab", label: "ML Detection Lab", icon: <Cpu size={16} /> },
  { key: "llm-review", label: "Dataset & LLM Review", icon: <BrainCircuit size={16} /> },
  { key: "architecture", label: "OT Architecture & Docs", icon: <Network size={16} /> },
];

export const Navbar: React.FC<NavbarProps> = ({ activePage, onNavigate, apiOnline }) => {
  return (
    <header
      style={{
        position: "sticky",
        top: 0,
        zIndex: 40,
        background: "linear-gradient(180deg, rgba(10,4,6,0.96) 0%, rgba(12,5,8,0.86) 100%)",
        backdropFilter: "blur(14px)",
        borderBottom: "1px solid rgba(229, 9, 20, 0.28)",
      }}
    >
      <div
        style={{
          maxWidth: "1400px",
          margin: "0 auto",
          padding: "12px 24px",
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "14px",
        }}
      >
        <div
          onClick={() => onNavigate("overview")}
          style={{ display: "flex", alignItems: "center", gap: "12px", cursor: "pointer" }}
        >
          <div
            style={{
              width: 38,
              height: 38,
              borderRadius: 10,
              background: "linear-gradient(135deg, #e50914 0%, #7d040a 100%)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              boxShadow: "0 0 22px rgba(229, 9, 20, 0.55)",
              border: "1px solid rgba(255,120,125,0.45)",
            }}
          >
            <FileSearch size={20} color="#fff" />
          </div>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span
                className="font-cinema"
                style={{ fontSize: "1.45rem", color: "#fff", lineHeight: 1 }}
              >
                GRID<span style={{ color: "#e50914" }}>SOC</span>
              </span>
              <span
                className="font-mono-code"
                style={{
                  fontSize: "0.68rem",
                  padding: "2px 7px",
                  borderRadius: 6,
                  background: "rgba(229,9,20,0.18)",
                  border: "1px solid rgba(229,9,20,0.45)",
                  color: "#ff858d",
                }}
              >
                PRJ_223
              </span>
            </div>
            <div style={{ fontSize: "0.72rem", color: "var(--nf-text-muted)" }}>
              Power Sector AI Security Operations Centre
            </div>
          </div>
        </div>

        <nav style={{ display: "flex", flexWrap: "wrap", gap: "6px" }}>
          {NAV_ITEMS.map((item) => {
            const active = activePage === item.key;
            return (
              <button
                key={item.key}
                onClick={() => onNavigate(item.key)}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "7px",
                  padding: "8px 13px",
                  borderRadius: 8,
                  border: active
                    ? "1px solid rgba(229, 9, 20, 0.75)"
                    : "1px solid transparent",
                  background: active
                    ? "linear-gradient(135deg, rgba(229,9,20,0.32), rgba(140,6,13,0.42))"
                    : "transparent",
                  color: active ? "#ffffff" : "var(--nf-text-muted)",
                  fontWeight: active ? 700 : 500,
                  fontSize: "0.84rem",
                  cursor: "pointer",
                  transition: "all 0.18s ease",
                }}
              >
                {item.icon}
                {item.label}
              </button>
            );
          })}
        </nav>

        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div
            title="Offline / Controlled Log-Import Simulation Mode (not live substation telemetry)"
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 8,
              padding: "6px 12px",
              borderRadius: 999,
              background: "rgba(229, 9, 20, 0.12)",
              border: "1px solid rgba(229, 9, 20, 0.35)",
              fontSize: "0.73rem",
              fontWeight: 600,
              color: "#ffd0d3",
            }}
          >
            <span
              className={apiOnline ? "pulse-dot" : undefined}
              style={{
                width: 8,
                height: 8,
                borderRadius: "50%",
                background: apiOnline ? "#e50914" : "#64748b",
              }}
            />
            {apiOnline ? "API ONLINE • CONTROLLED IMPORT" : "API OFFLINE"}
          </div>
        </div>
      </div>
    </header>
  );
};
