import React, { useCallback, useEffect, useState } from "react";
import { ChevronLeft, ChevronRight, Filter, Search } from "lucide-react";
import { IncidentDetailDrawer } from "../components/IncidentDetailDrawer";
import { fetchIncidents } from "../services/api";
import type { IncidentRecord } from "../types/soc";

export const IncidentsPage: React.FC = () => {
  const [items, setItems] = useState<IncidentRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [protocol, setProtocol] = useState("");
  const [priority, setPriority] = useState("");
  const [status, setStatus] = useState("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<IncidentRecord | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchIncidents({
        protocol,
        priority,
        status,
        search,
        page,
        page_size: 12,
      });
      setItems(res.items);
      setTotal(res.total);
      setTotalPages(res.total_pages);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load incidents");
    } finally {
      setLoading(false);
    }
  }, [protocol, priority, status, search, page]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
      <div className="nf-panel-crimson" style={{ padding: 24 }}>
        <h1 className="font-cinema" style={{ margin: 0, fontSize: "2rem" }}>
          INCIDENT INVESTIGATION &amp; PRIORITISATION
        </h1>
        <p style={{ margin: "6px 0 0", color: "var(--nf-text-muted)", fontSize: "0.9rem" }}>
          Click any incident row to inspect raw detection evidence, trace source records, update workflow status, or request an AI Analyst briefing.
        </p>
      </div>

      {/* Filters */}
      <div
        className="nf-panel"
        style={{
          padding: 16,
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
          gap: 12,
          alignItems: "center",
        }}
      >
        <div style={{ position: "relative" }}>
          <Search size={15} style={{ position: "absolute", left: 10, top: 12, color: "var(--nf-text-muted)" }} />
          <input
            className="nf-input"
            style={{ paddingLeft: 32 }}
            placeholder="Search ID, IP, zone, attack..."
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
          />
        </div>

        <select
          className="nf-select"
          value={protocol}
          onChange={(e) => {
            setPage(1);
            setProtocol(e.target.value);
          }}
        >
          <option value="">All Protocols</option>
          <option value="IEC-104">IEC-104</option>
          <option value="IEC61850-PTP">IEC61850-PTP</option>
        </select>

        <select
          className="nf-select"
          value={priority}
          onChange={(e) => {
            setPage(1);
            setPriority(e.target.value);
          }}
        >
          <option value="">All Priorities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>

        <select
          className="nf-select"
          value={status}
          onChange={(e) => {
            setPage(1);
            setStatus(e.target.value);
          }}
        >
          <option value="">All Statuses</option>
          <option value="Open">Open</option>
          <option value="Investigating">Investigating</option>
          <option value="Resolved">Resolved</option>
        </select>

        <div style={{ display: "flex", alignItems: "center", gap: 8, justifyContent: "flex-end", color: "var(--nf-text-muted)", fontSize: "0.84rem" }}>
          <Filter size={14} />
          <span>{total} matching records</span>
        </div>
      </div>

      {error && (
        <div className="nf-panel" style={{ padding: 14, color: "#ff8c93", borderColor: "rgba(229,9,20,0.6)" }}>
          {error}
        </div>
      )}

      <div className="nf-panel" style={{ overflow: "hidden" }}>
        <div className="table-scroll">
          <table className="soc-table">
            <thead>
              <tr>
                <th>Code</th>
                <th>Protocol</th>
                <th>Attack Type</th>
                <th>Substation Zone</th>
                <th>Model Signal</th>
                <th>Severity</th>
                <th>Priority</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={8} style={{ textAlign: "center", padding: 32, color: "var(--nf-text-muted)" }}>
                    Loading incidents from SQLite...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={8} style={{ textAlign: "center", padding: 32, color: "var(--nf-text-muted)" }}>
                    No incidents match the current filters.
                  </td>
                </tr>
              ) : (
                items.map((item) => (
                  <tr key={item.id} onClick={() => setSelected(item)} style={{ cursor: "pointer" }}>
                    <td className="font-mono-code" style={{ color: "#ff8c93", fontWeight: 700 }}>
                      {item.incident_code}
                    </td>
                    <td>
                      <span className="badge badge-proto">{item.protocol}</span>
                    </td>
                    <td style={{ fontWeight: 600 }}>{item.attack_type}</td>
                    <td>{item.substation_zone}</td>
                    <td className="font-mono-code" style={{ fontSize: "0.78rem" }}>
                      {item.score_type === "attack_probability"
                        ? `p=${item.confidence_or_score}`
                        : `score=${item.confidence_or_score}`}
                    </td>
                    <td>
                      <span className={`badge ${item.severity === "High" ? "badge-high" : "badge-medium"}`}>
                        {item.severity}
                      </span>
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          item.priority === "Critical"
                            ? "badge-critical"
                            : item.priority === "High"
                            ? "badge-high"
                            : item.priority === "Medium"
                            ? "badge-medium"
                            : "badge-low"
                        }`}
                      >
                        {item.priority}
                      </span>
                    </td>
                    <td>
                      <span className={`badge ${item.status === "Resolved" ? "badge-ok" : "badge-low"}`}>
                        {item.status}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div
          style={{
            padding: "12px 18px",
            borderTop: "1px solid rgba(255,255,255,0.08)",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
          }}
        >
          <span style={{ fontSize: "0.82rem", color: "var(--nf-text-muted)" }}>
            Page {page} of {totalPages}
          </span>
          <div style={{ display: "flex", gap: 8 }}>
            <button
              className="nf-btn-ghost"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
            >
              <ChevronLeft size={15} /> Prev
            </button>
            <button
              className="nf-btn-ghost"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            >
              Next <ChevronRight size={15} />
            </button>
          </div>
        </div>
      </div>

      <IncidentDetailDrawer
        incident={selected}
        onClose={() => setSelected(null)}
        onUpdated={(updated) => {
          setSelected(updated);
          setItems((prev) => prev.map((it) => (it.id === updated.id ? updated : it)));
        }}
      />
    </div>
  );
};
