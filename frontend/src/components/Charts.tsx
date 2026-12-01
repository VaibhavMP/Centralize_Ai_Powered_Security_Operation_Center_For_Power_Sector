import React from "react";

export interface CurvePoint {
  x: number;
  y: number;
}

export const DistributionBarChart: React.FC<{
  title: string;
  data: Record<string, number>;
  accent?: string;
}> = ({ title, data, accent = "#e50914" }) => {
  const entries = Object.entries(data).sort((a, b) => b[1] - a[1]);
  const maxVal = Math.max(1, ...entries.map(([, v]) => v));

  return (
    <div className="nf-panel" style={{ padding: 20 }}>
      <div
        style={{
          fontSize: "0.82rem",
          textTransform: "uppercase",
          letterSpacing: "0.08em",
          color: "var(--nf-text-muted)",
          marginBottom: 14,
          fontWeight: 700,
        }}
      >
        {title}
      </div>
      {entries.length === 0 ? (
        <div style={{ color: "var(--nf-text-muted)", fontSize: "0.85rem" }}>No records available.</div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 11 }}>
          {entries.map(([label, val]) => {
            const pct = Math.round((val / maxVal) * 100);
            return (
              <div key={label}>
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    fontSize: "0.83rem",
                    marginBottom: 4,
                  }}
                >
                  <span style={{ fontWeight: 600 }}>{label}</span>
                  <span className="font-mono-code" style={{ color: "#ff9ca2" }}>
                    {val}
                  </span>
                </div>
                <div
                  style={{
                    height: 8,
                    borderRadius: 999,
                    background: "rgba(255,255,255,0.07)",
                    overflow: "hidden",
                  }}
                >
                  <div
                    style={{
                      width: `${pct}%`,
                      height: "100%",
                      borderRadius: 999,
                      background: `linear-gradient(90deg, ${accent} 0%, #ff4d58 100%)`,
                      boxShadow: "0 0 12px rgba(229,9,20,0.45)",
                    }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};

export const ConfusionMatrixCard: React.FC<{
  tn: number;
  fp: number;
  fn: number;
  tp: number;
  positiveLabel?: string;
  negativeLabel?: string;
}> = ({
  tn,
  fp,
  fn,
  tp,
  positiveLabel = "Attack",
  negativeLabel = "Normal",
}) => {
  const cellStyle = (highlight: "good" | "bad"): React.CSSProperties => ({
    padding: "16px 12px",
    borderRadius: 10,
    textAlign: "center",
    background:
      highlight === "good"
        ? "rgba(16, 185, 129, 0.14)"
        : "rgba(229, 9, 20, 0.2)",
    border:
      highlight === "good"
        ? "1px solid rgba(16, 185, 129, 0.4)"
        : "1px solid rgba(229, 9, 20, 0.5)",
  });

  return (
    <div className="nf-panel" style={{ padding: 20 }}>
      <div
        style={{
          fontSize: "0.82rem",
          textTransform: "uppercase",
          letterSpacing: "0.08em",
          color: "var(--nf-text-muted)",
          marginBottom: 14,
          fontWeight: 700,
        }}
      >
        Confusion Matrix
      </div>
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "95px 1fr 1fr",
          gap: 8,
          alignItems: "center",
          fontSize: "0.8rem",
        }}
      >
        <div />
        <div style={{ textAlign: "center", color: "var(--nf-text-muted)", fontWeight: 700 }}>
          Pred {negativeLabel}
        </div>
        <div style={{ textAlign: "center", color: "var(--nf-text-muted)", fontWeight: 700 }}>
          Pred {positiveLabel}
        </div>

        <div style={{ color: "var(--nf-text-muted)", fontWeight: 700 }}>
          Actual {negativeLabel}
        </div>
        <div style={cellStyle("good")}>
          <div className="font-mono-code" style={{ fontSize: "1.35rem", fontWeight: 700, color: "#34d399" }}>
            {tn.toLocaleString()}
          </div>
          <div style={{ fontSize: "0.72rem", color: "var(--nf-text-muted)" }}>True Negative (TN)</div>
        </div>
        <div style={cellStyle("bad")}>
          <div className="font-mono-code" style={{ fontSize: "1.35rem", fontWeight: 700, color: "#ff7a82" }}>
            {fp.toLocaleString()}
          </div>
          <div style={{ fontSize: "0.72rem", color: "var(--nf-text-muted)" }}>False Positive (FP)</div>
        </div>

        <div style={{ color: "var(--nf-text-muted)", fontWeight: 700 }}>
          Actual {positiveLabel}
        </div>
        <div style={cellStyle("bad")}>
          <div className="font-mono-code" style={{ fontSize: "1.35rem", fontWeight: 700, color: "#fbbf24" }}>
            {fn.toLocaleString()}
          </div>
          <div style={{ fontSize: "0.72rem", color: "var(--nf-text-muted)" }}>False Negative (FN)</div>
        </div>
        <div style={cellStyle("good")}>
          <div className="font-mono-code" style={{ fontSize: "1.35rem", fontWeight: 700, color: "#34d399" }}>
            {tp.toLocaleString()}
          </div>
          <div style={{ fontSize: "0.72rem", color: "var(--nf-text-muted)" }}>True Positive (TP)</div>
        </div>
      </div>
    </div>
  );
};

export const MetricCurveChart: React.FC<{
  title: string;
  metricLabel: string;
  metricValue: number;
  points: CurvePoint[];
  xLabel: string;
  yLabel: string;
  showDiagonal?: boolean;
  strokeColor?: string;
}> = ({
  title,
  metricLabel,
  metricValue,
  points,
  xLabel,
  yLabel,
  showDiagonal = false,
  strokeColor = "#e50914",
}) => {
  const width = 380;
  const height = 240;
  const pad = 36;
  const plotW = width - pad * 2;
  const plotH = height - pad * 2;

  const toSvgX = (x: number) => pad + Math.min(1, Math.max(0, x)) * plotW;
  const toSvgY = (y: number) => pad + (1 - Math.min(1, Math.max(0, y))) * plotH;

  const pathD =
    points.length > 0
      ? points
          .map((pt, i) => `${i === 0 ? "M" : "L"} ${toSvgX(pt.x).toFixed(2)} ${toSvgY(pt.y).toFixed(2)}`)
          .join(" ")
      : "";

  const areaD =
    points.length > 0
      ? `${pathD} L ${toSvgX(points[points.length - 1].x).toFixed(2)} ${toSvgY(0).toFixed(2)} L ${toSvgX(points[0].x).toFixed(2)} ${toSvgY(0).toFixed(2)} Z`
      : "";

  return (
    <div className="nf-panel" style={{ padding: 20 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
        <span
          style={{
            fontSize: "0.82rem",
            textTransform: "uppercase",
            letterSpacing: "0.08em",
            color: "var(--nf-text-muted)",
            fontWeight: 700,
          }}
        >
          {title}
        </span>
        <span
          className="font-mono-code"
          style={{
            padding: "4px 10px",
            borderRadius: 999,
            background: "rgba(229,9,20,0.2)",
            border: "1px solid rgba(229,9,20,0.45)",
            color: "#ff8c93",
            fontSize: "0.78rem",
            fontWeight: 700,
          }}
        >
          {metricLabel}: {metricValue.toFixed(4)}
        </span>
      </div>

      <svg viewBox={`0 0 ${width} ${height}`} style={{ width: "100%", height: "auto", display: "block" }}>
        {[0, 0.25, 0.5, 0.75, 1].map((t) => (
          <g key={t}>
            <line
              x1={pad}
              y1={toSvgY(t)}
              x2={width - pad}
              y2={toSvgY(t)}
              stroke="rgba(255,255,255,0.08)"
              strokeDasharray="3 3"
            />
            <line
              x1={toSvgX(t)}
              y1={pad}
              x2={toSvgX(t)}
              y2={height - pad}
              stroke="rgba(255,255,255,0.08)"
              strokeDasharray="3 3"
            />
            <text
              x={pad - 6}
              y={toSvgY(t) + 3}
              textAnchor="end"
              fill="#9e9095"
              fontSize="9"
            >
              {t.toFixed(2)}
            </text>
          </g>
        ))}

        {showDiagonal && (
          <line
            x1={toSvgX(0)}
            y1={toSvgY(0)}
            x2={toSvgX(1)}
            y2={toSvgY(1)}
            stroke="rgba(255,255,255,0.28)"
            strokeDasharray="5 5"
            strokeWidth="1.2"
          />
        )}

        {areaD && <path d={areaD} fill="rgba(229, 9, 20, 0.16)" />}
        {pathD && <path d={pathD} fill="none" stroke={strokeColor} strokeWidth="2.4" />}

        <text
          x={width / 2}
          y={height - 6}
          textAnchor="middle"
          fill="#b0a3a8"
          fontSize="10"
        >
          {xLabel}
        </text>
        <text
          x={12}
          y={height / 2}
          textAnchor="middle"
          fill="#b0a3a8"
          fontSize="10"
          transform={`rotate(-90 12 ${height / 2})`}
        >
          {yLabel}
        </text>
      </svg>
    </div>
  );
};
