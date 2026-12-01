import React, { useEffect, useMemo, useState } from "react";
import Papa from "papaparse";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileSpreadsheet,
  FlaskConical,
  Play,
  PlusCircle,
  Upload,
} from "lucide-react";
import { ConfusionMatrixCard, MetricCurveChart, type CurvePoint } from "../components/Charts";
import {
  createIncidentFromDetection,
  detectIEC104Batch,
  detectIEC61850Batch,
  fetchModelsMetadata,
  fetchSampleCsvText,
} from "../services/api";
import type { IEC104Prediction, IEC61850Prediction, ModelsMetadata } from "../types/soc";

type ProtocolChoice = "iec61850" | "iec104";

interface EvaluationRow {
  recordIndex: number;
  actualLabel: number | null;
  predictedPositive: boolean;
  predictionLabel: string;
  score: number; // attack_probability for iec61850; anomaly_score for iec104
  rawFeatures: Record<string, unknown>;
}

function computeRocAndPr(
  records: Array<{ actualLabel: number; attackProbability: number }>
): {
  rocPoints: CurvePoint[];
  rocAuc: number;
  prPoints: CurvePoint[];
  averagePrecision: number;
  positiveCount: number;
  negativeCount: number;
} {
  const positiveCount = records.filter((r) => r.actualLabel === 1).length;
  const negativeCount = records.length - positiveCount;
  if (positiveCount === 0 || negativeCount === 0) {
    return {
      rocPoints: [],
      rocAuc: 0,
      prPoints: [],
      averagePrecision: 0,
      positiveCount,
      negativeCount,
    };
  }

  // Sort descending by attackProbability, grouping tied scores exactly like sklearn
  const sorted = [...records].sort((a, b) => b.attackProbability - a.attackProbability);

  const rocPoints: CurvePoint[] = [{ x: 0, y: 0 }];
  const prPoints: CurvePoint[] = [{ x: 0, y: 1 }];

  let tp = 0;
  let fp = 0;
  let prevRecall = 0;
  let rocAuc = 0;
  let averagePrecision = 0;
  let prevFpr = 0;
  let prevTpr = 0;

  let i = 0;
  while (i < sorted.length) {
    const score = sorted[i].attackProbability;
    let groupPos = 0;
    let groupNeg = 0;
    while (i < sorted.length && sorted[i].attackProbability === score) {
      if (sorted[i].actualLabel === 1) groupPos += 1;
      else groupNeg += 1;
      i += 1;
    }

    tp += groupPos;
    fp += groupNeg;

    const fpr = fp / negativeCount;
    const tpr = tp / positiveCount;
    const precision = tp / (tp + fp);
    const recall = tpr;

    rocAuc += (fpr - prevFpr) * ((tpr + prevTpr) / 2);
    averagePrecision += (recall - prevRecall) * precision;

    rocPoints.push({ x: fpr, y: tpr });
    prPoints.push({ x: recall, y: precision });

    prevFpr = fpr;
    prevTpr = tpr;
    prevRecall = recall;
  }

  return {
    rocPoints,
    rocAuc,
    prPoints,
    averagePrecision,
    positiveCount,
    negativeCount,
  };
}

export const MLDetectionLab: React.FC = () => {
  const [modelsMeta, setModelsMeta] = useState<ModelsMetadata | null>(null);
  const [protocol, setProtocol] = useState<ProtocolChoice>("iec61850");
  const [threshold, setThreshold] = useState(0.4);
  const [fileName, setFileName] = useState<string>("");
  const [parsedRows, setParsedRows] = useState<Array<Record<string, unknown>>>([]);
  const [hasLabelCol, setHasLabelCol] = useState(false);
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [evalRows, setEvalRows] = useState<EvaluationRow[]>([]);
  const [loggedNotice, setLoggedNotice] = useState<string | null>(null);

  useEffect(() => {
    void fetchModelsMetadata()
      .then(setModelsMeta)
      .catch(() => {
        /* handled gracefully in UI */
      });
  }, []);

  const parseCsvString = (name: string, csvText: string) => {
    setError(null);
    setEvalRows([]);
    setLoggedNotice(null);
    const result = Papa.parse<Record<string, unknown>>(csvText, {
      header: true,
      skipEmptyLines: true,
      dynamicTyping: true,
    });
    if (result.errors.length > 0 && result.data.length === 0) {
      setError(`CSV Parse Error: ${result.errors[0].message}`);
      return;
    }
    const rows = result.data.filter((r) => Object.keys(r).length > 0);
    const fields = result.meta.fields ?? [];
    setHasLabelCol(fields.includes("Label"));
    setFileName(name);
    setParsedRows(rows);
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      parseCsvString(file.name, String(reader.result ?? ""));
    };
    reader.readAsText(file);
  };

  const handleLoadSample = async (kind: "iec61850" | "iec104" | "malformed") => {
    setError(null);
    try {
      if (kind !== "malformed") {
        setProtocol(kind);
      }
      const text = await fetchSampleCsvText(kind);
      parseCsvString(`${kind}_sample.csv`, text);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to fetch sample CSV");
    }
  };

  const handleRunDetection = async () => {
    if (parsedRows.length === 0) return;
    setRunning(true);
    setError(null);
    setEvalRows([]);
    setProgress({ done: 0, total: parsedRows.length });

    try {
      const expectedFeatures =
        protocol === "iec61850"
          ? modelsMeta?.iec61850_ptp.features ?? []
          : modelsMeta?.iec104.features ?? [];

      // Validate feature presence upfront for crisp user feedback
      if (expectedFeatures.length > 0) {
        const firstKeys = new Set(Object.keys(parsedRows[0]));
        const missing = expectedFeatures.filter((f) => !firstKeys.has(f));
        if (missing.length > 0) {
          throw new Error(
            `Dataset missing ${missing.length} required ${
              protocol === "iec61850" ? "IEC 61850-PTP" : "IEC-104"
            } feature(s): ${missing.slice(0, 6).join(", ")}`
          );
        }
      }

      const collected: EvaluationRow[] = [];
      const batchSize = 100;

      for (let start = 0; start < parsedRows.length; start += batchSize) {
        const slice = parsedRows.slice(start, start + batchSize);
        const featurePayload = slice.map((row) => {
          const copy = { ...row };
          delete copy.Label;
          return copy;
        });

        if (protocol === "iec61850") {
          const res = await detectIEC61850Batch(featurePayload, threshold);
          res.predictions.forEach((p: IEC61850Prediction, localIdx: number) => {
            const globalIdx = start + localIdx;
            const rawLabel = slice[localIdx].Label;
            const actual =
              rawLabel === undefined || rawLabel === null || rawLabel === ""
                ? null
                : Number(rawLabel);
            collected.push({
              recordIndex: globalIdx,
              actualLabel: actual,
              predictedPositive: p.is_attack,
              predictionLabel: p.prediction_label,
              score: p.attack_probability,
              rawFeatures: featurePayload[localIdx],
            });
          });
        } else {
          const res = await detectIEC104Batch(featurePayload);
          res.predictions.forEach((p: IEC104Prediction, localIdx: number) => {
            const globalIdx = start + localIdx;
            const rawLabel = slice[localIdx].Label;
            const actual =
              rawLabel === undefined || rawLabel === null || rawLabel === ""
                ? null
                : Number(rawLabel) === -1
                ? 1
                : 0;
            collected.push({
              recordIndex: globalIdx,
              actualLabel: actual,
              predictedPositive: p.is_anomaly,
              predictionLabel: p.prediction_label,
              score: p.anomaly_score,
              rawFeatures: featurePayload[localIdx],
            });
          });
        }

        setProgress({ done: Math.min(parsedRows.length, start + slice.length), total: parsedRows.length });
      }

      setEvalRows(collected);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Inference failed");
    } finally {
      setRunning(false);
    }
  };

  // Re-evaluate threshold dynamically for IEC 61850-PTP without re-fetching API!
  const effectiveRows = useMemo(() => {
    if (protocol !== "iec61850") return evalRows;
    return evalRows.map((r) => ({
      ...r,
      predictedPositive: r.score >= threshold,
      predictionLabel: r.score >= threshold ? "PTP Attack" : "Normal",
    }));
  }, [evalRows, protocol, threshold]);

  const metrics = useMemo(() => {
    if (effectiveRows.length === 0) return null;
    const labeled = effectiveRows.filter((r) => r.actualLabel !== null);
    let tn = 0;
    let fp = 0;
    let fn = 0;
    let tp = 0;

    labeled.forEach((r) => {
      const y = r.actualLabel === 1;
      const yhat = r.predictedPositive;
      if (!y && !yhat) tn += 1;
      else if (!y && yhat) fp += 1;
      else if (y && !yhat) fn += 1;
      else tp += 1;
    });

    const total = labeled.length;
    const accuracy = total ? (tp + tn) / total : 0;
    const tpr = tp + fn ? tp / (tp + fn) : 0;
    const tnr = tn + fp ? tn / (tn + fp) : 0;
    const balancedAccuracy = (tpr + tnr) / 2;
    const precision = tp + fp ? tp / (tp + fp) : 0;
    const recall = tpr;
    const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0;

    const curveRecords =
      protocol === "iec61850"
        ? labeled
            .filter((r) => Number.isFinite(r.score))
            .map((r) => ({
              actualLabel: r.actualLabel as number,
              attackProbability: r.score,
            }))
        : [];

    const curves =
      protocol === "iec61850" && curveRecords.length > 0
        ? computeRocAndPr(curveRecords)
        : null;

    return {
      totalPredicted: effectiveRows.length,
      flaggedCount: effectiveRows.filter((r) => r.predictedPositive).length,
      labeledCount: total,
      tn,
      fp,
      fn,
      tp,
      accuracy,
      balancedAccuracy,
      precision,
      recall,
      f1,
      curves,
      missingProbCount:
        protocol === "iec61850" ? labeled.length - curveRecords.length : 0,
    };
  }, [effectiveRows, protocol]);

  const handleExportCsv = () => {
    if (effectiveRows.length === 0) return;
    const header = [
      "record_index",
      "actual_label",
      "predicted_positive",
      "prediction_label",
      protocol === "iec61850" ? "attack_probability" : "isolation_forest_anomaly_score",
    ];
    const lines = [
      header.join(","),
      ...effectiveRows.map((r) =>
        [
          r.recordIndex,
          r.actualLabel ?? "",
          r.predictedPositive ? 1 : 0,
          r.predictionLabel,
          r.score,
        ].join(",")
      ),
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${protocol}_evaluation_report.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleLogFlaggedIncident = async (row: EvaluationRow) => {
    try {
      const created = await createIncidentFromDetection({
        protocol: protocol === "iec61850" ? "IEC61850-PTP" : "IEC-104",
        attack_type: protocol === "iec61850" ? "ptp_attack" : "iec104_anomaly",
        substation_zone: "ML-Detection-Lab-Import",
        model_used:
          protocol === "iec61850"
            ? "iec61850_ptp_random_forest.joblib"
            : "iec104_isolation_forest.joblib",
        confidence_or_score: row.score,
        score_type: protocol === "iec61850" ? "attack_probability" : "anomaly_score",
        source_dataset: fileName || "ml_lab_upload.csv",
        source_record_index: row.recordIndex,
        evidence: row.rawFeatures,
      });
      setLoggedNotice(`Logged ${created.incident_code} (record #${row.recordIndex}) to soc.db`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to log incident");
    }
  };

  const topFlagged = useMemo(() => {
    const flagged = effectiveRows.filter((r) => r.predictedPositive);
    return protocol === "iec61850"
      ? [...flagged].sort((a, b) => b.score - a.score).slice(0, 8)
      : [...flagged].sort((a, b) => a.score - b.score).slice(0, 8);
  }, [effectiveRows, protocol]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 22 }}>
      <div className="nf-panel-crimson" style={{ padding: 24 }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 14 }}>
          <div>
            <h1 className="font-cinema" style={{ margin: 0, fontSize: "2rem" }}>
              ML DETECTION LAB &amp; EVALUATION BENCHMARK
            </h1>
            <p style={{ margin: "6px 0 0", color: "var(--nf-text-muted)", fontSize: "0.9rem" }}>
              PapaParse CSV ingestion, sequential 100-row API batching, strict feature validation, and verified ROC-AUC / PR-AUC alignment.
            </p>
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
            <button className="nf-btn-ghost" onClick={() => handleLoadSample("iec61850")}>
              <FileSpreadsheet size={15} /> Load IEC 61850-PTP Sample
            </button>
            <button className="nf-btn-ghost" onClick={() => handleLoadSample("iec104")}>
              <FileSpreadsheet size={15} /> Load IEC-104 Sample
            </button>
            <button className="nf-btn-ghost" onClick={() => handleLoadSample("malformed")}>
              <AlertTriangle size={15} /> Test Malformed CSV
            </button>
          </div>
        </div>
      </div>

      {/* Controls */}
      <div
        className="nf-panel"
        style={{
          padding: 20,
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
          gap: 16,
          alignItems: "end",
        }}
      >
        <div>
          <label style={{ display: "block", fontSize: "0.78rem", color: "var(--nf-text-muted)", marginBottom: 6, fontWeight: 700 }}>
            TARGET PROTOCOL &amp; MODEL
          </label>
          <select
            className="nf-select"
            value={protocol}
            onChange={(e) => {
              setProtocol(e.target.value as ProtocolChoice);
              setEvalRows([]);
            }}
          >
            <option value="iec61850">IEC 61850-PTP (Random Forest • 15 features)</option>
            <option value="iec104">IEC-104 (Isolation Forest • 72 features)</option>
          </select>
        </div>

        <div>
          <label style={{ display: "block", fontSize: "0.78rem", color: "var(--nf-text-muted)", marginBottom: 6, fontWeight: 700 }}>
            UPLOAD CSV DATASET
          </label>
          <label className="nf-btn-ghost" style={{ width: "100%", cursor: "pointer" }}>
            <Upload size={15} />
            <span>{fileName ? fileName : "Choose CSV File..."}</span>
            <input type="file" accept=".csv" onChange={handleFileUpload} style={{ display: "none" }} />
          </label>
        </div>

        {protocol === "iec61850" ? (
          <div>
            <label style={{ display: "block", fontSize: "0.78rem", color: "var(--nf-text-muted)", marginBottom: 6, fontWeight: 700 }}>
              CLASSIFICATION THRESHOLD: <span className="font-mono-code" style={{ color: "#ff8c93" }}>{threshold.toFixed(2)}</span>
            </label>
            <input
              type="range"
              min={0.1}
              max={0.9}
              step={0.05}
              value={threshold}
              onChange={(e) => setThreshold(parseFloat(e.target.value))}
              style={{ width: "100%", accentColor: "#e50914" }}
            />
          </div>
        ) : (
          <div style={{ fontSize: "0.8rem", color: "#fde68a", padding: "8px 10px", borderRadius: 8, background: "rgba(245,158,11,0.12)", border: "1px solid rgba(245,158,11,0.35)" }}>
            Isolation Forest outputs anomaly decision scores (-1=Anomaly, +1=Normal), not attack probabilities.
          </div>
        )}

        <div style={{ display: "flex", gap: 8 }}>
          <button
            className="nf-btn-primary"
            style={{ flex: 1 }}
            disabled={running || parsedRows.length === 0}
            onClick={handleRunDetection}
          >
            <Play size={15} />
            {running && progress
              ? `Batch ${progress.done}/${progress.total}...`
              : `Run Batch Inference (${parsedRows.length})`}
          </button>
          {evalRows.length > 0 && (
            <button className="nf-btn-ghost" onClick={handleExportCsv} title="Export Evaluation CSV">
              <Download size={15} />
            </button>
          )}
        </div>
      </div>

      {error && (
        <div
          className="nf-panel"
          style={{
            padding: 16,
            borderColor: "rgba(229,9,20,0.65)",
            background: "rgba(229,9,20,0.12)",
            color: "#ffb4b9",
          }}
        >
          <AlertTriangle size={16} style={{ verticalAlign: "middle", marginRight: 8 }} />
          <strong>Validation / Execution Error:</strong> {error}
        </div>
      )}

      {loggedNotice && (
        <div className="nf-panel" style={{ padding: 12, borderColor: "rgba(16,185,129,0.45)", color: "#34d399" }}>
          <CheckCircle2 size={15} style={{ verticalAlign: "middle", marginRight: 6 }} />
          {loggedNotice}
        </div>
      )}

      {metrics && (
        <>
          {/* Summary Metric Cards */}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(175px, 1fr))", gap: 14 }}>
            <div className="nf-panel" style={{ padding: 16 }}>
              <div style={{ fontSize: "0.74rem", color: "var(--nf-text-muted)" }}>RECORDS EVALUATED</div>
              <div className="font-cinema" style={{ fontSize: "2rem" }}>{metrics.totalPredicted.toLocaleString()}</div>
              <div style={{ fontSize: "0.76rem", color: "#ff8c93" }}>Flagged: {metrics.flaggedCount}</div>
            </div>

            {hasLabelCol && (
              <>
                <div className="nf-panel" style={{ padding: 16 }}>
                  <div style={{ fontSize: "0.74rem", color: "var(--nf-text-muted)" }}>ACCURACY</div>
                  <div className="font-cinema" style={{ fontSize: "2rem" }}>{(metrics.accuracy * 100).toFixed(2)}%</div>
                  <div style={{ fontSize: "0.76rem", color: "var(--nf-text-muted)" }}>Bal Acc: {(metrics.balancedAccuracy * 100).toFixed(2)}%</div>
                </div>
                <div className="nf-panel" style={{ padding: 16 }}>
                  <div style={{ fontSize: "0.74rem", color: "var(--nf-text-muted)" }}>PRECISION / RECALL</div>
                  <div className="font-cinema" style={{ fontSize: "2rem" }}>{(metrics.precision * 100).toFixed(1)}% / {(metrics.recall * 100).toFixed(1)}%</div>
                  <div style={{ fontSize: "0.76rem", color: "var(--nf-text-muted)" }}>F1: {(metrics.f1 * 100).toFixed(2)}%</div>
                </div>
              </>
            )}

            {metrics.curves && (
              <div className="nf-panel" style={{ padding: 16 }}>
                <div style={{ fontSize: "0.74rem", color: "var(--nf-text-muted)" }}>ROC-AUC / PR-AUC</div>
                <div className="font-cinema" style={{ fontSize: "2rem", color: "#34d399" }}>
                  {metrics.curves.rocAuc.toFixed(4)}
                </div>
                <div style={{ fontSize: "0.76rem", color: "#7dd3fc" }}>
                  Avg Precision: {metrics.curves.averagePrecision.toFixed(4)}
                </div>
              </div>
            )}
          </div>

          {/* Diagnostic Audit Strip (resolving handover section 6) */}
          {protocol === "iec61850" && metrics.curves && (
            <div className="nf-panel" style={{ padding: 14, display: "flex", flexWrap: "wrap", gap: 18, fontSize: "0.82rem" }}>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 6, color: "#7dd3fc", fontWeight: 700 }}>
                <FlaskConical size={15} /> Alignment Audit:
              </span>
              <span className="font-mono-code">Evaluation records: {metrics.labeledCount}</span>
              <span className="font-mono-code">Curve records: {metrics.curves.positiveCount + metrics.curves.negativeCount}</span>
              <span className="font-mono-code">Missing attack probabilities: {metrics.missingProbCount}</span>
              <span className="font-mono-code">Actual attack records: {metrics.curves.positiveCount}</span>
            </div>
          )}

          {/* Confusion Matrix + ROC & PR Curves */}
          {hasLabelCol && (
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))", gap: 16 }}>
              <ConfusionMatrixCard
                tn={metrics.tn}
                fp={metrics.fp}
                fn={metrics.fn}
                tp={metrics.tp}
                positiveLabel={protocol === "iec61850" ? "PTP Attack" : "Anomaly"}
              />
              {metrics.curves && (
                <>
                  <MetricCurveChart
                    title="ROC Curve (Tied-Score Trapezoidal)"
                    metricLabel="ROC-AUC"
                    metricValue={metrics.curves.rocAuc}
                    points={metrics.curves.rocPoints}
                    xLabel="False Positive Rate"
                    yLabel="True Positive Rate"
                    showDiagonal
                  />
                  <MetricCurveChart
                    title="Precision-Recall Curve (Step-Wise)"
                    metricLabel="AP"
                    metricValue={metrics.curves.averagePrecision}
                    points={metrics.curves.prPoints}
                    xLabel="Recall"
                    yLabel="Precision"
                    strokeColor="#ff4d58"
                  />
                </>
              )}
            </div>
          )}

          {/* Top Flagged Samples */}
          <div className="nf-panel" style={{ padding: 20 }}>
            <h3 className="font-cinema" style={{ margin: "0 0 12px", fontSize: "1.35rem" }}>
              TOP FLAGGED DETECTIONS ({topFlagged.length})
            </h3>
            <div className="table-scroll">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Record #</th>
                    <th>Verdict</th>
                    <th>{protocol === "iec61850" ? "Attack Probability" : "Anomaly Decision Score"}</th>
                    <th>Actual Label</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {topFlagged.map((row) => (
                    <tr key={row.recordIndex}>
                      <td className="font-mono-code">#{row.recordIndex}</td>
                      <td>
                        <span className="badge badge-critical">{row.predictionLabel}</span>
                      </td>
                      <td className="font-mono-code" style={{ color: "#ff8c93" }}>
                        {row.score.toFixed(6)}
                      </td>
                      <td className="font-mono-code">
                        {row.actualLabel === null ? "Unlabeled" : row.actualLabel === 1 ? "Attack/Anomaly" : "Normal"}
                      </td>
                      <td>
                        <button
                          className="nf-btn-ghost"
                          style={{ padding: "5px 10px", fontSize: "0.75rem" }}
                          onClick={() => handleLogFlaggedIncident(row)}
                        >
                          <PlusCircle size={14} /> Log Incident
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
