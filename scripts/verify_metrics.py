"""Independent verification script for saved models, ROC-AUC/PR-AUC alignment, and SQLite DB."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import joblib
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_score,
    recall_score,
    roc_auc_score,
)

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from backend.app.config import (  # noqa: E402
    DB_BACKUP_PATH,
    DB_PATH,
    IEC104_FEATURES,
    IEC61850_FEATURES,
    MODELS_DIR,
)


def main() -> None:
    print("=== 1. Verifying SQLite Database & Backup ===")
    assert DB_PATH.exists(), f"Missing {DB_PATH}"
    assert DB_BACKUP_PATH.exists(), f"Missing {DB_BACKUP_PATH}"
    with sqlite3.connect(DB_PATH) as conn:
        total = conn.execute("SELECT COUNT(*) FROM soc_incidents").fetchone()[0]
        by_proto = dict(conn.execute("SELECT protocol, COUNT(*) FROM soc_incidents GROUP BY protocol").fetchall())
        by_sev = dict(conn.execute("SELECT severity, COUNT(*) FROM soc_incidents GROUP BY severity").fetchall())
        by_prio = dict(conn.execute("SELECT priority, COUNT(*) FROM soc_incidents GROUP BY priority").fetchall())
    print(f"Total incidents: {total}")
    print(f"By protocol: {by_proto}")
    print(f"By severity: {by_sev}")
    print(f"By priority: {by_prio}")

    print("\n=== 2. Verifying IEC 61850-PTP Model & ROC-AUC Alignment ===")
    df_61850 = pd.read_csv(ROOT_DIR / "data" / "iec61850_ptp_sample_eval.csv")
    rf = joblib.load(MODELS_DIR / "iec61850_ptp_random_forest.joblib")
    idx_att = list(rf.classes_).index(1)
    probs = rf.predict_proba(df_61850[IEC61850_FEATURES])[:, idx_att]
    y_true = df_61850["Label"].astype(int).to_numpy()
    preds = (probs >= 0.40).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, preds).ravel()
    roc_auc = roc_auc_score(y_true, probs)
    ap = average_precision_score(y_true, probs)
    print(f"Rows: {len(df_61850)}, Actual attacks: {int(y_true.sum())}")
    print(f"Threshold 0.40 -> TN={tn}, FP={fp}, FN={fn}, TP={tp}")
    print(f"Precision={precision_score(y_true, preds):.4f}, Recall={recall_score(y_true, preds):.4f}")
    print(f"ROC-AUC={roc_auc:.6f}, Average Precision={ap:.6f}")

    print("\n=== 3. Verifying IEC-104 Isolation Forest ===")
    df_104 = pd.read_csv(ROOT_DIR / "data" / "iec104_sample_eval.csv")
    iso = joblib.load(MODELS_DIR / "iec104_isolation_forest.joblib")
    iso_preds = iso.predict(df_104[IEC104_FEATURES])
    iso_scores = iso.decision_function(df_104[IEC104_FEATURES])
    print(f"Rows: {len(df_104)}, Predicted anomalies (-1): {int((iso_preds == -1).sum())}")
    print(f"Score range: [{iso_scores.min():.4f}, {iso_scores.max():.4f}]")


if __name__ == "__main__":
    main()
