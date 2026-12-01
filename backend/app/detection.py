"""ML Detection API router for IEC-104 (Isolation Forest) and IEC 61850-PTP (Random Forest)."""

from __future__ import annotations

import json
import math
from functools import lru_cache
from typing import Any

import joblib
import numpy as np
import pandas as pd
from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .config import (
    DATA_DIR,
    DEFAULT_IEC61850_THRESHOLD,
    IEC104_FEATURES,
    IEC61850_FEATURES,
    MAX_BATCH_SIZE,
    MODELS_DIR,
    REGISTRY_PATH,
)

router = APIRouter(prefix="/api/detection", tags=["Detection"])


class DetectionBatchRequest(BaseModel):
    records: list[dict[str, Any]] = Field(..., description="Up to 100 feature records")
    threshold: float | None = Field(
        default=None,
        description="Optional classification threshold (IEC 61850-PTP only; defaults to 0.40)",
    )


@lru_cache(maxsize=4)
def _load_model(filename: str) -> Any:
    path = MODELS_DIR / filename
    if not path.exists():
        raise FileNotFoundError(f"Model file missing: {path}")
    return joblib.load(path)


def _load_registry() -> dict[str, Any]:
    if REGISTRY_PATH.exists():
        with open(REGISTRY_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def validate_and_build_dataframe(
    records: list[dict[str, Any]], expected_features: list[str]
) -> pd.DataFrame:
    """Validate batch size, required feature columns, and finite numeric values."""
    if not records:
        raise HTTPException(status_code=400, detail="Request contains 0 records.")
    if len(records) > MAX_BATCH_SIZE:
        raise HTTPException(
            status_code=400,
            detail=f"Batch size {len(records)} exceeds limit of {MAX_BATCH_SIZE} records per request.",
        )

    first_keys = set(records[0].keys())
    missing = [f for f in expected_features if f not in first_keys]
    if missing:
        preview = ", ".join(missing[:8])
        suffix = f" (+{len(missing) - 8} more)" if len(missing) > 8 else ""
        raise HTTPException(
            status_code=400,
            detail=f"Missing {len(missing)} required feature column(s): {preview}{suffix}",
        )

    rows: list[list[float]] = []
    for row_idx, rec in enumerate(records):
        row_missing = [f for f in expected_features if f not in rec]
        if row_missing:
            raise HTTPException(
                status_code=400,
                detail=f"Row {row_idx} is missing required feature(s): {', '.join(row_missing[:5])}",
            )
        row_vals: list[float] = []
        for feat in expected_features:
            raw = rec.get(feat)
            if raw is None or raw == "":
                raise HTTPException(
                    status_code=400,
                    detail=f"Row {row_idx}, feature '{feat}' is empty or null.",
                )
            try:
                val = float(raw)
            except (TypeError, ValueError) as exc:
                raise HTTPException(
                    status_code=400,
                    detail=f"Row {row_idx}, feature '{feat}' has non-numeric value '{raw}'.",
                ) from exc
            if not math.isfinite(val):
                raise HTTPException(
                    status_code=400,
                    detail=f"Row {row_idx}, feature '{feat}' must be finite (got {raw}).",
                )
            row_vals.append(val)
        rows.append(row_vals)

    return pd.DataFrame(rows, columns=expected_features)


@router.get("/models")
def list_models() -> dict[str, Any]:
    """Return available detection models, feature contracts, and registry metrics."""
    registry = _load_registry()
    model_files = sorted(p.name for p in MODELS_DIR.glob("*.joblib")) if MODELS_DIR.exists() else []
    return {
        "max_batch_size": MAX_BATCH_SIZE,
        "available_joblib_files": model_files,
        "iec104": {
            "model_file": "iec104_isolation_forest.joblib",
            "model_type": "IsolationForest",
            "expected_feature_count": len(IEC104_FEATURES),
            "features": IEC104_FEATURES,
            "prediction_contract": {"-1": "Anomaly", "1": "Normal"},
            "outputs_probability": False,
            "score_note": "Isolation Forest outputs anomaly decision scores, not attack probabilities.",
            "baseline_metrics": registry.get("iec104", {}).get("metrics_on_sample_eval"),
        },
        "iec61850_ptp": {
            "model_file": "iec61850_ptp_random_forest.joblib",
            "model_type": "RandomForestClassifier",
            "expected_feature_count": len(IEC61850_FEATURES),
            "features": IEC61850_FEATURES,
            "class_labels": {"0": "Normal", "1": "PTP Attack"},
            "classification_threshold": DEFAULT_IEC61850_THRESHOLD,
            "outputs_probability": True,
            "baseline_metrics": registry.get("iec61850_ptp", {}).get("metrics_on_sample_eval"),
        },
        "dataset_note": registry.get(
            "dataset_note",
            "Offline demonstration models & captures; not connected to live grid telemetry.",
        ),
    }


@router.get("/sample-csv/{protocol}")
def download_sample_csv(protocol: str) -> FileResponse:
    """Serve built-in evaluation CSVs so operators can test detection end-to-end."""
    proto = protocol.lower()
    mapping = {
        "iec104": DATA_DIR / "iec104_sample_eval.csv",
        "iec61850": DATA_DIR / "iec61850_ptp_sample_eval.csv",
        "iec61850-ptp": DATA_DIR / "iec61850_ptp_sample_eval.csv",
        "malformed": DATA_DIR / "malformed_test_sample.csv",
    }
    path = mapping.get(proto)
    if path is None or not path.exists():
        raise HTTPException(status_code=404, detail=f"Sample CSV for '{protocol}' not found.")
    return FileResponse(path, media_type="text/csv", filename=path.name)


@router.post("/iec104")
def detect_iec104(payload: DetectionBatchRequest) -> dict[str, Any]:
    """Run Isolation Forest anomaly detection on up to 100 IEC-104 flow records."""
    df = validate_and_build_dataframe(payload.records, IEC104_FEATURES)
    model = _load_model("iec104_isolation_forest.joblib")

    preds = model.predict(df)
    scores = model.decision_function(df)

    results: list[dict[str, Any]] = []
    anomaly_count = 0
    for idx, (pred, score) in enumerate(zip(preds, scores)):
        pred_int = int(pred)
        is_anomaly = pred_int == -1
        if is_anomaly:
            anomaly_count += 1
        results.append(
            {
                "record_index": idx,
                "prediction_value": pred_int,
                "prediction_label": "Anomaly" if is_anomaly else "Normal",
                "is_anomaly": is_anomaly,
                "anomaly_score": round(float(score), 6),
                "score_type": "isolation_forest_decision_score",
                "note": "Lower/negative decision score indicates stronger anomaly; not a probability.",
            }
        )

    return {
        "protocol": "IEC-104",
        "model_used": "iec104_isolation_forest.joblib",
        "total_records": len(results),
        "anomaly_count": anomaly_count,
        "normal_count": len(results) - anomaly_count,
        "outputs_probability": False,
        "predictions": results,
    }


@router.post("/iec61850")
def detect_iec61850(payload: DetectionBatchRequest) -> dict[str, Any]:
    """Run Random Forest PTP attack classification on up to 100 IEC 61850-PTP records."""
    threshold = (
        DEFAULT_IEC61850_THRESHOLD
        if payload.threshold is None
        else float(payload.threshold)
    )
    if not (0.0 < threshold < 1.0):
        raise HTTPException(
            status_code=400,
            detail=f"Threshold must be strictly between 0 and 1 (got {threshold}).",
        )

    df = validate_and_build_dataframe(payload.records, IEC61850_FEATURES)
    model = _load_model("iec61850_ptp_random_forest.joblib")

    classes = [int(c) for c in model.classes_]
    if 0 not in classes or 1 not in classes:
        raise HTTPException(
            status_code=500,
            detail=f"Unexpected model class labels: {classes}",
        )
    idx_normal = classes.index(0)
    idx_attack = classes.index(1)

    probs = model.predict_proba(df)
    results: list[dict[str, Any]] = []
    attack_count = 0

    for idx, row_probs in enumerate(probs):
        p_normal = float(row_probs[idx_normal])
        p_attack = float(row_probs[idx_attack])
        is_attack = p_attack >= threshold
        if is_attack:
            attack_count += 1
        pred_val = 1 if is_attack else 0
        results.append(
            {
                "record_index": idx,
                "prediction_value": pred_val,
                "prediction_label": "PTP Attack" if is_attack else "Normal",
                "is_attack": is_attack,
                "attack_probability": round(p_attack, 6),
                "threshold_used": threshold,
                "classification_threshold": threshold,
                "class_labels": ["Normal", "PTP Attack"],
                "class_probabilities": {
                    "0": round(p_normal, 6),
                    "1": round(p_attack, 6),
                },
            }
        )

    return {
        "protocol": "IEC61850-PTP",
        "model_used": "iec61850_ptp_random_forest.joblib",
        "total_records": len(results),
        "attack_count": attack_count,
        "normal_count": len(results) - attack_count,
        "classification_threshold": threshold,
        "outputs_probability": True,
        "predictions": results,
    }
