"""End-to-end backend verification tests for PRJ_223 Power Sector SOC."""

from __future__ import annotations

import asyncio
import io
import sys
from pathlib import Path

import pandas as pd
import pytest
from fastapi import HTTPException, UploadFile
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT_DIR))

from backend.app.detection import (  # noqa: E402
    DetectionBatchRequest,
    detect_iec104,
    detect_iec61850,
    list_models,
)
from backend.app.incidents import (  # noqa: E402
    CreateIncidentFromDetection,
    IncidentStatusUpdate,
    create_incident_from_detection,
    get_incident,
    get_incidents_summary,
    list_incidents,
    update_incident_status,
)
from backend.app.llm_review import (  # noqa: E402
    FollowUpRequest,
    TextReviewRequest,
    explain_incident,
    review_follow_up,
    review_pasted_dataset,
    review_uploaded_file,
)
from backend.app.main import health_check  # noqa: E402


def test_health_and_models_contract():
    h = health_check()
    assert h["status"] == "ok"
    assert h["project_id"] == "PRJ_223"

    data = list_models()
    assert data["iec104"]["expected_feature_count"] == 72
    assert data["iec104"]["outputs_probability"] is False
    assert data["iec61850_ptp"]["expected_feature_count"] == 15
    assert data["iec61850_ptp"]["classification_threshold"] == 0.40
    assert data["iec61850_ptp"]["outputs_probability"] is True


def test_incidents_summary_pagination_and_status():
    s = get_incidents_summary()
    assert s["total_incidents"] >= 44
    assert "IEC-104" in s["by_protocol"]
    assert "IEC61850-PTP" in s["by_protocol"]

    page_data = list_incidents(
        protocol="IEC61850-PTP",
        severity=None,
        priority=None,
        status=None,
        attack_type=None,
        search=None,
        page=1,
        page_size=10,
    )
    assert page_data["total"] >= 2
    assert all(item["protocol"] == "IEC61850-PTP" for item in page_data["items"])

    first_id = page_data["items"][0]["id"]
    detail = get_incident(first_id)
    assert detail["id"] == first_id
    ai_exp = explain_incident(first_id)
    assert "AI Analyst Briefing" in ai_exp["explanation_markdown"]

    orig_status = detail["status"]
    updated = update_incident_status(first_id, IncidentStatusUpdate(status="Investigating"))
    assert updated["status"] == "Investigating"
    update_incident_status(first_id, IncidentStatusUpdate(status=orig_status))


def test_iec61850_batch_and_roc_pr_consistency():
    df = pd.read_csv(ROOT_DIR / "data" / "iec61850_ptp_sample_eval.csv")
    feature_cols = [c for c in df.columns if c != "Label"]
    y_true = df["Label"].astype(int).tolist()

    all_probs: list[float] = []
    for start in range(0, len(df), 100):
        chunk = df.iloc[start : start + 100][feature_cols].to_dict(orient="records")
        body = detect_iec61850(DetectionBatchRequest(records=chunk, threshold=0.40))
        assert body["total_records"] == len(chunk)
        for idx, pred in enumerate(body["predictions"]):
            assert pred["record_index"] == idx
            assert pred["is_attack"] == (pred["attack_probability"] >= 0.40)
            assert pred["prediction_value"] == (1 if pred["is_attack"] else 0)
            all_probs.append(pred["attack_probability"])

    assert len(all_probs) == len(y_true)
    roc = roc_auc_score(y_true, all_probs)
    ap = average_precision_score(y_true, all_probs)
    assert 0.90 < roc < 1.0
    assert 0.85 < ap <= 1.0


def test_iec104_detection_and_malformed_validation():
    df_104 = pd.read_csv(ROOT_DIR / "data" / "iec104_sample_eval.csv")
    feature_cols = [c for c in df_104.columns if c != "Label"]
    sample_records = df_104.head(20)[feature_cols].to_dict(orient="records")

    body = detect_iec104(DetectionBatchRequest(records=sample_records))
    assert body["outputs_probability"] is False
    assert all(p["prediction_value"] in (-1, 1) for p in body["predictions"])

    # Batch > 100 must raise HTTP 400
    too_many = df_104.head(101)[feature_cols].to_dict(orient="records")
    with pytest.raises(HTTPException) as exc_info:
        detect_iec104(DetectionBatchRequest(records=too_many))
    assert exc_info.value.status_code == 400

    # Malformed CSV records must raise HTTP 400
    bad_df = pd.read_csv(ROOT_DIR / "data" / "malformed_test_sample.csv")
    bad_records = bad_df.to_dict(orient="records")
    with pytest.raises(HTTPException) as bad_exc:
        detect_iec61850(DetectionBatchRequest(records=bad_records))
    assert bad_exc.value.status_code == 400


def test_llm_dataset_upload_pasted_and_followup():
    csv_text = (ROOT_DIR / "data" / "iec61850_ptp_sample_eval.csv").read_text(encoding="utf-8")
    payload = review_pasted_dataset(
        TextReviewRequest(
            dataset_name="iec61850_ptp_sample_eval.csv",
            content=csv_text,
            protocol_hint="auto",
            threshold=0.40,
            operator_question="What are the highest risk rows?",
        )
    )
    assert payload["review_id"] >= 1
    ev = payload["evidence_summary"]
    assert ev["detected_protocol"] == "IEC61850-PTP"
    assert ev["flagged_records"] > 0
    assert ev["ground_truth_summary"]["label_column_present"] is True

    follow = review_follow_up(
        FollowUpRequest(
            review_id=payload["review_id"],
            question="What actions should we take under CEA 2021?",
        )
    )
    assert "CEA" in follow["answer"] or "Recommended" in follow["answer"]

    # Also test pasted OT log text ingestion
    pasted = review_pasted_dataset(
        TextReviewRequest(
            dataset_name="ot_syslog.log",
            content="ALERT: Rogue PTP grandmaster spoof detected\nWARN: Portscan on 2404",
            operator_question="Summarize risk",
        )
    )
    assert pasted["evidence_summary"]["flagged_records"] == 2
