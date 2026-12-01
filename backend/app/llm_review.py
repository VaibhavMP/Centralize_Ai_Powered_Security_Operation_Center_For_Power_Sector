"""Dataset/File Ingestion & LLM Security Review Engine (with grounded fallback)."""

from __future__ import annotations

import io
import json
import os
import re
from datetime import datetime, timezone
from typing import Any

import httpx
import numpy as np
import pandas as pd
from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field

from .config import (
    CEA_GUIDELINES,
    DEFAULT_IEC61850_THRESHOLD,
    GEMINI_API_KEY,
    IEC104_FEATURES,
    IEC61850_FEATURES,
    MAX_REVIEW_ROWS,
    MAX_UPLOAD_BYTES,
    OPENAI_API_KEY,
)
from .database import get_db
from .detection import _load_model

router = APIRouter(prefix="/api/llm", tags=["LLM Security Review"])


class TextReviewRequest(BaseModel):
    dataset_name: str = Field(default="pasted_dataset.csv")
    content: str = Field(..., min_length=1)
    protocol_hint: str = Field(default="auto")
    threshold: float = Field(default=DEFAULT_IEC61850_THRESHOLD)
    operator_question: str = Field(default="")
    provider: str = Field(default="auto")
    api_key: str | None = Field(default=None)


class FollowUpRequest(BaseModel):
    review_id: int
    question: str = Field(..., min_length=2, max_length=1500)
    provider: str = Field(default="auto")
    api_key: str | None = Field(default=None)


def _parse_uploaded_content(filename: str, raw_bytes: bytes) -> tuple[str, pd.DataFrame | None, list[str]]:
    """Safely parse CSV, JSON, or plain-text OT log files without executing anything."""
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MB safety limit.",
        )
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        raise HTTPException(status_code=400, detail="Uploaded file or pasted dataset is empty.")

    lower = filename.lower()
    if lower.endswith(".json"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                df = pd.DataFrame(parsed)
                return "json_table", df.head(MAX_REVIEW_ROWS), []
            if isinstance(parsed, dict):
                if "records" in parsed and isinstance(parsed["records"], list):
                    df = pd.DataFrame(parsed["records"])
                    return "json_table", df.head(MAX_REVIEW_ROWS), []
                df = pd.DataFrame([parsed])
                return "json_table", df, []
        except json.JSONDecodeError:
            pass

    # Try CSV parsing if commas/tabs look tabular or filename ends with .csv
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) > MAX_REVIEW_ROWS:
        lines = lines[:MAX_REVIEW_ROWS]

    if lower.endswith(".csv") or (len(lines) >= 2 and ("," in lines[0] or "\t" in lines[0])):
        try:
            sep = "\t" if ("\t" in lines[0] and "," not in lines[0]) else ","
            df = pd.read_csv(io.StringIO("\n".join(lines)), sep=sep)
            if len(df.columns) >= 2:
                return "csv", df, []
        except Exception:
            pass

    return "log_lines", None, lines


def _analyze_tabular_dataset(
    df: pd.DataFrame,
    protocol_hint: str,
    threshold: float,
) -> dict[str, Any]:
    """Inspect columns, run matching ML model if schema fits, and compute grounded statistics."""
    cols = set(df.columns.astype(str))
    has_iec61850 = all(f in cols for f in IEC61850_FEATURES)
    has_iec104 = all(f in cols for f in IEC104_FEATURES)

    detected_protocol = "Generic OT / CSV Telemetry"
    if protocol_hint == "iec61850" or (protocol_hint == "auto" and has_iec61850):
        detected_protocol = "IEC61850-PTP"
    elif protocol_hint == "iec104" or (protocol_hint == "auto" and has_iec104):
        detected_protocol = "IEC-104"

    total_rows = int(len(df))
    missing_values_total = int(df.isna().sum().sum())
    sample_cap = min(total_rows, 2000)
    df_slice = df.iloc[:sample_cap].copy()

    flagged_samples: list[dict[str, Any]] = []
    flagged_count = 0
    model_used = "Statistical Schema & Heuristic Triage"
    score_note = "Descriptive statistics computed directly on uploaded columns."
    validation_errors: list[str] = []
    ground_truth_summary: dict[str, Any] | None = None

    if detected_protocol == "IEC61850-PTP":
        if not has_iec61850:
            missing_cols = [f for f in IEC61850_FEATURES if f not in cols]
            validation_errors.append(
                f"Missing {len(missing_cols)} required IEC 61850-PTP features: {', '.join(missing_cols[:8])}"
            )
        else:
            model_used = "iec61850_ptp_random_forest.joblib (RandomForestClassifier)"
            score_note = f"Using predict_proba class-1 attack probability at threshold {threshold:.2f}."
            numeric_df = df_slice[IEC61850_FEATURES].apply(pd.to_numeric, errors="coerce")
            bad_rows = int(numeric_df.isna().any(axis=1).sum())
            if bad_rows:
                validation_errors.append(f"{bad_rows} row(s) had non-numeric/missing values and were coerced/skipped.")
            valid_mask = ~numeric_df.isna().any(axis=1)
            valid_df = numeric_df[valid_mask]
            if len(valid_df) > 0:
                model = _load_model("iec61850_ptp_random_forest.joblib")
                classes = [int(c) for c in model.classes_]
                idx_att = classes.index(1)
                probs = model.predict_proba(valid_df)[:, idx_att]
                is_att = probs >= threshold
                flagged_count = int(is_att.sum())
                valid_indices = valid_df.index.tolist()

                ranked = sorted(
                    zip(valid_indices, probs, is_att),
                    key=lambda x: x[1],
                    reverse=True,
                )
                for row_idx, prob, flag in ranked[:8]:
                    if flag or len(flagged_samples) < 3:
                        row = valid_df.loc[row_idx]
                        flagged_samples.append(
                            {
                                "record_index": int(row_idx),
                                "verdict": "PTP Attack" if flag else "Normal (Borderline)",
                                "attack_probability": round(float(prob), 4),
                                "frame_time_relative": round(float(row["frame.time_relative"]), 3),
                                "ptp_correction_ns": round(float(row["ptp.v2.correction.ns"]), 2),
                                "pkt_rate_1s": round(float(row["pkt_rate_1s"]), 2),
                            }
                        )

                if "Label" in df_slice.columns:
                    y_true = pd.to_numeric(df_slice.loc[valid_mask, "Label"], errors="coerce").dropna()
                    if len(y_true) == len(valid_df):
                        y_arr = y_true.astype(int).to_numpy()
                        tp = int(((y_arr == 1) & is_att).sum())
                        fp = int(((y_arr == 0) & is_att).sum())
                        fn = int(((y_arr == 1) & (~is_att)).sum())
                        tn = int(((y_arr == 0) & (~is_att)).sum())
                        ground_truth_summary = {
                            "label_column_present": True,
                            "actual_attacks": int((y_arr == 1).sum()),
                            "actual_normal": int((y_arr == 0).sum()),
                            "tp": tp,
                            "fp": fp,
                            "fn": fn,
                            "tn": tn,
                        }

    elif detected_protocol == "IEC-104":
        if not has_iec104:
            missing_cols = [f for f in IEC104_FEATURES if f not in cols]
            validation_errors.append(
                f"Missing {len(missing_cols)} required IEC-104 features: {', '.join(missing_cols[:8])}"
            )
        else:
            model_used = "iec104_isolation_forest.joblib (IsolationForest)"
            score_note = "Isolation Forest outputs anomaly decision scores (-1=Anomaly, +1=Normal); NOT attack probabilities."
            numeric_df = df_slice[IEC104_FEATURES].apply(pd.to_numeric, errors="coerce")
            bad_rows = int(numeric_df.isna().any(axis=1).sum())
            if bad_rows:
                validation_errors.append(f"{bad_rows} row(s) had non-numeric/missing values and were skipped.")
            valid_mask = ~numeric_df.isna().any(axis=1)
            valid_df = numeric_df[valid_mask]
            if len(valid_df) > 0:
                model = _load_model("iec104_isolation_forest.joblib")
                preds = model.predict(valid_df)
                scores = model.decision_function(valid_df)
                is_anom = preds == -1
                flagged_count = int(is_anom.sum())
                valid_indices = valid_df.index.tolist()

                ranked = sorted(
                    zip(valid_indices, preds, scores),
                    key=lambda x: x[2],
                )
                for row_idx, pred, sc in ranked[:8]:
                    row = valid_df.loc[row_idx]
                    flagged_samples.append(
                        {
                            "record_index": int(row_idx),
                            "verdict": "Anomaly (-1)" if int(pred) == -1 else "Normal (+1)",
                            "anomaly_score": round(float(sc), 4),
                            "dst_port": int(row["Dst Port"]),
                            "flow_bytes_per_s": round(float(row["Flow Bytes/s"]), 2),
                            "syn_flag_count": int(row["SYN Flag Count"]),
                        }
                    )

                if "Label" in df_slice.columns:
                    y_true = pd.to_numeric(df_slice.loc[valid_mask, "Label"], errors="coerce").dropna()
                    if len(y_true) == len(valid_df):
                        y_arr = y_true.astype(int).to_numpy()
                        actual_anom = (y_arr == -1) | (y_arr == 1 if set(np.unique(y_arr)).issubset({0, 1}) else False)
                        if set(np.unique(y_arr)).issubset({-1, 1}):
                            actual_anom = y_arr == -1
                        tp = int((actual_anom & is_anom).sum())
                        fp = int((~actual_anom & is_anom).sum())
                        fn = int((actual_anom & (~is_anom)).sum())
                        tn = int((~actual_anom & (~is_anom)).sum())
                        ground_truth_summary = {
                            "label_column_present": True,
                            "actual_anomalies": int(actual_anom.sum()),
                            "tp": tp,
                            "fp": fp,
                            "fn": fn,
                            "tn": tn,
                        }
    else:
        # Generic CSV / JSON tabular triage (numeric z-score outliers + keyword flags)
        numeric_cols = df_slice.select_dtypes(include=[np.number]).columns.tolist()
        if numeric_cols:
            sub = df_slice[numeric_cols].copy()
            stds = sub.std(ddof=0).replace(0, np.nan)
            z_scores = ((sub - sub.mean()) / stds).abs().max(axis=1).fillna(0.0)
            outlier_mask = z_scores > 3.0
            flagged_count = int(outlier_mask.sum())
            for row_idx in z_scores.sort_values(ascending=False).head(6).index:
                flagged_samples.append(
                    {
                        "record_index": int(row_idx),
                        "verdict": "Statistical Outlier (|z|>3)" if z_scores.loc[row_idx] > 3.0 else "Baseline Sample",
                        "max_z_score": round(float(z_scores.loc[row_idx]), 3),
                        "preview": {k: str(df_slice.loc[row_idx, k])[:40] for k in list(df_slice.columns)[:4]},
                    }
                )
        else:
            suspicious_re = re.compile(r"(attack|anomaly|flood|mitm|scan|fuzzy|error|denied|drop|malformed|fail)", re.I)
            for idx, row in df_slice.iterrows():
                joined = " ".join(str(v) for v in row.values)
                if suspicious_re.search(joined):
                    flagged_count += 1
                    if len(flagged_samples) < 8:
                        flagged_samples.append(
                            {
                                "record_index": int(idx),
                                "verdict": "Suspicious Pattern Match",
                                "preview": {k: str(row[k])[:40] for k in list(df_slice.columns)[:4]},
                            }
                        )

    numeric_stats: dict[str, dict[str, float]] = {}
    for col in df_slice.select_dtypes(include=[np.number]).columns[:6]:
        series = df_slice[col].dropna()
        if len(series) > 0:
            numeric_stats[str(col)] = {
                "min": round(float(series.min()), 3),
                "mean": round(float(series.mean()), 3),
                "max": round(float(series.max()), 3),
            }

    return {
        "detected_protocol": detected_protocol,
        "total_rows_uploaded": total_rows,
        "rows_analyzed": sample_cap,
        "column_count": int(len(df.columns)),
        "columns_preview": [str(c) for c in list(df.columns)[:12]],
        "missing_values_total": missing_values_total,
        "model_used": model_used,
        "score_note": score_note,
        "flagged_records": flagged_count,
        "flagged_rate_pct": round((flagged_count / max(1, sample_cap)) * 100.0, 2),
        "flagged_samples": flagged_samples,
        "numeric_stats": numeric_stats,
        "ground_truth_summary": ground_truth_summary,
        "validation_errors": validation_errors,
    }


def _analyze_log_lines(lines: list[str]) -> dict[str, Any]:
    """Analyze unstructured OT/SOC log lines safely."""
    patterns = {
        "mitm_or_spoof": re.compile(r"(mitm|arp spoof|rogue master|grandmaster|spoof)", re.I),
        "flood_or_dos": re.compile(r"(flood|ddos|syn|rate limit|burst|starvation)", re.I),
        "recon_or_scan": re.compile(r"(portscan|scan|probe|unauthorized port|2404)", re.I),
        "malformed_or_fuzzy": re.compile(r"(fuzzy|malformed|invalid asdu|checksum|corrupt)", re.I),
        "auth_or_access": re.compile(r"(denied|unauthorized|failed login|rejected|drop)", re.I),
    }

    matches_by_cat: dict[str, int] = {k: 0 for k in patterns}
    flagged_samples: list[dict[str, Any]] = []
    flagged_count = 0

    for idx, line in enumerate(lines):
        hit_cats = [name for name, rx in patterns.items() if rx.search(line)]
        if hit_cats:
            flagged_count += 1
            for c in hit_cats:
                matches_by_cat[c] += 1
            if len(flagged_samples) < 8:
                flagged_samples.append(
                    {
                        "record_index": idx,
                        "verdict": ", ".join(hit_cats),
                        "line_excerpt": line[:180],
                    }
                )

    return {
        "detected_protocol": "Unstructured OT / Security Log",
        "total_rows_uploaded": len(lines),
        "rows_analyzed": len(lines),
        "column_count": 1,
        "columns_preview": ["raw_log_line"],
        "missing_values_total": 0,
        "model_used": "Power-Sector Log Signature & Keyword Triage",
        "score_note": "Deterministic pattern matching over imported log lines.",
        "flagged_records": flagged_count,
        "flagged_rate_pct": round((flagged_count / max(1, len(lines))) * 100.0, 2),
        "category_counts": matches_by_cat,
        "flagged_samples": flagged_samples,
        "numeric_stats": {},
        "ground_truth_summary": None,
        "validation_errors": [],
    }


def _build_grounded_local_review(
    file_name: str,
    evidence: dict[str, Any],
    operator_question: str = "",
) -> dict[str, Any]:
    """Generate a thorough, strictly evidence-grounded SOC review without external API calls."""
    proto = evidence["detected_protocol"]
    total = evidence["rows_analyzed"]
    flagged = evidence["flagged_records"]
    rate = evidence["flagged_rate_pct"]
    cea_ref = CEA_GUIDELINES.get(proto, CEA_GUIDELINES["GENERAL"])

    if flagged == 0 and not evidence.get("validation_errors"):
        risk_level = "LOW"
    elif rate >= 15.0 or flagged >= 25:
        risk_level = "CRITICAL"
    elif flagged >= 5 or rate >= 2.0:
        risk_level = "HIGH"
    else:
        risk_level = "MEDIUM"

    executive_summary = (
        f"Analyzed {total:,} record(s) from '{file_name}' classified as {proto} using "
        f"{evidence['model_used']}. Detected {flagged:,} flagged record(s) ({rate:.2f}% of analyzed records). "
        f"Overall triage risk level: {risk_level}."
    )

    findings: list[str] = [
        f"Protocol & Schema Triage: Detected {proto} across {evidence['column_count']} column(s). {evidence['score_note']}",
        f"Flagged Volume: {flagged:,} of {total:,} analyzed rows triggered the detection criteria.",
    ]

    if evidence.get("validation_errors"):
        findings.append(
            "Input Validation Warnings: " + " | ".join(evidence["validation_errors"])
        )

    gt = evidence.get("ground_truth_summary")
    if gt:
        findings.append(
            f"Ground-Truth Alignment (Label column present): TP={gt['tp']}, FP={gt['fp']}, FN={gt['fn']}, TN={gt['tn']}."
        )

    if evidence["flagged_samples"]:
        top = evidence["flagged_samples"][0]
        findings.append(
            f"Top Flagged Sample: Record #{top['record_index']} ({top['verdict']}) -> {json.dumps(top)}"
        )

    if proto == "IEC61850-PTP":
        actions = [
            "Verify PTP Grandmaster clock identity and domain numbers on the affected substation process bus.",
            "Compare frame.time_delta and ptp.v2.correction.ns spikes in the flagged indices against relay drift logs.",
            "Note model limitation: Random Forest relies significantly on timing features (e.g., frame.time_relative); validate against physical substation maintenance schedules before isolating relays.",
            f"Compliance alignment: {cea_ref}",
        ]
    elif proto == "IEC-104":
        actions = [
            "Inspect flagged TCP/2404 flows (and anomalous non-2404 Dst Port scans) in offline PCAP before blocking RTU peers.",
            "Remember Isolation Forest scores are anomaly decision scores, not calibrated attack probabilities.",
            "Enforce strict RTU/MTU IP allowlisting across the OT-DMZ boundary firewall.",
            f"Compliance alignment: {cea_ref}",
        ]
    else:
        actions = [
            "Review flagged record indices and statistical outliers against known OT engineering change windows.",
            "If this file represents IEC-104 (72 features) or IEC 61850-PTP (15 features), ensure exact required headers are included for ML model scoring.",
            f"Compliance alignment: {cea_ref}",
        ]

    answer_to_question = ""
    if operator_question.strip():
        q = operator_question.strip()
        answer_to_question = (
            f"\n\n### Response to Operator Query\n"
            f"**Question:** {q}\n\n"
            f"Based strictly on the inspected evidence for `{file_name}`: "
            f"{flagged} record(s) out of {total} were flagged under `{proto}`. "
            + (
                f"Highest-priority sample is record #{evidence['flagged_samples'][0]['record_index']} "
                f"({json.dumps(evidence['flagged_samples'][0])}). "
                if evidence["flagged_samples"]
                else "No individual anomalous records were flagged in this slice. "
            )
            + "All findings reflect offline file inspection only; confirm physical OT state before taking grid isolation actions."
        )

    markdown = (
        f"## Executive Threat Assessment ({risk_level})\n"
        f"{executive_summary}\n\n"
        f"### Key Evidence Findings\n"
        + "\n".join(f"- {item}" for item in findings)
        + "\n\n### Recommended Defensive Actions (CEA 2021 Aligned)\n"
        + "\n".join(f"{i}. {act}" for i, act in enumerate(actions, start=1))
        + answer_to_question
    )

    return {
        "analysis_mode": "grounded_local_analyst",
        "risk_level": risk_level,
        "executive_summary": executive_summary,
        "findings": findings,
        "recommended_actions": actions,
        "cea_compliance": cea_ref,
        "full_markdown": markdown,
    }


def _call_external_llm(
    file_name: str,
    evidence: dict[str, Any],
    operator_question: str,
    provider: str,
    api_key: str | None,
) -> dict[str, Any] | None:
    """Optionally call Gemini or OpenAI API with strict grounded evidence."""
    chosen_gemini = (api_key if provider == "gemini" else "") or GEMINI_API_KEY
    chosen_openai = (api_key if provider == "openai" else "") or OPENAI_API_KEY
    if provider == "auto" and api_key:
        if api_key.startswith("AIza"):
            chosen_gemini = api_key
        else:
            chosen_openai = api_key

    if not chosen_gemini and not chosen_openai:
        return None

    system_prompt = (
        "You are a Power-Sector OT/ICS Security Operations Centre (SOC) AI Analyst aligned with "
        "Central Electricity Authority (CEA) Cyber Security Guidelines 2021. "
        "STRICT RULE: Only cite numbers, record indices, feature values, and findings present in the provided JSON evidence. "
        "Never invent incidents, IPs, or live grid telemetry. Clearly distinguish ML model outputs from AI interpretation. "
        "Provide concise markdown sections: Executive Assessment, Evidence Findings, Recommended Defensive Actions, and Operator Query Answer (if asked)."
    )
    user_prompt = (
        f"Uploaded file: {file_name}\n"
        f"Operator question: {operator_question or 'Provide a complete security triage review of this dataset.'}\n"
        f"Verified ML & Statistical Evidence JSON:\n{json.dumps(evidence, indent=2)}"
    )

    try:
        if chosen_gemini and (provider in ("auto", "gemini")):
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={chosen_gemini}"
            resp = httpx.post(
                url,
                json={
                    "contents": [{"parts": [{"text": f"{system_prompt}\n\n{user_prompt}"}]}],
                    "generationConfig": {"temperature": 0.2, "maxOutputTokens": 900},
                },
                timeout=20.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                text = data["candidates"][0]["content"]["parts"][0]["text"]
                local = _build_grounded_local_review(file_name, evidence, operator_question)
                local["analysis_mode"] = "gemini_llm"
                local["full_markdown"] = text
                return local

        if chosen_openai and (provider in ("auto", "openai")):
            resp = httpx.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {chosen_openai}"},
                json={
                    "model": "gpt-4o-mini",
                    "temperature": 0.2,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                },
                timeout=20.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                text = data["choices"][0]["message"]["content"]
                local = _build_grounded_local_review(file_name, evidence, operator_question)
                local["analysis_mode"] = "openai_llm"
                local["full_markdown"] = text
                return local
    except Exception:
        return None

    return None


def _persist_review(file_name: str, evidence: dict[str, Any], review: dict[str, Any]) -> int:
    now = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO analysis_runs (
                created_at, run_type, file_name, protocol, total_records,
                flagged_records, summary_json, llm_review_markdown
            ) VALUES (?, 'llm_dataset_review', ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                file_name,
                evidence["detected_protocol"],
                evidence["rows_analyzed"],
                evidence["flagged_records"],
                json.dumps(evidence),
                review["full_markdown"],
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


@router.post("/review-dataset")
async def review_uploaded_file(
    file: UploadFile = File(...),
    protocol_hint: str = Form(default="auto"),
    threshold: float = Form(default=DEFAULT_IEC61850_THRESHOLD),
    operator_question: str = Form(default=""),
    provider: str = Form(default="auto"),
    api_key: str = Form(default=""),
) -> dict[str, Any]:
    """Ingest an uploaded CSV/JSON/Log dataset, run ML/statistical triage, and return LLM review."""
    raw = await file.read()
    filename = file.filename or "uploaded_dataset.csv"
    kind, df, lines = _parse_uploaded_content(filename, raw)

    if df is not None:
        evidence = _analyze_tabular_dataset(df, protocol_hint, threshold)
    else:
        evidence = _analyze_log_lines(lines)

    evidence["input_format"] = kind
    review = _call_external_llm(filename, evidence, operator_question, provider, api_key.strip() or None)
    if review is None:
        review = _build_grounded_local_review(filename, evidence, operator_question)

    review_id = _persist_review(filename, evidence, review)
    return {
        "review_id": review_id,
        "file_name": filename,
        "evidence_summary": evidence,
        "llm_review": review,
    }


@router.post("/review-text")
def review_pasted_dataset(payload: TextReviewRequest) -> dict[str, Any]:
    """Ingest pasted CSV, JSON, or raw log lines and return grounded LLM security review."""
    raw = payload.content.encode("utf-8")
    kind, df, lines = _parse_uploaded_content(payload.dataset_name, raw)

    if df is not None:
        evidence = _analyze_tabular_dataset(df, payload.protocol_hint, payload.threshold)
    else:
        evidence = _analyze_log_lines(lines)

    evidence["input_format"] = kind
    review = _call_external_llm(
        payload.dataset_name,
        evidence,
        payload.operator_question,
        payload.provider,
        payload.api_key,
    )
    if review is None:
        review = _build_grounded_local_review(payload.dataset_name, evidence, payload.operator_question)

    review_id = _persist_review(payload.dataset_name, evidence, review)
    return {
        "review_id": review_id,
        "file_name": payload.dataset_name,
        "evidence_summary": evidence,
        "llm_review": review,
    }


@router.post("/follow-up")
def review_follow_up(payload: FollowUpRequest) -> dict[str, Any]:
    """Answer follow-up operator questions inside the LLM Review Modal grounded in stored evidence."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM analysis_runs WHERE id = ?", (payload.review_id,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail=f"Review session {payload.review_id} not found.")

    evidence = json.loads(row["summary_json"])
    file_name = row["file_name"]
    ext = _call_external_llm(
        file_name, evidence, payload.question, payload.provider, payload.api_key
    )
    if ext is not None:
        return {"answer": ext["full_markdown"], "analysis_mode": ext["analysis_mode"]}

    q_lower = payload.question.lower()
    flagged = evidence.get("flagged_records", 0)
    total = evidence.get("rows_analyzed", 0)
    proto = evidence.get("detected_protocol", "Unknown")
    samples = evidence.get("flagged_samples", [])

    if any(k in q_lower for k in ["worst", "top", "which row", "record", "sample", "index"]):
        if samples:
            detail = "; ".join(
                f"Record #{s['record_index']} ({s.get('verdict')})" for s in samples[:4]
            )
            ans = f"In `{file_name}` ({proto}), the highest-risk flagged rows are: {detail}."
        else:
            ans = f"No rows in `{file_name}` were flagged as anomalous or malicious."
    elif any(k in q_lower for k in ["action", "mitigate", "contain", "fix", "recommend", "cea"]):
        local = _build_grounded_local_review(file_name, evidence)
        ans = "Recommended defensive actions:\n" + "\n".join(
            f"- {a}" for a in local["recommended_actions"]
        )
    elif any(k in q_lower for k in ["false positive", "threshold", "roc", "precision", "recall", "accuracy"]):
        gt = evidence.get("ground_truth_summary")
        if gt:
            ans = (
                f"Ground-truth evaluation on `{file_name}` yielded TP={gt['tp']}, FP={gt['fp']}, "
                f"FN={gt['fn']}, TN={gt['tn']}. Remember ROC-AUC evaluates ranking across all thresholds, "
                f"while confusion matrix counts depend on the chosen operating threshold."
            )
        else:
            ans = (
                f"No `Label` column was present in `{file_name}`, so supervised TP/FP/FN metrics cannot be computed. "
                f"{evidence.get('score_note', '')}"
            )
    else:
        ans = (
            f"Summary for `{file_name}` ({proto}): {flagged} flagged out of {total} analyzed records "
            f"({evidence.get('flagged_rate_pct', 0)}%). Model/engine used: {evidence.get('model_used')}. "
            f"CEA compliance mapping: {CEA_GUIDELINES.get(proto, CEA_GUIDELINES['GENERAL'])}."
        )

    return {"answer": ans, "analysis_mode": "grounded_local_analyst"}


@router.post("/explain-incident/{incident_id}")
def explain_incident(incident_id: int) -> dict[str, Any]:
    """Generate a grounded AI Security Analyst explanation for an existing SQLite incident."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM soc_incidents WHERE id = ?", (incident_id,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found.")

    inc = dict(row)
    evidence = json.loads(inc.get("evidence_json") or "{}")
    explanation = (
        f"### AI Analyst Briefing: {inc['incident_code']}\n"
        f"- **Observed Vector:** `{inc['attack_type']}` over **{inc['protocol']}** targeting `{inc['substation_zone']}`.\n"
        f"- **Model Signal vs Interpretation:** `{inc['model_used']}` emitted `{inc['score_type']}={inc['confidence_or_score']}`. "
        + (
            "This is a calibrated class-1 Random Forest attack probability."
            if inc["score_type"] == "attack_probability"
            else "This is an Isolation Forest anomaly decision score (not a calibrated probability)."
        )
        + f"\n- **Network Context:** Source `{inc['source_ip']}` -> Destination `{inc['destination_ip']}`.\n"
        f"- **Recommended Response:** {inc['recommended_action']}\n"
        f"- **Compliance Mapping:** {inc['cea_guideline_ref']}\n"
        f"- **Evidence Trace:** Source dataset `{inc.get('source_dataset', 'N/A')}`, record index `{inc.get('source_record_index', 'N/A')}`."
    )
    return {
        "incident_id": incident_id,
        "incident_code": inc["incident_code"],
        "analysis_mode": "grounded_local_analyst",
        "explanation_markdown": explanation,
        "evidence": evidence,
    }


@router.get("/history")
def list_review_history(limit: int = 10) -> list[dict[str, Any]]:
    """Return recent dataset/LLM review runs stored in SQLite."""
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT id, created_at, run_type, file_name, protocol, total_records, flagged_records
            FROM analysis_runs
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]
