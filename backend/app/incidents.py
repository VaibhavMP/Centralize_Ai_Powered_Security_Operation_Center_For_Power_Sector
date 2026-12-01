"""Incident Investigation & Prioritisation API backed by SQLite (database/soc.db)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from .config import CEA_GUIDELINES
from .database import get_db

router = APIRouter(prefix="/api/incidents", tags=["Incidents"])

VALID_STATUSES = {"Open", "Investigating", "Resolved"}


class IncidentStatusUpdate(BaseModel):
    status: str = Field(..., description="One of Open, Investigating, Resolved")


class CreateIncidentFromDetection(BaseModel):
    protocol: str
    attack_type: str = "anomaly_detected"
    substation_zone: str = "OT-Imported-Capture"
    source_ip: str = "10.24.0.10"
    destination_ip: str = "192.168.104.10"
    model_used: str
    confidence_or_score: float
    score_type: str
    source_dataset: str
    source_record_index: int
    evidence: dict[str, Any] = Field(default_factory=dict)


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    try:
        data["evidence"] = json.loads(data.get("evidence_json") or "{}")
    except json.JSONDecodeError:
        data["evidence"] = {}
    return data


def _derive_severity_and_priority(protocol: str, score: float, score_type: str) -> tuple[str, str]:
    if score_type == "attack_probability":
        if score >= 0.80:
            return "High", "Critical"
        if score >= 0.55:
            return "High", "High"
        return "Medium", "Medium"
    # Isolation Forest decision score (lower/negative = stronger anomaly)
    if score <= -0.18:
        return "High", "Critical"
    if score <= -0.08:
        return "High", "High"
    return "Medium", "Medium"


@router.get("/summary")
def get_incidents_summary() -> dict[str, Any]:
    """Return aggregated SOC incident metrics directly from SQLite."""
    with get_db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM soc_incidents").fetchone()[0]

        def group_counts(col: str) -> dict[str, int]:
            rows = conn.execute(
                f"SELECT {col} AS k, COUNT(*) AS c FROM soc_incidents GROUP BY {col}"
            ).fetchall()
            return {str(r["k"]): int(r["c"]) for r in rows}

        by_severity = group_counts("severity")
        by_priority = group_counts("priority")
        by_protocol = group_counts("protocol")
        by_status = group_counts("status")
        by_attack_type = group_counts("attack_type")

        recent_rows = conn.execute(
            """
            SELECT id, incident_code, timestamp, protocol, attack_type, severity, priority, status, substation_zone
            FROM soc_incidents
            ORDER BY id DESC
            LIMIT 6
            """
        ).fetchall()

        runs_count = conn.execute("SELECT COUNT(*) FROM analysis_runs").fetchone()[0]

    return {
        "total_incidents": int(total),
        "by_severity": by_severity,
        "by_priority": by_priority,
        "by_protocol": by_protocol,
        "by_status": by_status,
        "by_attack_type": by_attack_type,
        "recent_incidents": [dict(r) for r in recent_rows],
        "analysis_runs_count": int(runs_count),
    }


@router.get("/")
def list_incidents(
    protocol: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    priority: str | None = Query(default=None),
    status: str | None = Query(default=None),
    attack_type: str | None = Query(default=None),
    search: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=100),
) -> dict[str, Any]:
    """List incidents with filtering, search, and pagination."""
    clauses: list[str] = []
    params: list[Any] = []

    if protocol:
        clauses.append("protocol = ?")
        params.append(protocol)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if priority:
        clauses.append("priority = ?")
        params.append(priority)
    if status:
        clauses.append("status = ?")
        params.append(status)
    if attack_type:
        clauses.append("attack_type = ?")
        params.append(attack_type)
    if search:
        like = f"%{search.strip()}%"
        clauses.append(
            "(incident_code LIKE ? OR attack_type LIKE ? OR substation_zone LIKE ? OR description LIKE ? OR source_ip LIKE ?)"
        )
        params.extend([like, like, like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with get_db() as conn:
        total = conn.execute(
            f"SELECT COUNT(*) FROM soc_incidents {where_sql}", params
        ).fetchone()[0]

        offset = (page - 1) * page_size
        rows = conn.execute(
            f"""
            SELECT * FROM soc_incidents
            {where_sql}
            ORDER BY
                CASE priority
                    WHEN 'Critical' THEN 1
                    WHEN 'High' THEN 2
                    WHEN 'Medium' THEN 3
                    ELSE 4
                END,
                id DESC
            LIMIT ? OFFSET ?
            """,
            [*params, page_size, offset],
        ).fetchall()

    return {
        "total": int(total),
        "page": page,
        "page_size": page_size,
        "total_pages": max(1, (int(total) + page_size - 1) // page_size),
        "items": [_row_to_dict(r) for r in rows],
    }


@router.get("/{incident_id}")
def get_incident(incident_id: int) -> dict[str, Any]:
    """Retrieve a single incident with full evidence and CEA compliance details."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM soc_incidents WHERE id = ?", (incident_id,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found.")
    return _row_to_dict(row)


@router.patch("/{incident_id}")
def update_incident_status(incident_id: int, payload: IncidentStatusUpdate) -> dict[str, Any]:
    """Update incident workflow status without altering historical detection evidence."""
    if payload.status not in VALID_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid status '{payload.status}'. Must be one of {sorted(VALID_STATUSES)}.",
        )
    with get_db() as conn:
        cur = conn.execute(
            "UPDATE soc_incidents SET status = ? WHERE id = ?",
            (payload.status, incident_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found.")
        row = conn.execute(
            "SELECT * FROM soc_incidents WHERE id = ?", (incident_id,)
        ).fetchone()
    return _row_to_dict(row)


@router.post("/from-detection")
def create_incident_from_detection(payload: CreateIncidentFromDetection) -> dict[str, Any]:
    """Additively record a flagged ML detection as a traceable SOC incident."""
    severity, priority = _derive_severity_and_priority(
        payload.protocol, payload.confidence_or_score, payload.score_type
    )
    cea_ref = CEA_GUIDELINES.get(payload.protocol, CEA_GUIDELINES["GENERAL"])
    now = datetime.now(timezone.utc).isoformat()

    action = (
        "Validate PTP grandmaster identity, inspect time-sync offset spikes, and isolate unauthorized clock source."
        if "61850" in payload.protocol
        else "Inspect anomalous TCP/2404 flow features, verify RTU/IED peer IP allowlist, and monitor ASDU command rate."
    )
    desc = (
        f"Flagged {payload.attack_type} in uploaded dataset '{payload.source_dataset}' "
        f"(record #{payload.source_record_index}) using {payload.model_used} "
        f"({payload.score_type}={payload.confidence_or_score:.4f})."
    )
    evidence_str = json.dumps(
        {
            **payload.evidence,
            "source_dataset": payload.source_dataset,
            "source_record_index": payload.source_record_index,
            "score_type": payload.score_type,
            "score_value": payload.confidence_or_score,
        }
    )

    with get_db() as conn:
        max_id = conn.execute("SELECT COALESCE(MAX(id), 0) FROM soc_incidents").fetchone()[0]
        code = f"INC-2026-{int(max_id) + 1:04d}"
        cur = conn.execute(
            """
            INSERT INTO soc_incidents (
                incident_code, timestamp, protocol, attack_type, severity, priority,
                status, source_ip, destination_ip, substation_zone, model_used,
                confidence_or_score, score_type, description, recommended_action,
                cea_guideline_ref, evidence_json, source_dataset, source_record_index
            ) VALUES (?, ?, ?, ?, ?, ?, 'Open', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                code,
                now,
                payload.protocol,
                payload.attack_type,
                severity,
                priority,
                payload.source_ip,
                payload.destination_ip,
                payload.substation_zone,
                payload.model_used,
                payload.confidence_or_score,
                payload.score_type,
                desc,
                action,
                cea_ref,
                evidence_str,
                payload.source_dataset,
                payload.source_record_index,
            ),
        )
        conn.commit()
        row = conn.execute(
            "SELECT * FROM soc_incidents WHERE id = ?", (cur.lastrowid,)
        ).fetchone()

    return _row_to_dict(row)
