# Centralised AI-Powered Security Operations Centre (SOC) for Power Sector (PRJ_223)

A full-stack academic & prototype **Power-Sector Operational Technology (OT) SOC Platform** aligned with the **Central Electricity Authority (CEA) Cyber Security Guidelines for the Power Sector (2021)** and **UN SDG 9 & SDG 16**.

> **Scope Note:** This prototype uses controlled offline log/CSV imports and synthetic demonstration telemetry. It is not connected to a live power substation or inline SCADA hardware.

## Key Capabilities
- **Cinematic Red Netflix SOC Command Overview:** Real-time SQLite KPIs, attack-type breakdowns, priority distribution, and recent incident triage.
- **Incident Investigation & Prioritisation:** Searchable, filterable, paginated SQLite (`database/soc.db`) incident explorer with CEA 2021 playbooks, workflow status updates, source record traceability, and AI Analyst briefings.
- **ML Detection Lab:**
  - **IEC-104 Anomaly Detection:** 72-feature Isolation Forest (`-1` = Anomaly, `+1` = Normal; decision score explicitly distinguished from probability).
  - **IEC 61850-PTP Attack Detection:** 15-feature Random Forest (`predict_proba`, threshold `0.40`), interactive threshold tuning, Confusion Matrix, tied-score grouped ROC-AUC & step-wise Average Precision curves, and CSV evaluation export.
- **Dataset Upload & LLM Security Review Modal:** Upload `.csv`, `.json`, or `.log` files (or paste rows directly) for automated ML/statistical triage and an interactive, strictly evidence-grounded AI Security Review Modal (works offline via the Grounded Local Analyst or with optional `GEMINI_API_KEY` / `OPENAI_API_KEY`).

## Quick Start (Windows PowerShell)

```powershell
# 1. Install backend dependencies (first time only)
pip install -r backend/requirements.txt

# 2. Install & build frontend (first time only)
npm --prefix frontend install
npm --prefix frontend run build

# 3. Launch SOC server on http://127.0.0.1:8000
powershell -ExecutionPolicy Bypass -File .\start_soc.ps1
```

Or run directly with Uvicorn:
```powershell
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

## Verification
```powershell
python -m pytest backend/tests/test_api.py -v
python scripts/verify_metrics.py
```

## Documentation
- [Technical Report](docs/TECHNICAL_REPORT.md)
- [Architecture & Workflows](docs/ARCHITECTURE.md)
- [Demonstration Script](docs/DEMO_SCRIPT.md)
