# PRJ_223: System Architecture & OT-to-SOC Data Flow

## 1. High-Level Architecture

```mermaid
flowchart LR
    OT["OT Substation Zone (Simulated Captures)<br/>IEC-104 (TCP/2404) & IEC 61850-PTP"]
    DMZ["Controlled One-Way Log Export<br/>Air-Gapped / CSV-JSON-Syslog Staging"]
    API["FastAPI SOC Backend<br/>Validation • 100-Row Batch Cap • 15MB Guard"]
    ML["ML Detection Engine<br/>IEC-104 IsolationForest (72f)<br/>IEC 61850-PTP RandomForest (15f, t=0.40)"]
    LLM["Grounded LLM Review Engine<br/>Evidence Bundle + Local / Gemini / OpenAI Analyst"]
    DB[("SQLite database/soc.db<br/>soc_incidents + analysis_runs")]
    UI["Cinematic Red Netflix React UI<br/>Overview • Incidents • ML Lab • LLM Modal"]

    OT --> DMZ --> API
    API --> ML --> DB
    API --> LLM --> DB
    DB --> UI
    API --> UI
```

## 2. Dataset & LLM Review Modal Workflow

```mermaid
sequenceDiagram
    participant Op as SOC Operator
    participant UI as Dataset & LLM Review Page
    participant API as FastAPI /api/llm/review-dataset
    participant ML as Scikit-Learn Models
    participant DB as SQLite soc.db
    participant Modal as LLM Review Modal

    Op->>UI: Upload CSV/JSON/Log or Paste Dataset
    UI->>API: POST multipart/form-data (or JSON text)
    API->>API: Auto-detect schema & validate finite values
    API->>ML: Run IEC-104 or IEC 61850-PTP inference
    ML-->>API: Predictions, scores, confusion counts
    API->>API: Build Grounded Evidence Bundle -> LLM / Local Analyst
    API->>DB: Persist run into analysis_runs
    API-->>UI: Return review_id, evidence_summary, llm_review
    UI->>Modal: Open Cinematic Red Netflix LLM Review Modal
    Op->>Modal: Ask follow-up question / Log incident to soc.db
```
