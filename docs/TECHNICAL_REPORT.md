# Technical Report — Centralised AI-Powered SOC for Power Sector (PRJ_223)

## 1. Executive Overview
This project implements a demonstrable end-to-end prototype of a **Centralised AI-Powered Security Operations Centre (SOC)** tailored for power-sector Operational Technology (OT) and Industrial Control Systems (ICS), aligned with the **Central Electricity Authority (CEA) Cyber Security Guidelines for the Power Sector (2021)** and **UN SDG 9 & SDG 16**.

> **Scope & Realism Disclosure:** This prototype operates on **controlled offline log/telemetry imports** and reproducible synthetic evaluation datasets. It is **not** connected to a live power substation, physical data diode, or inline SCADA network.

## 2. Architecture & Technology Stack
- **Frontend:** React 18, TypeScript, Vite, PapaParse, Lucide icons, custom SVG ROC/PR & Confusion Matrix charts, styled with a high-contrast cinematic Red Netflix dark SOC theme.
- **Backend:** Python 3.13, FastAPI, Pydantic, Pandas, NumPy, Scikit-learn, Joblib, SQLite (`database/soc.db`).
- **Saved Models (`saved_models/`):**
  - `iec104_isolation_forest.joblib` (+ scaled, robust scaler, temporal, and supervised comparative RF artifacts).
  - `iec61850_ptp_random_forest.joblib` (+ `iec61850_ptp_ablation_no_time_relative.joblib`).

## 3. Protocol Detection Contracts
1. **IEC-104 Anomaly Detection (`POST /api/detection/iec104`):**
   - Expects **72** numeric flow features (identifiers such as `Flow ID`, `Src IP`, `Dst IP`, `Timestamp`, and 5 constant features are excluded).
   - Output contract: `-1` = Anomaly, `+1` = Normal, with Isolation Forest `decision_function` scores explicitly labeled as anomaly scores (never attack probabilities).
2. **IEC 61850-PTP Attack Detection (`POST /api/detection/iec61850`):**
   - Expects **15** packet & timing features.
   - Uses `RandomForestClassifier.predict_proba` with dynamic class index lookup on `model.classes_` (`0` = Normal, `1` = PTP Attack) and default threshold `0.40`.

## 4. ROC-AUC & Evaluation Alignment Audit
To prevent score/label misalignment in the ML Detection Lab:
- Batch inference executes sequentially in chunks of at most `100` rows, mapping returned predictions strictly by record index.
- Ground-truth `"Label"` is extracted prior to inference and retained alongside continuous `attack_probability`.
- **ROC-AUC** uses trapezoidal integration over **grouped tied-probability thresholds**, matching `sklearn.metrics.roc_auc_score`.
- **Average Precision** uses step-wise integration $\sum (R_k - R_{k-1}) P_k$, matching `sklearn.metrics.average_precision_score`.

## 5. Dataset Upload & Grounded LLM Review Modal
Operators can upload `.csv`, `.json`, `.log`, or `.txt` captures (or paste rows directly) on the **Dataset & LLM Review** page:
- The backend validates schema/size (15 MB cap, 50,000 row cap), runs ML or statistical triage, and produces an evidence bundle.
- Either an optional external LLM (`GEMINI_API_KEY` / `OPENAI_API_KEY`) or the built-in **Grounded Local Security Analyst** reviews only the verified evidence bundle (strictly prohibiting fabricated events) inside an interactive modal with follow-up Q&A and one-click SQLite incident logging.

## 6. Limitations & Future Work
- **Timing Feature Dependency:** `frame.time_relative` contributes substantially to tree splits on single-capture PTP datasets; multi-capture group-aware splits are required for production generalisation.
- **Controlled Ingestion:** Future deployment would integrate a hardware-enforced unidirectional gateway (data diode) feeding an isolated staging collector.
