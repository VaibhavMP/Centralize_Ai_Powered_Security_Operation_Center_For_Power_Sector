# Final Demonstration & Viva Script (PRJ_223)

## Startup Commands (Windows PowerShell)
1. **Start Backend (FastAPI):**
   ```powershell
   python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
   ```
2. **Start Frontend (Vite):**
   ```powershell
   npm --prefix frontend run dev
   ```
3. Open `http://localhost:5173` in Chrome.

## 5-Minute Live Demo Flow
1. **SOC Overview (`SOC Overview` tab):**
   - Point out the honest `API ONLINE • CONTROLLED IMPORT` badge, 44 preserved SQLite incidents, severity/priority distribution, and CEA 2021 alignment.
2. **Incident Investigation (`Incidents` tab):**
   - Filter by `IEC61850-PTP` or `Critical`, click an incident to open the detail drawer, show source record traceability, CEA 2021 action, and click **Generate AI Analyst Explanation**.
3. **ML Detection Lab (`ML Detection Lab` tab):**
   - Click **Load IEC 61850-PTP Sample**, run batch inference at threshold `0.40`, inspect the Confusion Matrix, ROC Curve, Precision-Recall Curve, and Alignment Audit strip.
   - Adjust the threshold slider to `0.50` to demonstrate live precision/recall trade-off, export the CSV report, and click **Test Malformed CSV** to demonstrate strict validation errors.
4. **Dataset Upload & LLM Review Modal (`Dataset & LLM Review` tab):**
   - Upload or load a sample dataset (or paste OT syslog entries), click **Analyze & Open LLM Review Modal**, review the grounded threat summary, ask a follow-up question in the modal chat, and log a flagged record directly into `database/soc.db`.
5. **Architecture & Limitations (`OT Architecture & Docs` tab):**
   - Walk through the OT-to-SOC controlled transfer pipeline, Isolation Forest score vs probability distinction, and timing-feature ablation honesty.
