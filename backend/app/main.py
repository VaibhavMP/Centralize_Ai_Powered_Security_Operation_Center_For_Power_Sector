"""FastAPI entrypoint for PRJ_223: Centralised AI-Powered SOC for Power Sector."""

from __future__ import annotations

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from .config import ALLOWED_ORIGINS, ROOT_DIR
from .database import ensure_schema
from .detection import router as detection_router
from .incidents import router as incidents_router
from .llm_review import router as llm_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    ensure_schema()
    yield


app = FastAPI(
    title="PRJ_223 Power Sector Centralised AI-Powered SOC",
    description=(
        "Academic/Prototype SOC API for IEC-104 and IEC 61850-PTP detection, "
        "SQLite incident investigation, and grounded LLM dataset security review."
    ),
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health_check() -> dict[str, str]:
    return {
        "status": "ok",
        "project_id": "PRJ_223",
        "mode": "Offline / Controlled Log-Import Simulation",
    }


app.include_router(detection_router)
app.include_router(incidents_router)
app.include_router(llm_router)

FRONTEND_DIST = ROOT_DIR / "frontend" / "dist"
if FRONTEND_DIST.exists():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIST), html=True), name="frontend")

