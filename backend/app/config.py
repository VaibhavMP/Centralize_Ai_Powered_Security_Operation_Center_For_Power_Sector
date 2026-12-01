"""Configuration, paths, feature schemas, and compliance references."""

from __future__ import annotations

import os
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
MODELS_DIR = ROOT_DIR / "saved_models"
DATA_DIR = ROOT_DIR / "data"
DB_DIR = ROOT_DIR / "database"
DB_PATH = DB_DIR / "soc.db"
DB_BACKUP_PATH = DB_DIR / "soc_backup_before_changes.db"
REGISTRY_PATH = MODELS_DIR / "model_registry.json"

MAX_BATCH_SIZE = 100
MAX_UPLOAD_BYTES = 15 * 1024 * 1024  # 15 MB safety guard
MAX_REVIEW_ROWS = 50000
DEFAULT_IEC61850_THRESHOLD = 0.40

IEC104_FEATURES: list[str] = [
    "Src Port",
    "Dst Port",
    "Protocol",
    "Flow Duration",
    "Total Fwd Packet",
    "Total Bwd packets",
    "Total Length of Fwd Packet",
    "Total Length of Bwd Packet",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Fwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Packet Length Min",
    "Packet Length Max",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Fwd Segment Size Avg",
    "Bwd Segment Size Avg",
    "Bwd Bytes/Bulk Avg",
    "Bwd Packet/Bulk Avg",
    "Bwd Bulk Rate Avg",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "FWD Init Win Bytes",
    "Bwd Init Win Bytes",
    "Fwd Act Data Pkts",
    "Fwd Seg Size Min",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
]

IEC61850_FEATURES: list[str] = [
    "frame.time_relative",
    "frame.len",
    "frame.time_delta",
    "eth.src_oui",
    "ip.ttl",
    "udp.length",
    "ptp.v2.messageid",
    "ptp.v2.domainnumber",
    "ptp.v2.sequenceid",
    "ptp.v2.correction.ns",
    "ptp.v2.flags",
    "ptp.v2.logmessageinterval",
    "tcp.len",
    "icmp.type",
    "pkt_rate_1s",
]

CEA_GUIDELINES = {
    "IEC-104": "CEA Cyber Security Guidelines for the Power Sector (2021) - Sec 5.2, 6.2: OT Network Segmentation & Telecontrol Protocol Inspection",
    "IEC61850-PTP": "CEA Cyber Security Guidelines for the Power Sector (2021) - Sec 6.4: Substation Time Synchronisation & Process Bus Integrity",
    "GENERAL": "CEA Cyber Security Guidelines for the Power Sector (2021) - Sec 4.1 & 7.1: Centralised Incident Monitoring & Controlled Log Ingestion",
}

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("SOC_ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173").split(",")
    if origin.strip()
]
