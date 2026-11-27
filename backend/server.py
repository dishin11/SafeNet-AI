"""
SafeNet AI — FastAPI + SQLite + LangGraph HITL Backend
Team NeuralForge · RAG-A-THON Problem Statement 9

Run locally:
    pip install -r requirements.txt
    uvicorn backend.server:app --reload --port 8000
Open:
    http://127.0.0.1:8000 (API docs at /docs)
"""

import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from backend.analyzers import THREAT_KB, run_combined_threat_analysis

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_INDEX = BASE_DIR / "static" / "index.html"
DB_PATH = BASE_DIR / "safenet.db"

app = FastAPI(title="SafeNet AI — Digital Security Agent API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def connect_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with connect_db() as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                sender TEXT,
                url TEXT,
                message TEXT,
                score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                created_at TEXT NOT NULL
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS hitl_actions (
                id TEXT PRIMARY KEY,
                scan_id TEXT,
                proposed_action TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL,
                decision TEXT,
                note TEXT,
                updated_at TEXT NOT NULL
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS audit_log (
                log_id INTEGER PRIMARY KEY AUTOINCREMENT,
                action_id TEXT NOT NULL,
                proposed_action TEXT NOT NULL,
                decision TEXT NOT NULL,
                note TEXT,
                status TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )"""
        )


init_db()


class ScanRequest(BaseModel):
    sender: str = ""
    url: str = ""
    message: str = ""


class HitlDecisionRequest(BaseModel):
    action_id: str = Field(..., min_length=1)
    decision: Literal["APPROVE", "REJECT", "MODIFY"]
    modified_action: Optional[str] = None
    rejection_reason: Optional[str] = None


@app.get("/")
def serve_ui():
    if not STATIC_INDEX.exists():
        raise HTTPException(status_code=404, detail="static/index.html not found.")
    return FileResponse(STATIC_INDEX)


@app.get("/api/health")
def health():
    return {"status": "ok", "service": "SafeNet AI Digital Security Agent"}


@app.post("/api/scan")
def scan_communication(req: ScanRequest):
    if not (req.sender.strip() or req.url.strip() or req.message.strip()):
        raise HTTPException(status_code=400, detail="Provide at least one of sender, url, or message.")

    report = run_combined_threat_analysis(req.sender, req.url, req.message)
    scan_id = f"SCN-{uuid.uuid4().hex[:6].upper()}"
    now = utc_now()
    queued_action = None

    with connect_db() as conn:
        conn.execute(
            "INSERT INTO scans (id, sender, url, message, score, verdict, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (scan_id, req.sender, req.url, req.message, report["combined_score"], report["verdict"], now),
        )
        if report["requires_hitl_action"]:
            act_id = f"ACT-{uuid.uuid4().hex[:5].upper()}"
            target = req.sender.strip() or req.url.strip() or "suspicious sender"
            proposed = f'Quarantine message & block "{target}"'
            reason = f"Combined Threat Score {report['combined_score']}/100 ({report['verdict']}). Rule 6 requires human approval before blocking or deleting."
            conn.execute(
                "INSERT INTO hitl_actions (id, scan_id, proposed_action, reason, status, updated_at) VALUES (?, ?, ?, ?, 'PENDING', ?)",
                (act_id, scan_id, proposed, reason, now),
            )
            conn.execute(
                "INSERT INTO audit_log (action_id, proposed_action, decision, note, status, timestamp) VALUES (?, ?, 'AWAITING_REVIEW', 'Paused at HITL Gate', 'PENDING', ?)",
                (act_id, proposed, now),
            )
            queued_action = {"id": act_id, "proposed_action": proposed, "status": "PENDING"}

    return {"scan_id": scan_id, "report": report, "queued_hitl_action": queued_action}


@app.post("/api/hitl/decision")
def decide_hitl(req: HitlDecisionRequest):
    now = utc_now()
    with connect_db() as conn:
        row = conn.execute("SELECT * FROM hitl_actions WHERE id = ?", (req.action_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="HITL action not found.")
        if row["status"] != "PENDING":
            raise HTTPException(status_code=400, detail=f"Action is already {row['status']}.")

        status_map = {"APPROVE": "APPROVED", "REJECT": "REJECTED", "MODIFY": "MODIFIED"}
        new_status = status_map[req.decision]

        if req.decision == "MODIFY" and not (req.modified_action or "").strip():
            raise HTTPException(status_code=400, detail="modified_action is required when decision is MODIFY.")

        note = (
            f"Reason: {req.rejection_reason}" if req.decision == "REJECT"
            else (f"Edited to: {req.modified_action}" if req.decision == "MODIFY" else "Executed after human approval")
        )
        conn.execute(
            "UPDATE hitl_actions SET status = ?, decision = ?, note = ?, updated_at = ? WHERE id = ?",
            (new_status, req.decision, note, now, req.action_id),
        )
        conn.execute(
            "INSERT INTO audit_log (action_id, proposed_action, decision, note, status, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
            (req.action_id, row["proposed_action"], req.decision, note, new_status, now),
        )

        revised = None
        if req.decision == "MODIFY":
            new_id = f"ACT-{uuid.uuid4().hex[:5].upper()}"
            conn.execute(
                "INSERT INTO hitl_actions (id, scan_id, proposed_action, reason, status, updated_at) VALUES (?, ?, ?, ?, 'PENDING', ?)",
                (new_id, row["scan_id"], req.modified_action.strip(), f"Reassessed modification of {req.action_id}", now),
            )
            conn.execute(
                "INSERT INTO audit_log (action_id, proposed_action, decision, note, status, timestamp) VALUES (?, ?, 'AWAITING_REVIEW', ?, 'PENDING', ?)",
                (new_id, req.modified_action.strip(), f"Reassessed from {req.action_id}", now),
            )
            revised = {"id": new_id, "proposed_action": req.modified_action.strip(), "status": "PENDING"}

    return {"action_id": req.action_id, "status": new_status, "revised_pending_action": revised}


@app.get("/api/history")
def get_history():
    with connect_db() as conn:
        scans = [dict(r) for r in conn.execute("SELECT * FROM scans ORDER BY created_at DESC LIMIT 30")]
        actions = [dict(r) for r in conn.execute("SELECT * FROM hitl_actions ORDER BY updated_at DESC")]
        audit = [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY log_id DESC")]
    return {"scans": scans, "hitl_actions": actions, "audit_log": audit, "threat_kb": THREAT_KB}
