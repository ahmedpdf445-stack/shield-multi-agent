"""SHIELD API server: FastAPI + a local demo target.

Run:  python main.py   ->  http://127.0.0.1:8000/dashboard
"""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from core.guard import UnauthorizedTargetError
from core.memory import MemorySystem
from core.session import ScanSession
from demo.target_server import DemoTarget

log = logging.getLogger("shield.api")
STATIC = Path(__file__).parent / "static"

sessions: dict[str, ScanSession] = {}
state: dict[str, object] = {}


class ScanRequest(BaseModel):
    """POST /scan body."""

    target: str | None = Field(default=None, description="Defaults to the built-in demo target.")
    authorized: bool = Field(
        default=False,
        description="Explicit confirmation that you own the target or have written permission. "
                    "Required for anything that is not localhost / RFC1918.",
    )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Start the vulnerable demo target and the shared memory on boot."""
    demo = DemoTarget(int(os.getenv("SHIELD_DEMO_PORT", "8081"))).start()
    state["demo"] = demo
    state["memory"] = MemorySystem(os.getenv("SHIELD_DB", str(Path(__file__).parent / "data" / "shield_memory.db")))
    log.info("demo target listening on %s", demo.url)
    yield
    demo.stop()


app = FastAPI(title="SHIELD - Multi-Agent Cyber Defense Army", version="1.0.0", lifespan=lifespan)


def _get(scan_id: str) -> ScanSession:
    session = sessions.get(scan_id)
    if session is None:
        raise HTTPException(404, f"unknown scan_id {scan_id!r}")
    return session


@app.post("/scan", status_code=202)
def start_scan(req: ScanRequest) -> dict[str, str]:
    """Start a scan. Returns the scan_id immediately; poll /status."""
    demo: DemoTarget = state["demo"]  # type: ignore[assignment]
    target = req.target or demo.url
    try:
        session = ScanSession(
            target, state["memory"],  # type: ignore[arg-type]
            authorized=req.authorized,
            step_delay=float(os.getenv("SHIELD_STEP_DELAY", "0.6")),
            stuck_seconds=float(os.getenv("SHIELD_STUCK_SECONDS", "30")),
        )
    except UnauthorizedTargetError as exc:
        raise HTTPException(403, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    sessions[session.scan_id] = session
    session.start()
    return {"scan_id": session.scan_id, "target": target, "status_url": f"/scan/{session.scan_id}/status"}


@app.get("/scan/{scan_id}/status")
def scan_status(scan_id: str) -> dict:
    """Live state of every agent, logs, incidents and recent bus traffic."""
    return _get(scan_id).status()


@app.get("/scan/{scan_id}/report")
def scan_report(scan_id: str) -> JSONResponse:
    """Final JSON report. 202 while the scan is still running."""
    c = _get(scan_id).commander
    if c.status == "completed" and c.report:
        return JSONResponse(c.report)
    if c.status == "failed":
        return JSONResponse({"scan_id": scan_id, "status": "failed", "warnings": c.warnings}, status_code=500)
    return JSONResponse({"scan_id": scan_id, "status": c.status, "detail": "scan still running"}, status_code=202)


@app.get("/scans")
def list_scans() -> list[dict]:
    """All scans in this process (newest first)."""
    items = sorted(sessions.values(), key=lambda s: s.created, reverse=True)
    return [{"scan_id": s.scan_id, "target": s.target, "status": s.commander.status} for s in items]


@app.get("/config")
def config() -> dict[str, str]:
    """Default demo target URL (used by the dashboard form)."""
    return {"demo_target": state["demo"].url}  # type: ignore[attr-defined]


@app.get("/dashboard")
def dashboard() -> FileResponse:
    """Live HTML dashboard."""
    return FileResponse(STATIC / "dashboard.html")


@app.get("/")
def root() -> dict[str, str]:
    return {"name": "SHIELD", "dashboard": "/dashboard", "docs": "/docs"}


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    uvicorn.run(app, host=os.getenv("SHIELD_HOST", "127.0.0.1"), port=int(os.getenv("SHIELD_PORT", "8000")))
