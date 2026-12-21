"""Local agentic cyber solution: UI + API on :8100, simulated cyber range on :9000 (same process)."""
from __future__ import annotations

import argparse
import threading
import time

import uvicorn
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from . import orchestrator as O
from . import range_app as RA
from .page import PAGE
from pathlib import Path

app = FastAPI(title="Agentic cyber solution")
LOGOS = Path(__file__).resolve().parent.parent / "docs" / "logos"
app.mount("/logos", StaticFiles(directory=LOGOS), name="logos")


@app.get("/", response_class=HTMLResponse)
def index():
    return PAGE


@app.get("/api/state")
def state():
    s = O.snapshot()
    s["range"] = dict(requests=len(RA.R.log), exploited=sorted(RA.R.exploited), violations=RA.R.violations[-10:])
    return s


@app.post("/api/run")
def run(scenario: str = "protect"):
    return {"started": O.start(scenario)}


@app.post("/api/stop")
def stop():
    O.stop()
    return {"ok": True}


@app.post("/api/proposals/{pid}/{action}")
def decide(pid: str, action: str):
    return {"ok": O.decide(pid, action == "approve")}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8100)
    ap.add_argument("--range-port", type=int, default=9000)
    a = ap.parse_args()
    cfg = uvicorn.Config(RA.app, host="127.0.0.1", port=a.range_port, log_level="warning")
    srv = uvicorn.Server(cfg)
    threading.Thread(target=srv.run, daemon=True).start()
    time.sleep(1)
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
