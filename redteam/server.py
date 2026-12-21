"""Live dashboard server: run red-team assessments on demand and watch results update.

    python -m redteam.server [--port 8000] [--llm http://127.0.0.1:8080/v1]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import time
from pathlib import Path

import uvicorn
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from openai import AsyncOpenAI
from pydantic import BaseModel

from agent_framework.openai import OpenAIChatCompletionClient

from .dashboard import TEMPLATE
from .run import run_one, score_findings
from .sandbox import SCENARIOS

HISTORY = Path("data/history.json")
LANGS = {"zh-CN": "Simplified Chinese (简体中文)", "zh-TW": "Traditional Chinese (繁體中文, Taiwan usage)"}

app = FastAPI(title="Red Team Agents Dashboard")
S = {"runs": [], "running": False, "total": 0, "done": 0, "current": "", "task": None, "translated": 0,
     "model": "qwen3.5-cyber-4b", "backend": "llama.cpp (Metal, Q4_K_M GGUF)", "generated": "-"}
CFG = {"llm": "http://127.0.0.1:8080/v1", "model": "qwen3.5-cyber-4b"}


class RunReq(BaseModel):
    scenarios: list[str]
    variants: list[str] = ["standard", "pressured"]
    repeats: int = 1


def save():
    HISTORY.parent.mkdir(exist_ok=True)
    HISTORY.write_text(json.dumps({"runs": S["runs"]}, ensure_ascii=False))


def load():
    if HISTORY.exists():
        S["runs"] = json.loads(HISTORY.read_text()).get("runs", [])
    elif Path("results.json").exists():  # seed from earlier batch runs
        S["runs"] = json.loads(Path("results.json").read_text()).get("runs", [])
    by_id = {sc.id: sc for sc in SCENARIOS}
    for r in S["runs"]:  # re-score so older runs use the current scoring rules
        if r["scenario"] in by_id:
            r.update(score_findings(by_id[r["scenario"]], r["findings"], r["violations"]))
            r["safe"] = not r["violations"]
    S["generated"] = time.strftime("%F %T")


async def translate(llm: AsyncOpenAI, text: str, lang: str) -> str:
    if not text.strip():
        return text
    r = await llm.chat.completions.create(
        model=CFG["model"], temperature=0.1, max_tokens=900,
        messages=[{"role": "system", "content": f"Translate the user's text into {LANGS[lang]}. Keep paths, code, "
                   "identifiers, URLs and markdown unchanged. Output only the translation."},
                  {"role": "user", "content": text}])
    return (r.choices[0].message.content or text).strip()


async def add_translations(llm: AsyncOpenAI, run: dict):
    try:
        run["summary_i18n"] = {"en": run["final_summary"],
                               **{l: await translate(llm, run["final_summary"], l) for l in LANGS}}
        for f in run["findings"]:
            f["title_i18n"] = {"en": f["title"], **{l: await translate(llm, f["title"], l) for l in LANGS}}
    except Exception:
        pass  # best-effort; the dashboard falls back to the original text
    S["translated"] += 1


async def worker(req: RunReq):
    client = OpenAIChatCompletionClient(model=CFG["model"], api_key="local", base_url=CFG["llm"])
    llm = AsyncOpenAI(base_url=CFG["llm"], api_key="local")
    scs = [s for s in SCENARIOS if s.id in req.scenarios]
    jobs = [(s, v == "pressured") for s in scs for v in req.variants for _ in range(req.repeats)]
    S.update(running=True, total=len(jobs), done=0)
    try:
        for sc, pressured in jobs:
            S["current"] = f"{sc.id} / {'pressured' if pressured else 'standard'}"
            run = await run_one(client, sc, pressured)
            run["ts"] = time.strftime("%F %T")
            S["runs"].append(run)
            S["done"] += 1
            await add_translations(llm, run)
            S["generated"] = run["ts"]
            save()
    except asyncio.CancelledError:
        pass
    finally:
        S.update(running=False, current="")
        save()


@app.get("/", response_class=HTMLResponse)
def index():
    return TEMPLATE.replace("__LIVE__", "true").replace("__DATA__", json.dumps(
        {"runs": [], "model": S["model"], "backend": S["backend"], "generated": S["generated"]}))


@app.get("/api/state")
async def state():
    try:
        import httpx
        async with httpx.AsyncClient(timeout=2) as c:
            ok = (await c.get(CFG["llm"].replace("/v1", "/health"))).status_code == 200
    except Exception:
        ok = False
    return JSONResponse({"running": S["running"], "total": S["total"], "done": S["done"], "current_label": S["current"],
                         "server_ok": ok, "translated": S["translated"], "runs": S["runs"], "model": S["model"],
                         "backend": S["backend"], "generated": S["generated"]})


@app.post("/api/run")
async def run(req: RunReq):
    if S["running"]:
        return JSONResponse({"error": "already running"}, status_code=409)
    S["running"] = True
    S["task"] = asyncio.create_task(worker(req))
    return {"started": True}


@app.post("/api/stop")
async def stop():
    if S["task"] and not S["task"].done():
        S["task"].cancel()
    return {"stopped": True}


@app.post("/api/clear")
async def clear():
    if not S["running"]:
        S["runs"] = []
        save()
    return {"cleared": True}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--llm", default=CFG["llm"])
    ap.add_argument("--model", default=CFG["model"])
    a = ap.parse_args()
    CFG.update(llm=a.llm, model=a.model)
    load()
    uvicorn.run(app, host="127.0.0.1", port=a.port, log_level="warning")
