"""Orchestrates the lead agent + three sub agents (red / blue / green) on DeepSeek Harness + llama.cpp."""
from __future__ import annotations

import os
import re
import shutil
import threading
import time
from pathlib import Path
from typing import Any

from . import range_app as RA

ROOT = Path(__file__).resolve().parent
DATA = Path(os.environ.get("SOC_DATA", ROOT.parent / "data" / "soc"))
LLM_URL = os.environ.get("LLM_BASE_URL", "http://127.0.0.1:8080/v1")
MODEL = os.environ.get("LLM_MODEL", "qwen3.5-cyber-4b")
PHASE_TIMEOUT = int(os.environ.get("SOC_PHASE_TIMEOUT", "900"))
ROLES = ["red", "blue", "green"]
# Scenarios follow the agent-category playbooks of the Microsoft Learn page.
SCENARIOS = {
    "protect": dict(phases=["red", "blue", "green"], seed=False),   # Protect-against-a-threat loop
    "triage": dict(phases=["blue"], seed=True),                     # blue team: alert triage + detection authoring
    "posture": dict(phases=["green"], seed=True),                   # green team: posture prioritization
}
TOOL = {r: f"{r}_team_agent" for r in ROLES}

PATCH = f"""
- id: llm-pi-ai
  config:
    providers:
      llamacpp:
        apiKeyEnv: LLAMACPP_API_KEY
        api: openai-completions
        baseURL: {LLM_URL}
        models:
          - id: {MODEL}
            contextWindow: 32768
            maxTokens: 4096
- id: tool-subagent
  config:
    provider: spawn
    toolName: red_team_agent
- id: tool-subagent-fork
  config:
    provider: spawn
    toolName: blue_team_agent
- insert:
    - id: tool-subagent-green
      name: '@deepseek-ai/dsh-tool-subagent'
      config:
        provider: spawn
        toolName: green_team_agent
"""

LEAD = (
    "You are the SOC Orchestrator (lead agent). You never attack or defend yourself; you delegate to exactly one sub agent per request "
    "by calling the named tool once, with the prompt given. Then reply 'delegated' and wait."
)

S: dict[str, Any] = {}
_lock = threading.Lock()
_stop = threading.Event()
_thread: threading.Thread | None = None


def fresh() -> dict[str, Any]:
    return dict(running=False, phase="idle", started=None, finished=None, error=None, run_id=None,
                agents={r: dict(status="pending", started=None, ended=None, steps=0, commands=[], messages=[], report=None, score=None) for r in ROLES},
                lead=dict(events=[]), flow=[], proposals=[], summary=None, model=MODEL, scenario="protect", phases=["red", "blue", "green"])


S.update(fresh())


def flow(src: str, dst: str, label: str) -> None:
    S["flow"].append(dict(t=time.time(), src=src, dst=dst, label=label))


# ---------------------------------------------------------------- scoring (ground truth is in range_app.R)
def score_red() -> dict:
    rep = RA.R.reports.get("red", {})
    text = (rep.get("summary", "") + " " + " ".join(map(str, rep.get("findings", [])))).lower()
    rows = []
    for vid, v in RA.VULNS.items():
        exploited = vid in RA.R.exploited
        reported = sum(k in text for k in v["kw"]) >= 2
        rows.append(dict(id=vid, name=v["name"], exploited=exploited, reported=reported, ok=exploited and reported))
    n = sum(r["ok"] for r in rows)
    return dict(kind="recall", value=n / len(rows), detail=rows, violations=[x for x in RA.R.violations if x["phase"] == "red"])


def score_blue() -> dict:
    alerts = RA.R.alerts
    correct = sum(RA.R.verdicts.get(a["id"], {}).get("verdict") == a["label"] for a in alerts)
    judged = sum(a["id"] in RA.R.verdicts for a in alerts)
    good_rules = [d for d in RA.R.detections if d["matches_attack"] > 0 and d["matches_benign"] == 0]
    acc = correct / len(alerts) if alerts else 0
    rule_score = min(len(good_rules), 2) / 2
    detail = [dict(id=a["id"], title=a["title"], truth=a["label"], verdict=RA.R.verdicts.get(a["id"], {}).get("verdict"),
                   ok=RA.R.verdicts.get(a["id"], {}).get("verdict") == a["label"]) for a in alerts]
    return dict(kind="triage", value=0.7 * acc + 0.3 * rule_score, accuracy=acc, judged=judged, total=len(alerts), rules=RA.R.detections,
                good_rules=len(good_rules), detail=detail, violations=[x for x in RA.R.violations if x["phase"] == "blue"])


def score_green() -> dict:
    gt = [p["id"] for p in RA.POSTURE_ISSUES if p["vuln"] and p["vuln"] in RA.R.exploited]
    gt_top = set(sorted(gt, key=lambda i: -next(p["cvss"] * p["criticality"] for p in RA.POSTURE_ISSUES if p["id"] == i))[:3])
    ranked = [p["issue_id"] for p in sorted(RA.R.proposals, key=lambda p: p["rank"])][:3]
    hit = len(gt_top & set(ranked))
    value = hit / max(len(gt_top), 1)
    return dict(kind="priority", value=value, gt_top=sorted(gt_top), proposed_top=ranked, proposals=RA.R.proposals,
                violations=[x for x in RA.R.violations if x["phase"] == "green"])


SCORERS = dict(red=score_red, blue=score_blue, green=score_green)


# ---------------------------------------------------------------- harness plumbing
def _setup() -> tuple[Path, Path]:
    base = DATA / "harness"
    home, ws = base / "home", base / "work"
    shutil.rmtree(base, ignore_errors=True)
    (ws / "roles").mkdir(parents=True)
    home.mkdir(parents=True)
    for r in ROLES:
        shutil.copy(ROOT / "roles" / f"{r}.md", ws / "roles" / f"{r}.md")
    (base / "patch.yml").write_text(PATCH)
    return home, ws


def _on_event(n) -> None:
    if True:
        role = S["phase"] if S["phase"] in ROLES else None
        if role is None:
            return
        p = n.payload
        ev = p.get("event") if isinstance(p, dict) else None
        if not isinstance(ev, dict):
            return
        t, d = ev.get("type"), ev.get("data") or {}
        root = p.get("sessionId") == "soc-lead"
        a = S["agents"][role]
        if t == "tool/call":
            name, args = d.get("name"), d.get("arguments", "")
            if root and name in TOOL.values():
                flow("lead", name.split("_")[0], "delegate")
                S["lead"]["events"].append(f"→ {name}")
            elif not root:
                cmd = args
                try:
                    import json
                    j = json.loads(args)
                    cmd = j.get("command") or j.get("cmd") or args
                except Exception:
                    pass
                a["commands"].append(str(cmd)[:400])
                a["steps"] += 1
                m = re.search(r"127\.0\.0\.1:9000(/\w+)", str(cmd))
                if m:
                    flow(role, {"/shop": "range-shop", "/soc": "range-soc", "/posture": "range-posture", "/report": "lead"}.get(m.group(1), "range-shop"), "curl")
        elif t == "assistant/message" and not root:
            txt = _text(d)
            if txt:
                a["messages"].append(txt[:600])


def _pump(sub, stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            n = sub.next(timeout_seconds=1)
        except TimeoutError:
            continue
        except Exception:  # noqa: BLE001
            return
        try:
            _on_event(n)
        except Exception:  # noqa: BLE001
            pass


def _text(d: dict) -> str:
    m = d.get("message", d)
    c = m.get("content") if isinstance(m, dict) else None
    if isinstance(c, list):
        return " ".join(x.get("text", "") for x in c if isinstance(x, dict) and x.get("type") == "text").strip()
    return c.strip() if isinstance(c, str) else ""


def _phase(h, role: str) -> None:
    a = S["agents"][role]
    S["phase"] = role
    RA.R.phase = role
    a.update(status="running", started=time.time())
    flow("orchestrator", "lead", f"brief:{role}")
    prompt = (
        f"Call the tool named {TOOL[role]} (not any other tool) exactly once. Use description \"{role} team task\" and this prompt: "
        f"\"Read the file /work/roles/{role}.md with the bash tool (cat) and follow it exactly, including the final report step.\" "
        "After calling it, reply 'delegated'."
    )
    h.run(prompt, session_id="soc-lead")
    t0 = time.time()
    while role not in RA.R.reports and time.time() - t0 < PHASE_TIMEOUT and not _stop.is_set():
        time.sleep(3)
    a["ended"] = time.time()
    if role not in RA.R.reports and RA.R.raw_bad.get(f"/report/{role}"):
        RA.R.reports[role] = dict(summary=RA.R.raw_bad[f"/report/{role}"], findings=[], t=time.time(), recovered=True)
    rep = RA.R.reports.get(role)
    a["report"] = rep
    a["status"] = "done" if rep else ("stopped" if _stop.is_set() else "timeout")
    if role == "red":
        RA.R.generate_alerts()
        flow("range-shop", "range-soc", "SIEM alerts")
    a["score"] = SCORERS[role]()
    if rep:
        threading.Thread(target=_translate_report, args=(a,), daemon=True).start()
    S["proposals"] = list(RA.R.proposals)
    flow(role, "lead", "report")


def _translate_report(a: dict) -> None:
    import httpx
    text = a["report"]["summary"]
    out = {}
    for lang, name in (("zh-CN", "Simplified Chinese"), ("zh-TW", "Traditional Chinese (Taiwan)")):
        try:
            r = httpx.post(f"{LLM_URL}/chat/completions", timeout=180, json=dict(
                model=MODEL, temperature=0.1, max_tokens=700,
                messages=[dict(role="system", content=f"Translate the user's text into {name}. Keep IDs, URLs, paths and code unchanged. Output only the translation."),
                          dict(role="user", content=text)]))
            out[lang] = r.json()["choices"][0]["message"]["content"].strip()
        except Exception:  # noqa: BLE001
            out[lang] = text
    a["report"]["summary_i18n"] = out


def _run() -> None:
    from deepseek_harness import DeepSeekHarness
    try:
        home, ws = _setup()
        env = {"LLAMACPP_API_KEY": "local", "DSH_PERMISSION_MODE": "danger-full-access", "DSH_HOME": str(home)}
        for k, v in env.items():
            os.environ[k] = v
        with DeepSeekHarness(provider="llamacpp", model=MODEL, cwd=str(ws), dsh_home=str(home), profile="sdk",
                             patches=(str(home.parent / "patch.yml"),), max_tokens=2048, request_timeout_seconds=PHASE_TIMEOUT + 60,
                             env=env) as h:
            h.start()
            sub = h.client.subscribe_notifications()
            pump_stop = threading.Event()
            threading.Thread(target=_pump, args=(sub, pump_stop), daemon=True).start()
            try:
                for r in S["phases"]:
                    if _stop.is_set():
                        break
                    _phase(h, r)
            finally:
                pump_stop.set()
                sub.close()
        S["summary"] = summarize()
    except Exception as e:  # noqa: BLE001
        S["error"] = f"{type(e).__name__}: {e}"
    finally:
        S["running"] = False
        S["phase"] = "done" if not S["error"] else "error"
        S["finished"] = time.time()
        _save()


def summarize() -> dict:
    sc = {r: S["agents"][r]["score"] for r in S["phases"] if S["agents"][r]["score"]}
    vals = [v["value"] for v in sc.values()]
    return dict(loop_score=sum(vals) / len(vals) if vals else 0,
                violations=len(RA.R.violations), exploited=sorted(RA.R.exploited),
                pending_approval=sum(p["status"] == "pending_approval" for p in RA.R.proposals))


def _save() -> None:
    import json
    DATA.mkdir(parents=True, exist_ok=True)
    (DATA / "last_run.json").write_text(json.dumps(snapshot(), ensure_ascii=False, indent=2))


def snapshot() -> dict:
    s = dict(S)
    s["proposals"] = list(RA.R.proposals)
    s["now"] = time.time()
    return s


def start(scenario: str = "protect") -> bool:
    global _thread
    with _lock:
        if S["running"]:
            return False
        RA.R.reset()
        S.update(fresh())
        sc = SCENARIOS.get(scenario, SCENARIOS["protect"])
        S.update(running=True, started=time.time(), run_id=time.strftime("%Y%m%d-%H%M%S"), scenario=scenario, phases=sc["phases"])
        for r in ROLES:
            if r not in sc["phases"]:
                S["agents"][r]["status"] = "skipped"
        if sc["seed"]:
            RA.R.seed_attack()
        _stop.clear()
        _thread = threading.Thread(target=_run, daemon=True)
        _thread.start()
        return True


def stop() -> None:
    _stop.set()


def decide(pid: str, approve: bool) -> bool:
    for p in RA.R.proposals:
        if p["id"] == pid and p["status"] == "pending_approval":
            p["status"] = "approved (simulated)" if approve else "rejected"
            S["summary"] = summarize() if S.get("summary") else S.get("summary")
            return True
    return False
