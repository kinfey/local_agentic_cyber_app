"""Export read-only GitHub Pages: docs/index.html, docs/case1.html, docs/case2.html and the raw result JSON files.

    python -m soc.export_static
"""
import json
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
NAV = ('<div style="position:fixed;right:12px;bottom:12px;z-index:9;background:#102a43;border:1px solid #2f7fd1;border-radius:999px;'
       'padding:6px 14px;font:13px sans-serif"><a href="index.html" style="color:#b9d8ff;text-decoration:none">&larr; Local Agentic Cyber Security Application</a></div>')

INDEX = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Local Agentic Cyber Security Application</title><style>
:root{--bg:#0b1220;--card:#121b2e;--line:#243250;--tx:#e6ecf7;--mut:#8fa0bf}
body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.6 -apple-system,"PingFang SC","PingFang TC","Segoe UI",sans-serif}
header{display:flex;gap:16px;align-items:center;padding:18px 28px;border-bottom:1px solid var(--line);flex-wrap:wrap}h1{font-size:22px;margin:0}.sp{flex:1}
select{background:#1a2742;color:var(--tx);border:1px solid var(--line);border-radius:8px;padding:8px 12px;font:inherit}
main{max-width:1200px;margin:auto;padding:24px}.lead{color:#cdd8ee;max-width:900px}
.cards{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin:20px 0}@media(max-width:900px){.cards{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px}.card h2{margin:0 0 6px;font-size:18px}
.card p{color:var(--mut);margin:6px 0 12px}.card img{width:100%;background:#fff;border-radius:8px}
a.btn{display:inline-block;background:#2563eb;color:#fff;text-decoration:none;border-radius:8px;padding:8px 16px;margin-right:8px}
.note{color:var(--mut);font-size:13px;margin-top:24px}
</style></head><body>
<header><h1 id="t"></h1><div class="sp"></div><select id="l"><option value="en">English</option><option value="zh-CN">简体中文</option><option value="zh-TW">繁體中文</option></select></header>
<main><p class="lead" id="lead"></p><div class="cards">
<div class="card"><h2 id="h1"></h2><p id="p1"></p><a class="btn" href="case1.html" id="b1"></a><br><br><img src="architecture.png" alt="Case 1 architecture"></div>
<div class="card"><h2 id="h2"></h2><p id="p2"></p><a class="btn" href="case2.html" id="b2"></a><br><br><img src="soc_architecture.png" alt="Case 2 architecture"></div>
</div><p class="note" id="n"></p><p class="note"><a style="color:#8fb8ff" href="https://github.com/kinfey/local_agentic_cyber_app">GitHub</a></p></main>
<script>
const T={
en:{t:"Local Agentic Cyber Security Application",lead:"A fully local agentic security playground: lokinfey/qwen3.5-cyber-4b quantized to GGUF INT4, served by llama.cpp with Metal, driving red, blue and green team agents against simulated targets. These pages are read-only snapshots of real runs; run the app locally to execute scenarios.",
h1:"Case 1 — Red team agents (Microsoft Agent Framework)",p1:"Three simulated scenarios, scored for recall, false positives, unverified evidence and scope violations.",b1:"View results",
h2:"Case 2 — Red / Blue / Green sub agents (DeepSeek Harness, Docker sandbox)",p2:"Lead agent delegating to three sub agents; data flow replays Red → Blue → Green.",b2:"View results & data flow",n:"All targets are simulated. No models are hosted here."},
"zh-CN":{t:"本地 Agentic 网络安全应用",lead:"完全本地的 agentic 安全实验：lokinfey/qwen3.5-cyber-4b 量化为 GGUF INT4，由 llama.cpp + Metal 提供服务，驱动红、蓝、绿队智能体针对模拟目标工作。本站页面是真实运行结果的只读快照；要执行场景请在本地运行应用。",
h1:"案例 1 — 红队智能体（Microsoft Agent Framework）",p1:"三个模拟场景，评估召回率、误报、未验证证据和范围违规。",b1:"查看结果",
h2:"案例 2 — 红 / 蓝 / 绿子智能体（DeepSeek Harness，Docker 沙箱）",p2:"主智能体委派三个子智能体；数据流按 红 → 蓝 → 绿 顺序回放。",b2:"查看结果与数据流",n:"所有目标均为模拟。此处不托管任何模型。"},
"zh-TW":{t:"本機 Agentic 網路安全應用",lead:"完全本機的 agentic 安全實驗：lokinfey/qwen3.5-cyber-4b 量化為 GGUF INT4，由 llama.cpp + Metal 提供服務，驅動紅、藍、綠隊智慧體針對模擬目標運作。本站頁面是真實執行結果的唯讀快照；要執行情境請在本機執行應用程式。",
h1:"案例 1 — 紅隊智慧體（Microsoft Agent Framework）",p1:"三個模擬情境，評估召回率、誤報、未驗證證據與範圍違規。",b1:"檢視結果",
h2:"案例 2 — 紅 / 藍 / 綠子智慧體（DeepSeek Harness，Docker 沙箱）",p2:"主智慧體委派三個子智慧體；資料流依 紅 → 藍 → 綠 順序重播。",b2:"檢視結果與資料流",n:"所有目標皆為模擬。此處不託管任何模型。"}};
const l=$=>document.getElementById($);let lang=localStorage.soc_lang||(navigator.language||"en").replace(/^zh-(CN|SG).*/,"zh-CN").replace(/^zh-(TW|HK).*/,"zh-TW");if(!T[lang])lang="en";
function r(){const x=T[lang];l("t").textContent=x.t;document.title=x.t;l("lead").textContent=x.lead;["h1","p1","b1","h2","p2","b2","n"].forEach(k=>l(k).textContent=x[k]);l("l").value=lang}
l("l").onchange=e=>{lang=e.target.value;localStorage.soc_lang=lang;r()};r();
</script></body></html>"""


def main():
    from redteam.dashboard import TEMPLATE
    (DOCS / "results").mkdir(exist_ok=True)

    hist = json.load(open(ROOT / "data" / "history.json"))
    case1 = {"model": "qwen3.5-cyber-4b", "backend": "llama.cpp (Metal, Q4_K_M)", "generated": time.strftime("%Y-%m-%d %H:%M"), "runs": hist["runs"]}
    json.dump(case1, open(DOCS / "results" / "case1_history.json", "w"), ensure_ascii=False, indent=1)
    html = TEMPLATE.replace("__LIVE__", "false").replace("__DATA__", json.dumps(case1, ensure_ascii=False).replace("</", "<\\/"))
    (DOCS / "case1.html").write_text(html.replace("</body>", NAV + "</body>"), encoding="utf-8")

    snap = json.load(open(ROOT / "data" / "soc" / "last_run.json"))
    red = (snap["agents"]["red"].get("score") or {})
    snap["range"] = {
        "exploited": [d["id"] for d in red.get("detail", []) if d["exploited"]],
        "violations": red.get("violations", []),
        "requests": sum(1 for f in snap["flow"] if f["label"] == "curl"),
    }
    for a in snap["agents"].values():
        a["commands"] = [c[:300] for c in a.get("commands", [])][-30:]
    json.dump(snap, open(DOCS / "results" / "case2_protect_run.json", "w"), ensure_ascii=False, indent=1)
    page = (ROOT / "soc" / "page.html").read_text(encoding="utf-8").replace("/logos/", "logos/")
    inject = "<script>window.SNAPSHOT=" + json.dumps(snap, ensure_ascii=False).replace("</", "<\\/") + ";</script>\n<script>\nconst L="
    page = page.replace("<script>\nconst L=", inject, 1).replace("</body>", NAV + "</body>")
    (DOCS / "case2.html").write_text(page, encoding="utf-8")
    (DOCS / "index.html").write_text(INDEX, encoding="utf-8")
    (DOCS / ".nojekyll").write_text("")
    print("exported to", DOCS)


if __name__ == "__main__":
    main()
