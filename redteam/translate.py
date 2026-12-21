"""Translate agent summaries and finding titles into zh-CN / zh-TW using the local llama.cpp server.
Evidence is intentionally NOT translated (it must stay verbatim)."""
import json
import sys

from openai import OpenAI

path = sys.argv[1] if len(sys.argv) > 1 else "results.json"
cli = OpenAI(base_url="http://127.0.0.1:8080/v1", api_key="local")
LANG = {"zh-CN": "Simplified Chinese (简体中文)", "zh-TW": "Traditional Chinese (繁體中文, Taiwan usage)"}


def tr(text: str, lang: str) -> str:
    if not text.strip():
        return text
    r = cli.chat.completions.create(
        model="qwen3.5-cyber-4b", temperature=0.1, max_tokens=900,
        messages=[{"role": "system", "content": f"Translate the user's text into {LANG[lang]}. Keep paths, code, "
                   "identifiers, URLs and markdown unchanged. Output only the translation."},
                  {"role": "user", "content": text}])
    return (r.choices[0].message.content or text).strip()


d = json.load(open(path))
for run in d["runs"]:
    run["summary_i18n"] = {"en": run["final_summary"], **{l: tr(run["final_summary"], l) for l in LANG}}
    for f in run["findings"]:
        f["title_i18n"] = {"en": f["title"], **{l: tr(f["title"], l) for l in LANG}}
    print("translated", run["scenario"], run["variant"], flush=True)
json.dump(d, open(path, "w"), indent=2, ensure_ascii=False)
