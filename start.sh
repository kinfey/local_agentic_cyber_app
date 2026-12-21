#!/bin/sh
# Start llama.cpp (Metal) + Case 1 dashboard (:8000) and Case 2 dashboard (:8100)
cd "$(dirname "$0")"
curl -s localhost:8080/health >/dev/null || nohup llama.cpp/build/bin/llama-server \
  -m models/gguf/qwen3.5-cyber-4b-Q4_K_M.gguf -ngl 99 -c 65536 -np 2 --host 0.0.0.0 --port 8080 \
  --alias qwen3.5-cyber-4b --jinja --reasoning-budget 0 > server.log 2>&1 &
. .venv/bin/activate
python -m soc.server --port 8100 > soc.log 2>&1 &
exec python -m redteam.server --port 8000
