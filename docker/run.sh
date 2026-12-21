#!/bin/sh
# Build and run the sandboxed agentic cyber app. Requires llama-server already listening on the host :8080
# (start it with --host 0.0.0.0, see README). Dashboard: http://127.0.0.1:8100
cd "$(dirname "$0")/.."
docker build -f docker/Dockerfile -t local-agentic-cyber .
exec docker run --rm --name local-agentic-cyber \
  -p 127.0.0.1:8100:8100 \
  --add-host host.docker.internal:host-gateway \
  --cap-drop ALL --cap-add NET_ADMIN --cap-add SETUID --cap-add SETGID \
  --security-opt no-new-privileges \
  --pids-limit 512 --memory 4g \
  local-agentic-cyber
