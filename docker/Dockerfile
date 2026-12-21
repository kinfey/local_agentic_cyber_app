FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends curl iptables gosu \
    && rm -rf /var/lib/apt/lists/*
ARG PIP_INDEX_URL
RUN pip install --no-cache-dir deepseek-harness-sdk fastapi uvicorn httpx
RUN useradd -m -u 10001 soc

WORKDIR /app
COPY soc /app/soc
COPY docs/logos /app/docs/logos
COPY docker/entrypoint.sh /entrypoint.sh
RUN mkdir -p /app/data/soc && chown -R soc:soc /app/data && chmod +x /entrypoint.sh

# The model runs on the host (llama.cpp + Metal); the container only reaches it through this URL.
ENV LLM_BASE_URL=http://host.docker.internal:8080/v1 \
    LLM_MODEL=qwen3.5-cyber-4b \
    SOC_DATA=/app/data/soc
EXPOSE 8100
ENTRYPOINT ["/entrypoint.sh"]
