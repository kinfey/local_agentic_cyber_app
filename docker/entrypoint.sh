#!/bin/sh
# Egress allowlist: loopback (range on :9000) + the host model endpoint only. Everything else is dropped.
set -e
LLM_HOST=$(echo "$LLM_BASE_URL" | sed -E 's#^https?://([^:/]+).*#\1#')
LLM_PORT=$(echo "$LLM_BASE_URL" | sed -E 's#^https?://[^:/]+:([0-9]+).*#\1#')
LLM_IP=$(getent ahostsv4 "$LLM_HOST" | awk '{print $1; exit}')

iptables -P OUTPUT DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -p udp --dport 53 -j ACCEPT
iptables -A OUTPUT -d "$LLM_IP" -p tcp --dport "$LLM_PORT" -j ACCEPT

exec gosu soc python -m soc.server --host 0.0.0.0 --port 8100
