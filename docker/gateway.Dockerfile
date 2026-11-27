# Gateway image: MCP security gateway, authorization, approvals, reviewer API.
# Bundles the opa CLI because the reused control plane evaluates Rego via
# `opa eval` (fail closed if missing). The broker and the safety engine are
# separate containers the gateway cannot bypass.
FROM openpolicyagent/opa:1.21.1-static AS opa

FROM python:3.12-slim-bookworm
COPY --from=opa /opa /usr/local/bin/opa
RUN useradd --create-home --uid 10001 gateway
WORKDIR /app
COPY vendor/ai-agent-security-control-plane /app/vendor/ai-agent-security-control-plane
RUN pip install --no-cache-dir "mcp>=1.29,<2" "jsonschema>=4.26,<5" "cryptography>=44,<51"
COPY policies /app/policies
COPY config /app/config
COPY src /app/src
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER gateway
EXPOSE 8000 8001
CMD ["python", "-m", "dcgateway", "serve", "--http"]
