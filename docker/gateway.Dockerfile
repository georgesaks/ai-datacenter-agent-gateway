# Gateway image: MCP security gateway + authorization + execution broker.
# Bundles the opa CLI because the reused control plane evaluates Rego via
# `opa eval` (fail closed if missing). The safety engine is a separate container.
FROM openpolicyagent/opa:1.21.1-static AS opa

FROM python:3.12-slim-bookworm
COPY --from=opa /opa /usr/local/bin/opa
RUN useradd --create-home --uid 10001 gateway
WORKDIR /app
COPY vendor/ai-agent-security-control-plane /app/vendor/ai-agent-security-control-plane
RUN pip install --no-cache-dir "mcp>=1.29,<2" "jsonschema>=4.26,<5"
COPY policies /app/policies
COPY config /app/config
COPY src /app/src
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER gateway
# MCP over stdio; needs AGENT_IDENTITY_SIGNING_SECRET and DCGW_AGENT_TOKEN.
CMD ["python", "-m", "dcgateway", "serve"]
