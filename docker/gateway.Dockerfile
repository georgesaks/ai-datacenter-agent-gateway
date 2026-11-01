# Gateway image: MCP security gateway + authorization + execution broker.
# Bundles the opa CLI because the reused control plane evaluates Rego via
# `opa eval` (fail closed if missing). The safety engine is a separate container.
FROM openpolicyagent/opa:1.21.1-static AS opa

FROM python:3.12-slim-bookworm
COPY --from=opa /opa /usr/local/bin/opa
RUN useradd --create-home --uid 10001 gateway
WORKDIR /app
COPY vendor/ai-agent-security-control-plane /app/vendor/ai-agent-security-control-plane
COPY policies/authz /app/policies/authz
COPY src /app/src
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER gateway
CMD ["python", "-m", "dcgateway"]
