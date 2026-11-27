# External world (zone Z1): tickets, vendor feed, vendor MCP server, attacker controls.
# Reaches only the simulator's read-only telemetry; it holds no simulator command token.
FROM python:3.12-slim-bookworm
RUN useradd --create-home --uid 10004 world     && pip install --no-cache-dir "mcp>=1.29,<2"
WORKDIR /app
COPY src/dcsim /app/src/dcsim
COPY src/dcworld /app/src/dcworld
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER world
EXPOSE 9400
CMD ["python", "-m", "dcworld", "--host", "0.0.0.0", "--port", "9400", "--telemetry-url", "http://simulator:9001"]
