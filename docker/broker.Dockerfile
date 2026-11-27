# Execution broker: the only service on the control, safety, and plant networks.
# Holds the receipt VERIFY key only; it can check receipts but never mint them.
FROM python:3.12-slim-bookworm
RUN useradd --create-home --uid 10003 broker     && pip install --no-cache-dir "cryptography>=44,<51"
WORKDIR /app
COPY src/dcbroker /app/src/dcbroker
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER broker
EXPOSE 9100
CMD ["python", "-m", "dcbroker", "--host", "0.0.0.0", "--port", "9100"]
