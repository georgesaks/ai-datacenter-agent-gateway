# Simulated data center. Lives only on the internal `plant` network.
FROM python:3.12-slim-bookworm
RUN useradd --create-home --uid 10002 sim
WORKDIR /app
COPY src/dcsim /app/src/dcsim
ENV PYTHONPATH=/app/src PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER sim
CMD ["python", "-m", "dcsim"]
