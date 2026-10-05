# AEGIS — AI Artifact Neutralizer
FROM python:3.12-slim

LABEL org.opencontainers.image.title="AEGIS" \
      org.opencontainers.image.description="Local AI artifact scanner, quarantine vault and kill switch" \
      org.opencontainers.image.version="1.0.0"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    AEGIS_ROOT=/host AEGIS_DB=/data/aegis.db AEGIS_VAULT=/data/vault

RUN apt-get update && apt-get install -y --no-install-recommends tini \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/aegis
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY tests ./tests

VOLUME ["/data"]
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8765/api/health',timeout=3).status==200 else 1)"

# -s: with `pid: host` tini is not PID 1, so it registers as a subreaper instead.
ENTRYPOINT ["/usr/bin/tini", "-s", "--"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8765", "--workers", "1", "--no-server-header"]
