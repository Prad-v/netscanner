FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
ENV PYTHONPATH=/app

RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    iputils-ping \
    net-tools \
    traceroute \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY backend/services/scanner-agent/requirements.txt .
RUN pip install -r requirements.txt

COPY backend/services/scanner-agent/app ./app

# Wireshark manuf OUI database for Fing-like vendor recognition (best-effort at build).
RUN mkdir -p /app/app/data \
    && curl -fsSL --retry 3 -o /app/app/data/manuf \
      https://www.wireshark.org/download/automated/data/manuf \
    || curl -fsSL --retry 3 -o /app/app/data/manuf \
      https://gitlab.com/wireshark/wireshark/-/raw/master/manuf \
    || echo "# manuf download failed — fallback OUI map will be used" > /app/app/data/manuf

EXPOSE 8080

FROM base AS runtime
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]

FROM base AS test
COPY backend/services/scanner-agent/requirements-dev.txt .
RUN pip install -r requirements-dev.txt
COPY tests /app/tests
# Mobile app-lock contract checks read these paths from the repo root.
COPY docs /app/docs
COPY mobile/ios/NetScanner/Info.plist /app/mobile/ios/NetScanner/Info.plist
COPY mobile/ios/NetScanner/NetScanner.entitlements /app/mobile/ios/NetScanner/NetScanner.entitlements
CMD ["pytest", "-q", "/app/tests"]
