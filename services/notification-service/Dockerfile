FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Security fixes from Debian; uv is only for installing, it leaves the image below.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* && \
    pip install --no-cache-dir uv==0.5.14 && \
    groupadd --gid 10001 lokoon && \
    useradd --uid 10001 --gid lokoon --shell /bin/false --create-home lokoon

COPY packages/proto /app/packages/proto
COPY packages/python-auth-sdk /app/packages/python-auth-sdk
COPY packages/event-contracts /app/packages/event-contracts
COPY services/notification-service /app/services/notification-service

WORKDIR /app/services/notification-service
RUN uv sync --no-dev --frozen || uv sync --no-dev && \
    chown -R lokoon:lokoon /app && \
    pip uninstall -y -q uv

USER lokoon
EXPOSE 8003

CMD [".venv/bin/uvicorn", "notification_service.main:app", "--host", "0.0.0.0", "--port", "8003"]
