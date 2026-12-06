FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir uv==0.5.14 && \
    groupadd --gid 10001 lokoon && \
    useradd --uid 10001 --gid lokoon --shell /bin/false --create-home lokoon

COPY packages/proto /app/packages/proto
COPY packages/python-auth-sdk /app/packages/python-auth-sdk
COPY packages/event-contracts /app/packages/event-contracts
COPY apps/iam-management-api /app/apps/iam-management-api

WORKDIR /app/apps/iam-management-api
RUN uv sync --no-dev --frozen || uv sync --no-dev && \
    chown -R lokoon:lokoon /app

USER lokoon
EXPOSE 8001

CMD [".venv/bin/uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001"]
