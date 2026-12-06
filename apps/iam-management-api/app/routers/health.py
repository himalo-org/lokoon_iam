"""Health, readiness, and Prometheus metrics endpoints."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.observability import render_prometheus_metrics

router = APIRouter(tags=["observability"])


@router.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok", "service": "lokoon-iam-management-api"}


@router.get("/readyz")
async def readyz(session: AsyncSession = Depends(get_db)) -> JSONResponse:
    try:
        await asyncio.wait_for(session.execute(text("SELECT 1")), timeout=3)
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ready", "database": "connected"},
        )
    except Exception:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": "not_ready", "database": "error"},
        )


@router.get("/metrics", include_in_schema=False)
async def metrics():
    return render_prometheus_metrics()
