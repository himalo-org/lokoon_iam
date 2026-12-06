"""Prometheus metrics (low-cardinality labels only) and OpenTelemetry tracing."""

from __future__ import annotations

import time
from typing import Any

from fastapi import FastAPI, Request, Response
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from starlette.middleware.base import BaseHTTPMiddleware

HTTP_REQUESTS_TOTAL = Counter(
    "iam_http_requests_total",
    "Total HTTP requests processed by IAM Management API",
    labelnames=("method", "route", "status_code"),
)

HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "iam_http_request_duration_seconds",
    "HTTP request latency in seconds",
    labelnames=("method", "route"),
)

OUTBOX_PUBLISHED_TOTAL = Counter(
    "iam_outbox_events_total",
    "Outbox events processed by IAM Management API",
    labelnames=("event_type", "status"),
)

POLICY_EVALUATIONS_TOTAL = Counter(
    "iam_policy_evaluations_total",
    "Policy simulation and authorization evaluations",
    labelnames=("decision",),
)

KEYCLOAK_SYNC_TOTAL = Counter(
    "iam_keycloak_sync_total",
    "Keycloak synchronization operations",
    labelnames=("operation", "status"),
)


class PrometheusMetricsMiddleware(BaseHTTPMiddleware):
    """Records low-cardinality HTTP metrics using matched FastAPI route templates."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        start = time.perf_counter()
        response = await call_next(request)
        elapsed = time.perf_counter() - start

        route_obj = request.scope.get("route")
        route_template = getattr(route_obj, "path", request.url.path)
        if route_template != "/metrics":
            HTTP_REQUESTS_TOTAL.labels(
                method=request.method,
                route=route_template,
                status_code=str(response.status_code),
            ).inc()
            HTTP_REQUEST_DURATION_SECONDS.labels(
                method=request.method,
                route=route_template,
            ).observe(elapsed)
        return response


def setup_opentelemetry(app: FastAPI, *, service_name: str, enabled: bool, otlp_endpoint: str) -> None:
    """Configure OpenTelemetry tracing when enabled."""
    if not enabled:
        return
    try:
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import (
            OTLPSpanExporter,
        )
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

        resource = Resource.create({"service.name": service_name})
        provider = TracerProvider(resource=resource)
        exporter = OTLPSpanExporter(endpoint=otlp_endpoint, insecure=True)
        provider.add_span_processor(BatchSpanProcessor(exporter))
        trace.set_tracer_provider(provider)
        FastAPIInstrumentor.instrument_app(app)
    except Exception:
        # Never prevent startup if collector is unreachable in local dev
        pass


def render_prometheus_metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
