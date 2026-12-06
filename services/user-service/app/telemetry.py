"""Prometheus metrics and OpenTelemetry instrumentation for Lokoon User Service."""

from __future__ import annotations

import time
from typing import Any

from fastapi import FastAPI, Request, Response
from opentelemetry import trace
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import Settings

HTTP_REQUESTS_TOTAL = Counter(
    "user_service_http_requests_total",
    "Total HTTP requests served by User Service",
    labelnames=("method", "route", "status_code"),
)
HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "user_service_http_request_duration_seconds",
    "HTTP request latency in seconds",
    labelnames=("method", "route"),
)
OUTBOX_EVENTS_PUBLISHED_TOTAL = Counter(
    "user_service_outbox_events_published_total",
    "Total outbox events published to RabbitMQ",
    labelnames=("event_type",),
)
OUTBOX_EVENTS_FAILED_TOTAL = Counter(
    "user_service_outbox_events_failed_total",
    "Total outbox event publish failures",
    labelnames=("event_type",),
)
CONSUMED_IAM_EVENTS_TOTAL = Counter(
    "user_service_consumed_iam_events_total",
    "Total IAM events processed by User Service consumer",
    labelnames=("event_type", "outcome"),
)


class PrometheusMetricsMiddleware(BaseHTTPMiddleware):
    """Record low-cardinality Prometheus HTTP metrics without PII labels."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        start = time.perf_counter()
        response = await call_next(request)
        elapsed = time.perf_counter() - start
        route = request.scope.get("route")
        route_path = getattr(route, "path", request.url.path)
        if route_path != "/metrics":
            HTTP_REQUESTS_TOTAL.labels(
                method=request.method,
                route=route_path,
                status_code=str(response.status_code),
            ).inc()
            HTTP_REQUEST_DURATION_SECONDS.labels(
                method=request.method,
                route=route_path,
            ).observe(elapsed)
        return response


def configure_telemetry(app: FastAPI, settings: Settings) -> None:
    """Attach Prometheus middleware/endpoint and OpenTelemetry tracing."""
    app.add_middleware(PrometheusMetricsMiddleware)

    @app.get("/metrics", include_in_schema=False)
    async def metrics_endpoint() -> Response:
        return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

    if settings.otel_enabled:
        resource = Resource.create(
            {
                "service.name": settings.service_name,
                "service.version": settings.service_version,
                "deployment.environment": settings.environment,
            }
        )
        provider = TracerProvider(resource=resource)
        if settings.otel_exporter_otlp_endpoint:
            from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
            from opentelemetry.sdk.trace.export import BatchSpanProcessor

            exporter = OTLPSpanExporter(
                endpoint=settings.otel_exporter_otlp_endpoint, insecure=True
            )
            provider.add_span_processor(BatchSpanProcessor(exporter))
        trace.set_tracer_provider(provider)
        FastAPIInstrumentor.instrument_app(app, tracer_provider=provider)
