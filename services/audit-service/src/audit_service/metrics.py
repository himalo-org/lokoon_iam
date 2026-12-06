"""Prometheus metrics and OpenTelemetry tracing setup for audit-service."""

from __future__ import annotations

import logging

from fastapi import FastAPI
from prometheus_client import Counter, Histogram

logger = logging.getLogger(__name__)

AUDIT_EVENTS_RECORDED = Counter(
    "lokoon_audit_events_recorded_total",
    "Total audit log events persisted",
    labelnames=("source", "resource", "action", "result"),
)
AUDIT_EVENTS_DUPLICATE = Counter(
    "lokoon_audit_events_duplicate_total",
    "Total duplicate audit events skipped idempotently",
    labelnames=("source",),
)
SECURITY_ALERTS_CREATED = Counter(
    "lokoon_audit_security_alerts_created_total",
    "Total security alerts generated",
    labelnames=("alert_type", "severity"),
)
CHAIN_VERIFICATIONS = Counter(
    "lokoon_audit_chain_verifications_total",
    "Total hash-chain integrity verification runs",
    labelnames=("valid",),
)
AUDIT_REQUEST_LATENCY = Histogram(
    "lokoon_audit_http_request_duration_seconds",
    "Audit service HTTP request latency",
    labelnames=("method", "path", "status"),
)


def setup_telemetry(app: FastAPI, service_name: str, otlp_endpoint: str, enabled: bool) -> None:
    """Configure OpenTelemetry tracing when OTEL_ENABLED is true."""
    if not enabled:
        return
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        resource = Resource.create({"service.name": service_name})
        provider = TracerProvider(resource=resource)
        exporter = OTLPSpanExporter(endpoint=otlp_endpoint, insecure=True)
        provider.add_span_processor(BatchSpanProcessor(exporter))
        trace.set_tracer_provider(provider)
        FastAPIInstrumentor.instrument_app(app)
        logger.info("OpenTelemetry tracing configured for %s -> %s", service_name, otlp_endpoint)
    except Exception as exc:  # pragma: no cover - defensive in offline environments
        logger.warning("OpenTelemetry initialization skipped: %s", exc)
