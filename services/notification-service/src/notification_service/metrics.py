"""Prometheus metrics and OpenTelemetry tracing setup for notification-service."""

from __future__ import annotations

import logging

from fastapi import FastAPI
from prometheus_client import Counter, Histogram

logger = logging.getLogger(__name__)

NOTIFICATIONS_SENT = Counter(
    "lokoon_notifications_sent_total",
    "Total notifications processed",
    labelnames=("channel", "template_key", "status"),
)
NOTIFICATIONS_RETRIES = Counter(
    "lokoon_notifications_retries_total",
    "Total notification delivery retries",
    labelnames=("channel", "template_key"),
)
NOTIF_EVENTS_PROCESSED = Counter(
    "lokoon_notifications_events_processed_total",
    "Total RabbitMQ IAM events handled by notification-service",
    labelnames=("event_type", "outcome"),
)
NOTIF_REQUEST_LATENCY = Histogram(
    "lokoon_notifications_http_request_duration_seconds",
    "Notification service HTTP request latency",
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
    except Exception as exc:  # pragma: no cover
        logger.warning("OpenTelemetry initialization skipped: %s", exc)
