# ADR-0004: Transactional Outbox & RabbitMQ Event Synchronization (`iam.events`)

- **Status:** Accepted
- **Date:** 2026-12-06

## Context

In `D:\lokoon_events`, role changes or account deletion schedules do not propagate in real time to downstream services (causing stale claims or active tokens after deletion). Synchronous cross-service HTTP/gRPC fan-out creates tight coupling and partial-failure hazards.

## Decision

Use **RabbitMQ** (durable topic exchange `iam.events`) paired with a **Transactional Outbox** in `user-service` and `iam-management-api` and a shared **`packages/event-contracts`** library:
- Every state change writes the aggregate mutation and an outbox event row in the same PostgreSQL transaction.
- Events use a versioned Pydantic v2 envelope (`event_id`, `event_type`, `schema_version`, `aggregate_id`, `aggregate_version`, `timestamp`, `correlation_id`, `causation_id`, `producer`, minimal `payload` with zero secrets).
- Consumers (`audit-service`, `notification-service`, `places-adapter`, `events-adapter`) use an idempotent `inbox(event_id)` deduplication table and bounded retry queues routed to `iam.events.dlq` on permanent failure.

## Consequences

- **Positive:** Guarantees at-least-once delivery without dual-write inconsistency; decouples IAM from downstream service availability; feeds immutable audit & transactional emails reliably.
- **Negative:** Downstream read projections are eventually consistent (milliseconds–seconds), requiring critical security revocations (`iam.session.revoked`, `iam.user.suspended`) to also enforce short JWT lifetimes + auth-service session termination.
