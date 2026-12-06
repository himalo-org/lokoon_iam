# Event Synchronization Diagrams — Lokoon IAM

## Transactional Outbox, RabbitMQ Topic Exchange, Retry & DLQ

```mermaid
flowchart LR
    subgraph Producers["IAM Producers"]
        US["user-service\n(iam.user.*)"]
        IAM["iam-management-api\n(iam.role.*, iam.organization.*,\niam.permission.*, iam.session.*,\niam.application.*, iam.security.alert)"]
    end

    subgraph Outbox["Transactional Outbox"]
        TX["PostgreSQL TX:\nDomain Table + Outbox Row"]
        RELAY["Outbox Relay\n(Publisher Confirms)"]
    end

    subgraph Broker["RabbitMQ Topology"]
        EX{{"Topic Exchange:\niam.events (durable)"}}
        Q_AUD["Queue: audit.iam.events"]
        Q_NOT["Queue: notifications.iam.events"]
        Q_PLC["Queue: places.iam.events"]
        Q_EVT["Queue: events.iam.events"]
        RETRY["Retry Exchange / Delay Queues\n(Exponential Backoff TTL)"]
        DLQ["Dead Letter Queue:\niam.events.dlq"]
    end

    subgraph Consumers["Idempotent Consumers"]
        C_AUD["audit-service\n(inbox dedup + hash chain)"]
        C_NOT["notification-service\n(inbox dedup + SMTP/Mailpit)"]
        C_PLC["places-adapter\n(inbox dedup + projection)"]
        C_EVT["events-adapter\n(inbox dedup + projection)"]
    end

    US --> TX
    IAM --> TX
    TX --> RELAY
    RELAY --> EX
    EX -->|"#"| Q_AUD
    EX -->|"iam.user.*, iam.credentials.*, iam.security.*"| Q_NOT
    EX -->|"iam.user.*, iam.role.*, iam.organization.*"| Q_PLC
    EX -->|"iam.user.*, iam.role.*, iam.organization.*"| Q_EVT

    Q_AUD --> C_AUD
    Q_NOT --> C_NOT
    Q_PLC --> C_PLC
    Q_EVT --> C_EVT

    C_NOT -->|"Transient Error"| RETRY
    RETRY -->|"Requeue"| Q_NOT
    C_NOT -->|"Max Retries Exceeded"| DLQ
```
