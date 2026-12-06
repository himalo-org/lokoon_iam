"""Configuration settings for notification-service."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Environment-driven settings for Lokoon Notification Service."""

    model_config = SettingsConfigDict(
        env_prefix="NOTIF_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    environment: str = Field(default="development", alias="ENVIRONMENT")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    service_name: str = Field(default="notification-service")
    http_host: str = Field(default="0.0.0.0")
    http_port: int = Field(default=8003)

    database_url: str = Field(
        default="postgresql+asyncpg://lokoon_notifications_user:dev_notif_db_pass_change_me@127.0.0.1:5433/lokoon_notifications",
        alias="DATABASE_URL",
    )
    db_pool_size: int = Field(default=10)
    db_max_overflow: int = Field(default=20)

    rabbitmq_url: str = Field(
        default="amqp://lokoon_mq:dev_rabbitmq_pass_change_me@127.0.0.1:5673/%2Flokoon",
        alias="RABBITMQ_URL",
    )
    rabbitmq_queue: str = Field(default="notifications.iam.events")
    rabbitmq_dlq: str = Field(default="notifications.iam.events.dlq")
    rabbitmq_retry_queue: str = Field(default="notifications.iam.events.retry")
    rabbitmq_exchange: str = Field(default="iam.events")
    rabbitmq_retry_exchange: str = Field(default="iam.events.retry")
    rabbitmq_dlx: str = Field(default="iam.events.dlx")
    rabbitmq_enabled: bool = Field(default=True)
    rabbitmq_prefetch_count: int = Field(default=20)
    rabbitmq_max_retries: int = Field(default=5)
    rabbitmq_retry_delay_ms: int = Field(default=15000)

    smtp_host: str = Field(default="127.0.0.1", alias="SMTP_HOST")
    smtp_port: int = Field(default=1026, alias="SMTP_PORT")
    smtp_from_address: str = Field(default="no-reply@lokoon.local", alias="SMTP_FROM_ADDRESS")
    smtp_from_name: str = Field(default="Lokoon Identity", alias="SMTP_FROM_NAME")
    smtp_username: str | None = Field(default=None, alias="SMTP_USERNAME")
    smtp_password: str | None = Field(default=None, alias="SMTP_PASSWORD")
    smtp_use_tls: bool = Field(default=False, alias="SMTP_USE_TLS")
    smtp_start_tls: bool = Field(default=False, alias="SMTP_START_TLS")
    smtp_timeout_seconds: float = Field(default=10.0)

    auth_issuer: str = Field(
        default="http://localhost:8180/realms/lokoon",
        alias="AUTH_ISSUER",
    )
    auth_jwks_url: str = Field(
        default="http://localhost:8180/realms/lokoon/protocol/openid-connect/certs",
        alias="AUTH_JWKS_URL",
    )
    auth_audiences: str = Field(
        default=(
            "lokoon-notification-service,lokoon-iam-management-api,"
            "lokoon-user-service,lokoon-account-portal,lokoon-admin-web"
        ),
        alias="AUTH_AUDIENCES",
    )

    webhook_signing_master_key: str = Field(
        default="dev-notification-webhook-key-change-in-production",
        alias="WEBHOOK_SIGNING_MASTER_KEY",
    )
    ssrf_block_private_ips: bool | None = Field(default=None, alias="SSRF_BLOCK_PRIVATE_IPS")
    webhook_timeout_seconds: float = Field(default=5.0)
    delivery_max_attempts: int = Field(default=3, ge=1, le=10)

    otel_enabled: bool = Field(default=False, alias="OTEL_ENABLED")
    otel_exporter_otlp_endpoint: str = Field(
        default="http://127.0.0.1:4317",
        alias="OTEL_EXPORTER_OTLP_ENDPOINT",
    )

    @property
    def audience_tuple(self) -> tuple[str, ...]:
        parts = tuple(p.strip() for p in self.auth_audiences.split(",") if p.strip())
        return parts or ("lokoon-notification-service",)

    @property
    def is_production(self) -> bool:
        return self.environment.lower() in {"production", "prod", "staging"}

    @property
    def block_private_webhooks(self) -> bool:
        if self.ssrf_block_private_ips is not None:
            return self.ssrf_block_private_ips
        return self.is_production

    @model_validator(mode="after")
    def _refuse_dev_placeholders_in_production(self) -> Settings:
        # Fail fast instead of running production on a committed dev secret/default.
        if self.environment.lower() in {"production", "prod", "staging"}:
            markers = ("change_me", "change-me", "changeme", "change-in-production")
            bad = sorted(
                k for k, v in self.model_dump().items()
                if isinstance(v, str) and any(m in v.lower() for m in markers)
            )
            if bad:
                raise ValueError(f"dev placeholder values not allowed in {self.environment}: {', '.join(bad)}")
        return self



@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
