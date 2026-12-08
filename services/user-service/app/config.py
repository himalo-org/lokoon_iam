"""Application settings for Lokoon User Service."""

from __future__ import annotations

from functools import lru_cache
from urllib.parse import quote

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    service_name: str = "lokoon-user-service"
    service_version: str = "0.1.0"
    environment: str = "development"
    log_level: str = "INFO"

    # Server ports
    user_service_host: str = "0.0.0.0"
    user_service_port: int = 8002
    user_grpc_host: str = "0.0.0.0"
    user_grpc_port: int = 50052
    enable_grpc_server: bool = True

    # PostgreSQL
    database_url: str | None = None
    postgres_host: str = "127.0.0.1"
    postgres_port: int = Field(default=5433, validation_alias="POSTGRES_HOST_PORT")
    user_db_name: str = "lokoon_user_service"
    user_db_user: str = "lokoon_user_service_user"
    user_db_password: str = "dev_user_db_pass_change_me"
    db_pool_size: int = 10
    db_max_overflow: int = 20
    db_echo: bool = False

    # Auth / OIDC
    auth_issuer_url: str = "http://localhost:8005/realms/lokoon"
    auth_jwks_url: str | None = None
    auth_audiences: str = "lokoon-user-service"
    auth_leeway_seconds: int = 30
    jwks_cache_ttl_seconds: int = 300

    # RabbitMQ
    rabbitmq_url: str | None = None
    rabbitmq_host: str = "127.0.0.1"
    rabbitmq_port: int = Field(default=5673, validation_alias="RABBITMQ_AMQP_HOST_PORT")
    rabbitmq_default_user: str = "lokoon_mq"
    rabbitmq_default_pass: str = "dev_rabbitmq_pass_change_me"
    rabbitmq_vhost: str = "/lokoon"
    rabbitmq_queue_name: str = "user-service.iam.events"
    rabbitmq_prefetch_count: int = 20
    rabbitmq_max_retries: int = 5
    rabbitmq_retry_delay_ms: int = 5000
    enable_rabbitmq_consumer: bool = True
    enable_outbox_relay: bool = True
    outbox_poll_interval_seconds: float = 1.0
    outbox_batch_size: int = 50

    # Observability
    otel_exporter_otlp_endpoint: str = ""
    otel_enabled: bool = False
    cors_allowed_origins: str = "http://localhost:3000,http://localhost:3101,http://localhost:3102,http://localhost:8080"

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        user = quote(self.user_db_user, safe="")
        password = quote(self.user_db_password, safe="")
        return (
            f"postgresql+asyncpg://{user}:{password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.user_db_name}"
        )

    @property
    def resolved_jwks_url(self) -> str:
        if self.auth_jwks_url:
            return self.auth_jwks_url
        return f"{self.auth_issuer_url.rstrip('/')}/protocol/openid-connect/certs"

    @property
    def resolved_audiences(self) -> tuple[str, ...]:
        parts = [item.strip() for item in self.auth_audiences.split(",") if item.strip()]
        return tuple(parts) if parts else ("lokoon-user-service",)

    @property
    def resolved_rabbitmq_url(self) -> str:
        if self.rabbitmq_url:
            return self.rabbitmq_url
        user = quote(self.rabbitmq_default_user, safe="")
        password = quote(self.rabbitmq_default_pass, safe="")
        vhost = quote(self.rabbitmq_vhost, safe="")
        return f"amqp://{user}:{password}@{self.rabbitmq_host}:{self.rabbitmq_port}/{vhost}"

    @property
    def resolved_cors_origins(self) -> list[str]:
        return [o.strip() for o in self.cors_allowed_origins.split(",") if o.strip()]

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
    """Return cached application Settings instance."""
    return Settings()
