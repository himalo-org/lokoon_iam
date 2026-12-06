"""Application settings loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: str = Field(default="development", alias="ENVIRONMENT")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    service_name: str = Field(default="lokoon-iam-management-api", alias="SERVICE_NAME")
    port: int = Field(default=8001, alias="IAM_SERVICE_PORT")

    iam_database_url: str = Field(
        default="postgresql+asyncpg://lokoon_iam_user:dev_iam_db_pass_change_me@127.0.0.1:5433/lokoon_iam",
        alias="IAM_DATABASE_URL",
    )

    kc_public_url: str = Field(default="http://localhost:8180", alias="KC_PUBLIC_URL")
    kc_internal_url: str = Field(default="http://localhost:8180", alias="KC_INTERNAL_URL")
    kc_realm: str = Field(default="lokoon", alias="KC_REALM")
    kc_issuer_url: str = Field(default="http://localhost:8180/realms/lokoon", alias="KC_ISSUER_URL")
    kc_jwks_url: str = Field(
        default="http://localhost:8180/realms/lokoon/protocol/openid-connect/certs",
        alias="KC_JWKS_URL",
    )
    kc_client_id: str = Field(default="lokoon-iam-management-api", alias="KC_CLIENT_ID")
    kc_client_secret: str = Field(
        default="dev_iam_mgmt_api_secret_change_me",
        alias="KC_CLIENT_IAM_MGMT_API_SECRET",
    )
    # Master-realm admin: only for explicit cross-realm ops (isolated realms). Unset in production.
    kc_bootstrap_admin_username: str = Field(
        default="",
        alias="KC_BOOTSTRAP_ADMIN_USERNAME",
    )
    kc_bootstrap_admin_password: str = Field(
        default="",
        alias="KC_BOOTSTRAP_ADMIN_PASSWORD",
    )
    kc_request_timeout_seconds: float = Field(default=10.0, alias="KC_REQUEST_TIMEOUT_SECONDS")

    auth_audience: str = Field(default="lokoon-iam-management-api", alias="AUTH_AUDIENCE")
    auth_leeway_seconds: int = Field(default=30, alias="AUTH_LEEWAY_SECONDS")

    rabbitmq_url: str = Field(
        default="amqp://lokoon_mq:dev_rabbitmq_pass_change_me@127.0.0.1:5673/%2Flokoon",
        alias="RABBITMQ_URL",
    )
    rabbitmq_enabled: bool = Field(default=False, alias="RABBITMQ_ENABLED")
    outbox_poll_interval_seconds: float = Field(default=2.0, alias="OUTBOX_POLL_INTERVAL_SECONDS")

    redis_url: str = Field(
        default="redis://:dev_redis_pass_change_me@127.0.0.1:6380/0",
        alias="REDIS_URL",
    )

    step_up_max_age_seconds: int = Field(default=300, alias="STEP_UP_MAX_AGE_SECONDS")
    impersonation_enabled: bool = Field(default=False, alias="IMPERSONATION_ENABLED")

    otel_enabled: bool = Field(default=False, alias="OTEL_ENABLED")
    otel_exporter_otlp_endpoint: str = Field(
        default="http://127.0.0.1:4317",
        alias="OTEL_EXPORTER_OTLP_ENDPOINT",
    )
    cors_allowed_origins: str = Field(
        default="http://localhost:3000,http://localhost:3101,http://localhost:3102,http://localhost:8080",
        alias="CORS_ALLOWED_ORIGINS",
    )

    @property
    def cors_origins_list(self) -> list[str]:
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
    return Settings()
