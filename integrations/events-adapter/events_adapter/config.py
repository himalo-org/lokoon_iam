"""Configuration for Lokoon Events IAM integration adapter."""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class EventsAdapterSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="EVENTS_ADAPTER_", extra="ignore")

    auth_issuer_url: str = Field(default="http://localhost:8005/realms/lokoon")
    auth_jwks_url: str = Field(
        default="http://localhost:8005/realms/lokoon/protocol/openid-connect/certs"
    )
    audience: str = Field(default="lokoon-events-api")
    user_service_grpc_target: str = Field(default="127.0.0.1:50052")
    rabbitmq_url: str = Field(
        default="amqp://lokoon_mq:dev_rabbitmq_pass_change_me@127.0.0.1:5673/%2Flokoon"
    )
    # Disabled by default; only enable temporarily during HS256 -> RS256 migration cutover
    enable_legacy_hs256_transition: bool = Field(default=False)
    legacy_hs256_secret: str | None = Field(default=None)
    legacy_hs256_issuer: str = Field(default="around-user-service")
