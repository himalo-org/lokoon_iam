"""Configuration for Lokoon Places IAM integration adapter."""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class PlacesAdapterSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PLACES_ADAPTER_", extra="ignore")

    auth_issuer_url: str = Field(default="http://localhost:8005/realms/lokoon")
    auth_jwks_url: str = Field(
        default="http://localhost:8005/realms/lokoon/protocol/openid-connect/certs"
    )
    audience: str = Field(default="lokoon-places-api")
    user_service_grpc_target: str = Field(default="127.0.0.1:50052")
    rabbitmq_url: str = Field(
        default="amqp://lokoon_mq:dev_rabbitmq_pass_change_me@127.0.0.1:5673/%2Flokoon"
    )
    # Optional transition mode for legacy EdDSA tokens issued by lokoon_places/services/iam
    enable_legacy_eddsa_transition: bool = Field(default=False)
    legacy_eddsa_issuer: str = Field(default="lokoon-places-iam")
    legacy_eddsa_public_key_pem: str | None = Field(default=None)
