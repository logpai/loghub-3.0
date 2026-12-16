from __future__ import annotations

from functools import lru_cache

from pathlib import Path

from pydantic import AnyHttpUrl, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OA_", case_sensitive=True, extra="ignore")

    ENVIRONMENT: str
    FRAPPE_BASE_URL: AnyHttpUrl
    FRAPPE_API_KEY: SecretStr
    FRAPPE_API_SECRET: SecretStr
    NEXTCLOUD_URL: AnyHttpUrl
    FILES_PUBLIC_URL: AnyHttpUrl
    NEXTCLOUD_USER: str
    NEXTCLOUD_PASSWORD: SecretStr
    KEYCLOAK_ISSUER: AnyHttpUrl
    JWT_AUDIENCE: str
    RABBITMQ_URL: SecretStr
    OPENSEARCH_URL: AnyHttpUrl
    OPENSEARCH_USER: str
    OPENSEARCH_PASSWORD: SecretStr
    OPENSEARCH_CA_FILE: Path
    SEARCH_MAPPING_FILE: Path
    TENANT_ID: str
    VERSION_PROFILE_ID: str
    SERVICE_DELEGATION_SECRET: SecretStr = SecretStr("")
    LLM_GATEWAY_URL: AnyHttpUrl = AnyHttpUrl("http://llm-gateway:8080")
    UPLOAD_MAX_BYTES: int = Field(default=104_857_600, ge=1, le=1_073_741_824)
    HTTP_TIMEOUT_SECONDS: float = Field(default=10.0, gt=0, le=60)
    JWKS_CACHE_SECONDS: int = Field(default=300, ge=30, le=3600)
    OPENSEARCH_TIMEOUT_SECONDS: float = Field(default=5.0, gt=0, le=30)
    UPLOAD_TIMEOUT_SECONDS: float = Field(default=300.0, gt=0, le=1800)
    OTEL_ENABLED: bool = True
    OTEL_EXPORTER_OTLP_TRACES_ENDPOINT: AnyHttpUrl = AnyHttpUrl(
        "http://otel-collector:4318/v1/traces"
    )
    OTEL_SAMPLE_RATIO: float = Field(default=1.0, ge=0.0, le=1.0)
    RECONCILIATION_INTERVAL_SECONDS: int = Field(default=86_400, ge=60, le=604_800)
    DEPENDENCY_MAX_ATTEMPTS: int = Field(default=3, ge=1, le=5)
    DEPENDENCY_RETRY_BASE_SECONDS: float = Field(default=0.2, ge=0.01, le=2.0)
    CIRCUIT_FAILURE_THRESHOLD: int = Field(default=5, ge=2, le=20)
    CIRCUIT_RECOVERY_SECONDS: float = Field(default=30.0, ge=1.0, le=300.0)

    @field_validator("ENVIRONMENT")
    @classmethod
    def environment_is_known(cls, value: str) -> str:
        if value not in {"development", "test", "production"}:
            raise ValueError("must be development, test, or production")
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
