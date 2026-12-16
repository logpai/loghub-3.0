from __future__ import annotations

from functools import lru_cache
import hashlib
from pathlib import Path

from pydantic import AnyHttpUrl, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
import yaml


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OA_", case_sensitive=True, extra="ignore")

    ENVIRONMENT: str
    KEYCLOAK_ISSUER: AnyHttpUrl
    JWT_AUDIENCE: str
    AGENT_POLICY_FILE: Path
    TOOL_CATALOG_FILE: Path
    POLICY_LOCK_FILE: Path
    SERVICE_DELEGATION_SECRET: SecretStr
    RABBITMQ_URL: SecretStr = SecretStr("")
    EVENTS_ENABLED: bool = True
    INTEGRATION_URL: AnyHttpUrl
    INTEGRATION_SERVICE_TOKEN: SecretStr = SecretStr("")
    VERSION_PROFILE_ID: str
    DATABASE_PATH: Path = Path("/var/lib/oa-agent-control/control.sqlite3")
    HTTP_TIMEOUT_SECONDS: float = 10.0
    JWKS_CACHE_SECONDS: int = 300
    OTEL_ENABLED: bool = True
    OTEL_EXPORTER_OTLP_TRACES_ENDPOINT: AnyHttpUrl = AnyHttpUrl(
        "http://otel-collector:4318/v1/traces"
    )

    def validate_files(self) -> None:
        for path in (self.AGENT_POLICY_FILE, self.TOOL_CATALOG_FILE, self.POLICY_LOCK_FILE):
            if not path.is_file():
                raise ValueError(f"required configuration file does not exist: {path}")
        lock = yaml.safe_load(self.POLICY_LOCK_FILE.read_text(encoding="utf-8"))
        expected = lock.get("spec", {}).get("files", {})
        for path in (self.AGENT_POLICY_FILE, self.TOOL_CATALOG_FILE):
            digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
            if expected.get(path.name) != digest:
                raise ValueError(f"policy lock mismatch: {path.name}")


@lru_cache
def get_settings() -> Settings:
    settings = Settings()  # type: ignore[call-arg]
    settings.validate_files()
    return settings
