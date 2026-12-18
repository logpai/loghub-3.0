from __future__ import annotations

from functools import lru_cache
import hashlib
from pathlib import Path

from pydantic import AnyHttpUrl, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
import yaml


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OA_", case_sensitive=True, extra="ignore")

    ENVIRONMENT: str
    KEYCLOAK_ISSUER: AnyHttpUrl
    JWT_AUDIENCE: str
    LLM_APPLICATION_ALLOWLIST_FILE: Path
    LLM_DEFAULT_APPLICATION: str
    LLM_ACTIVE_APPLICATION: str
    MODEL_LOCK_FILE: Path
    COMPONENT_LOCK_FILE: Path
    PROMPT_REGISTRY_FILE: Path
    PROMPT_BUNDLE_DIGEST: str
    AGENT_POLICY_FILE: Path
    TOOL_CATALOG_FILE: Path
    EGRESS_POLICY_FILE: Path
    REDACTION_POLICY_FILE: Path
    POLICY_LOCK_FILE: Path
    KNOWLEDGE_SNAPSHOT_ROOT: Path
    LLM_PROVIDER: str = "ollama"
    LLM_API_BASE_URL: AnyHttpUrl
    LLM_API_KEY: SecretStr = SecretStr("")
    LLM_MODEL: str
    AGENT_CONTROL_URL: AnyHttpUrl
    SERVICE_DELEGATION_SECRET: SecretStr
    RABBITMQ_URL: SecretStr = SecretStr("")
    EVENTS_ENABLED: bool = True
    VERSION_PROFILE_ID: str
    MAX_INPUT_TOKENS: int = Field(default=4096, ge=1, le=131072)
    MAX_OUTPUT_TOKENS: int = Field(default=1024, ge=1, le=32768)
    MAX_AGENT_STEPS: int = Field(default=8, ge=1, le=100)
    MAX_AGENT_DEPTH: int = Field(default=3, ge=1, le=20)
    MAX_CONCURRENT_RUNS: int = Field(default=4, ge=1, le=64)
    RUN_TIMEOUT_SECONDS: float = Field(default=120.0, gt=0, le=3600)
    HTTP_TIMEOUT_SECONDS: float = Field(default=10.0, gt=0, le=60)
    JWKS_CACHE_SECONDS: int = Field(default=300, ge=30, le=3600)
    DISABLE_UPSTREAM_TELEMETRY: bool = True
    OTEL_ENABLED: bool = True
    OTEL_EXPORTER_OTLP_TRACES_ENDPOINT: AnyHttpUrl = AnyHttpUrl(
        "http://otel-collector:4318/v1/traces"
    )
    OTEL_SAMPLE_RATIO: float = Field(default=1.0, ge=0, le=1)
    DATABASE_PATH: Path = Path("/var/lib/oa-llm-gateway/gateway.sqlite3")

    @field_validator("ENVIRONMENT")
    @classmethod
    def environment_is_known(cls, value: str) -> str:
        if value not in {"development", "test", "production"}:
            raise ValueError("must be development, test, or production")
        return value

    @field_validator("LLM_PROVIDER")
    @classmethod
    def provider_is_known(cls, value: str) -> str:
        if value not in {"ollama", "openai-compatible", "mock"}:
            raise ValueError("must be ollama, openai-compatible, or mock")
        return value

    @field_validator("PROMPT_BUNDLE_DIGEST")
    @classmethod
    def digest_is_sha256(cls, value: str) -> str:
        if not value.startswith("sha256:") or len(value) != 71:
            raise ValueError("must be a sha256 digest")
        return value

    def validate_files(self) -> None:
        for path in (
            self.LLM_APPLICATION_ALLOWLIST_FILE,
            self.MODEL_LOCK_FILE,
            self.COMPONENT_LOCK_FILE,
            self.PROMPT_REGISTRY_FILE,
            self.AGENT_POLICY_FILE,
            self.TOOL_CATALOG_FILE,
            self.EGRESS_POLICY_FILE,
            self.REDACTION_POLICY_FILE,
            self.POLICY_LOCK_FILE,
        ):
            if not path.is_file():
                raise ValueError(f"required configuration file does not exist: {path}")
        lock = yaml.safe_load(self.POLICY_LOCK_FILE.read_text(encoding="utf-8"))
        expected = lock.get("spec", {}).get("files", {})
        for path in (
            self.AGENT_POLICY_FILE,
            self.TOOL_CATALOG_FILE,
            self.EGRESS_POLICY_FILE,
            self.REDACTION_POLICY_FILE,
        ):
            digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
            if expected.get(path.name) != digest:
                raise ValueError(f"policy lock mismatch: {path.name}")


@lru_cache
def get_settings() -> Settings:
    settings = Settings()  # type: ignore[call-arg]
    settings.validate_files()
    return settings
