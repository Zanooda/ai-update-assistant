"""Core configuration and environment settings."""

from functools import lru_cache
from pathlib import Path
import secrets

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Update Assistant"
    debug: bool = False

    # Data & DB
    data_dir: Path = Field(default=Path("./data"))
    database_url: str = Field(default="sqlite+aiosqlite:///./data/update_assistant.db")

    # Security
    vault_master_key: str = Field(
        default="",
        description="Master key used to derive AES-256-GCM key for credential vault. "
        "If unset, a persisted random key file is created in data_dir for dev convenience.",
    )
    jwt_secret: str = Field(
        default="",
        description="JWT signing secret. Persisted in data_dir if unset.",
    )
    jwt_expire_minutes: int = 60 * 24 * 7  # 7 days
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:3000"]
    )

    # Default OpenAI-compatible AI endpoint (overridable in UI Settings)
    ai_base_url: str = Field(default="https://api.openai.com/v1")
    ai_api_key: str = Field(default="")
    ai_model: str = Field(default="gpt-4o")
    ai_temperature: float = Field(default=0.1)
    ai_max_iterations: int = Field(default=0)
    ai_max_concurrent_requests: int = Field(
        default=2,
        ge=1,
        description="Maximum simultaneous in-flight LLM API requests across concurrent upgrade jobs.",
    )
    ai_max_retries: int = Field(
        default=5,
        ge=0,
        description="Maximum retry attempts for transient LLM connection, timeout, rate-limit, or 5xx errors.",
    )

    # CVE Scanner settings
    osv_api_url: str = Field(default="https://api.osv.dev/v1")
    trivy_bin: str = Field(default="trivy")
    trivy_server_url: str = Field(default="")
    vuln_cache_ttl_hours: int = Field(default=12)

    # Optional initial admin bootstrap (optional; UI setup wizard works when empty)
    bootstrap_admin_username: str = Field(default="")
    bootstrap_admin_password: str = Field(default="")

    def ensure_runtime_secrets(self) -> None:
        """Ensure data_dir exists and generate stable dev secrets if env vars were not provided."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        for name in ("vault_master_key", "jwt_secret"):
            value = getattr(self, name)
            if value and (value.startswith("change-me") or len(value) < 32):
                raise RuntimeError(f"{name.upper()} is a placeholder or shorter than 32 characters; refusing to start")
        if not self.vault_master_key:
            key_file = self.data_dir / ".vault_key"
            if key_file.exists():
                self.vault_master_key = key_file.read_text(encoding="utf-8").strip()
            else:
                generated = secrets.token_urlsafe(48)
                key_file.write_text(generated, encoding="utf-8")
                key_file.chmod(0o600)
                self.vault_master_key = generated

        if not self.jwt_secret:
            jwt_file = self.data_dir / ".jwt_secret"
            if jwt_file.exists():
                self.jwt_secret = jwt_file.read_text(encoding="utf-8").strip()
            else:
                generated = secrets.token_urlsafe(48)
                jwt_file.write_text(generated, encoding="utf-8")
                jwt_file.chmod(0o600)
                self.jwt_secret = generated


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_runtime_secrets()
    return settings
