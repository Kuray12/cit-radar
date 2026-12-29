"""Environment-based configuration. Every variable is documented in .env.example."""

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

APP_NAME = "CIT RADAR"
TAGLINE = "SEE EVERY THREAT. UNDERSTAND EVERY MOVE."
VERSION = "1.0.0"
USER_AGENT = f"CIT-RADAR/{VERSION}"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CITRADAR_", extra="ignore")

    environment: str = "production"
    database_url: str = "postgresql+psycopg://citradar:citradar@127.0.0.1:5432/citradar"
    redis_url: str = "redis://127.0.0.1:6379/0"
    secret_key: str = Field(min_length=32)
    public_url: str = "http://localhost:8088"
    cookie_secure: bool = True
    session_hours: int = 12
    remember_days: int = 30
    session_idle_minutes: int = 120
    # Hosts that sources (MISP, OpenCTI, TAXII...) may reach on private networks, comma separated.
    private_source_hosts: str = ""
    # LLM endpoints are administrator-configured and usually local (Ollama), so they are allowed by default.
    ai_allow_private: bool = True
    nvd_backfill_days: int = 30
    worker_concurrency: int = 2
    api_docs: bool = True
    log_level: str = "INFO"

    @field_validator("secret_key")
    @classmethod
    def not_a_placeholder(cls, v: str) -> str:
        if v.lower().startswith(("change", "replace", "example")):
            raise ValueError("CITRADAR_SECRET_KEY is still a placeholder; run scripts/init_env.py")
        return v

    @property
    def private_hosts(self) -> set[str]:
        return {h.strip().lower() for h in self.private_source_hosts.split(",") if h.strip()}


@lru_cache
def get_settings() -> Settings:
    return Settings()
