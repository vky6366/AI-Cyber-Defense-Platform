"""Runtime configuration. Everything is driven by environment variables."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _origins() -> tuple[str, ...]:
    raw = os.getenv("CORS_ORIGINS", "").strip()
    if not raw:
        return ()
    return tuple(o.strip() for o in raw.split(",") if o.strip())


def _csv_env(name: str) -> tuple[str, ...]:
    raw = os.getenv(name, "").strip()
    if not raw:
        return ()
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


@dataclass(frozen=True)
class Settings:
    app_name: str = "Kavach AI"
    env: str = os.getenv("KAVACH_ENV", "dev")
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./kavach.db")
    public_base_url: str = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")

    # Auth
    jwt_secret: str = os.getenv("JWT_SECRET", "dev-insecure-secret-change-me")
    jwt_ttl_minutes: int = int(os.getenv("JWT_TTL_MINUTES", "720"))

    # Optional LLM layer (detections never depend on it)
    llm_api_key: str = os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY") or ""
    llm_base_url: str = os.getenv("LLM_BASE_URL", "https://api.openai.com/v1")
    llm_model: str = os.getenv("LLM_MODEL", "gpt-4o-mini")
    llm_timeout_seconds: float = float(os.getenv("LLM_TIMEOUT_SECONDS", "25"))

    # Optional threat intelligence
    abuseipdb_api_key: str = os.getenv("ABUSEIPDB_API_KEY", "")

    # Optional outbound email (for "email" notification channels)
    smtp_host: str = os.getenv("SMTP_HOST", "")
    smtp_port: int = int(os.getenv("SMTP_PORT", "587"))
    smtp_user: str = os.getenv("SMTP_USER", "")
    smtp_password: str = os.getenv("SMTP_PASSWORD", "")
    smtp_from: str = os.getenv("SMTP_FROM", "")
    smtp_tls: bool = _env_bool("SMTP_TLS", True)

    # Platform operators allowed to view website leads (comma-separated emails)
    admin_emails: tuple[str, ...] = field(default_factory=lambda: _csv_env("PLATFORM_ADMIN_EMAILS"))

    # Auth/lead rate limiting (per client IP)
    auth_rate_limit: int = int(os.getenv("AUTH_RATE_LIMIT", "30"))
    auth_rate_window: int = int(os.getenv("AUTH_RATE_WINDOW", "300"))

    # Limits
    max_upload_bytes: int = int(os.getenv("MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
    max_events_per_ingest: int = int(os.getenv("MAX_EVENTS_PER_INGEST", "20000"))

    # Web
    cors_origins: tuple[str, ...] = field(default_factory=_origins)
    frontend_dir: Path = ROOT_DIR / "frontend"
    website_dir: Path = ROOT_DIR / "website"
    rules_file: Path = ROOT_DIR / "rules" / "builtin.yaml"
    samples_dir: Path = ROOT_DIR / "samples"

    @property
    def llm_enabled(self) -> bool:
        return bool(self.llm_api_key)

    @property
    def email_enabled(self) -> bool:
        return bool(self.smtp_host and self.smtp_from)


settings = Settings()

# Plan catalogue: (monthly incident limit, max seats)
PLANS: dict[str, dict] = {
    "pilot": {"label": "Pilot", "incident_limit": 200, "seats": 3},
    "growth": {"label": "Growth", "incident_limit": 2500, "seats": 10},
    "scale": {"label": "Scale", "incident_limit": 10000, "seats": 50},
    "enterprise": {"label": "Enterprise", "incident_limit": 100000, "seats": 500},
}
