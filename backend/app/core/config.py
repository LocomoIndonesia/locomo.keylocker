"""Single Source of Truth (SSOT) configuration for locomo.keylocker."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote_plus


@dataclass(frozen=True)
class Settings:
    APP_NAME: str = "locomo.keylocker"
    APP_VERSION: str = "1.0.0-alpha.0"
    ENV: str = os.getenv("KEYLOCKER_ENV", "production")
    HOST: str = os.getenv("KEYLOCKER_HOST", "127.0.0.1")
    PORT: int = int(os.getenv("KEYLOCKER_PORT", "8250"))
    AUTO_LOCK_MINUTES: int = int(os.getenv("KEYLOCKER_AUTO_LOCK_MINUTES", "120"))
    TMPFS_DIR: Path = Path(os.getenv("KEYLOCKER_TMPFS_DIR", "/run/keylocker"))
    BLOBS_DIR: Path = Path(os.getenv("KEYLOCKER_BLOBS_DIR", "/var/lib/keylocker/blobs"))

    # Database config — NEVER hardcode credentials
    DB_HOST: str = os.getenv("KEYLOCKER_DB_HOST", "locomo-pgvector-db")
    DB_PORT: int = int(os.getenv("KEYLOCKER_DB_PORT", "5432"))
    DB_NAME: str = os.getenv("KEYLOCKER_DB_NAME", "locomo_keylocker")
    DB_USER: str = os.getenv("KEYLOCKER_DB_USER", "keylocker_user")
    DB_PASSWORD: str = os.getenv("KEYLOCKER_DB_PASSWORD", "")

    # Strict localhost-only allowed Host headers (DNS Rebinding protection)
    ALLOWED_HOSTS: tuple[str, ...] = (
        "127.0.0.1",
        "localhost",
        "locomo-keylocker",
        "locomo-keylocker.localhost",
    )
    ALLOWED_ORIGINS: tuple[str, ...] = (
        "http://127.0.0.1:8250",
        "http://localhost:8250",
        "http://locomo-keylocker.localhost",
        "https://locomo-keylocker.localhost",
    )
    MAX_UPLOAD_BYTES: int = int(os.getenv("KEYLOCKER_MAX_UPLOAD_BYTES", str(25 * 1024 * 1024)))
    SESSION_TTL_SECONDS: int = int(os.getenv("KEYLOCKER_SESSION_TTL_SECONDS", "7200"))

    @property
    def database_url(self) -> str:
        """Build PostgreSQL DSN safely without exposing literal fallbacks."""
        if not self.DB_PASSWORD:
            raise RuntimeError(
                "KEYLOCKER_DB_PASSWORD is not configured; refusing to start (fail-closed)."
            )
        user_q = quote_plus(self.DB_USER)
        pass_q = quote_plus(self.DB_PASSWORD)
        # TODO(security): Upgrade internal Docker DB link to mTLS once shared pgvector-db enables SSL certs.
        return f"postgresql://{user_q}:{pass_q}@{self.DB_HOST}:{self.DB_PORT}/{self.DB_NAME}"


settings = Settings()
