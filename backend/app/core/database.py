"""PostgreSQL connection pool and idempotent schema migration runner."""

from __future__ import annotations

import logging
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import psycopg
from psycopg_pool import ConnectionPool

from app.core.config import settings

logger = logging.getLogger(__name__)

_pool: ConnectionPool | None = None
MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"


def init_pool() -> ConnectionPool:
    """Initialize Psycopg3 connection pool (fail-closed if DB_PASSWORD missing)."""
    global _pool
    if _pool is None:
        _pool = ConnectionPool(
            conninfo=settings.database_url,
            min_size=1,
            max_size=10,
            open=True,
        )
        logger.info("Initialized KeyLocker PostgreSQL pool (db=%s, host=%s)", settings.DB_NAME, settings.DB_HOST)
    return _pool


def close_pool() -> None:
    global _pool
    if _pool is not None:
        _pool.close()
        _pool = None


@contextmanager
def get_conn() -> Iterator[psycopg.Connection]:
    pool = init_pool()
    with pool.connection() as conn:
        yield conn


def run_migrations() -> list[str]:
    """Apply all SQL migrations in app/migrations/ in lexical order idempotently."""
    applied: list[str] = []
    sql_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version VARCHAR(64) PRIMARY KEY,
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
                """
            )
        conn.commit()

        for sql_file in sql_files:
            version = sql_file.stem
            with conn.cursor() as cur:
                cur.execute("SELECT 1 FROM schema_migrations WHERE version = %s", (version,))
                if cur.fetchone():
                    continue
                cur.execute(sql_file.read_text(encoding="utf-8"))
                cur.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (version,))
            conn.commit()
            applied.append(version)
            logger.info("Applied migration %s", version)

    return applied
