"""FastAPI entry point for locomo.keylocker (Isolated Security Plane — AD-017)."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.core.audit import append_audit_event
from app.core.config import settings
from app.core.database import close_pool, get_conn, init_pool, run_migrations
from app.core.security import session_store
from app.core.vault_state import vault_state
from app.domains.auth.router import router as auth_router
from app.domains.deploy.router import machine_router as deploy_machine_router
from app.domains.deploy.router import ui_router as deploy_ui_router
from app.domains.gateways.router import router as gateways_router
from app.domains.hitl.router import router as hitl_router
from app.domains.leases.reaper import ttl_reaper_loop
from app.domains.leases.router import machine_router as leases_machine_router
from app.domains.leases.router import ui_router as leases_ui_router
from app.domains.mcp.router import router as mcp_router
from app.domains.ssh.router import machine_router as ssh_machine_router
from app.domains.ssh.router import ui_router as ssh_ui_router
from app.domains.tokens.router import machine_router as tokens_machine_router
from app.domains.tokens.router import ui_router as tokens_ui_router
from app.domains.vault.router import router as vault_router

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("locomo.keylocker")

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    vault_state.configure_auto_lock(settings.AUTO_LOCK_MINUTES)
    init_pool()
    applied = run_migrations()
    with get_conn() as conn:
        append_audit_event(
            conn=conn,
            actor_type="system",
            actor_id="locomo-keylocker",
            action="BOOT",
            result="OK",
            metadata={"version": settings.APP_VERSION, "applied_migrations": applied},
        )
    reaper_task = asyncio.create_task(ttl_reaper_loop(interval_seconds=10))
    yield
    reaper_task.cancel()
    try:
        await reaper_task
    except asyncio.CancelledError:
        pass
    vault_state.lock()
    session_store.invalidate_all()
    close_pool()


app = FastAPI(
    title="Locomo KeyLocker — Zero-Exposure Vault & Sensitive-Tool Courier",
    version=settings.APP_VERSION,
    docs_url="/docs" if settings.ENV != "production" else None,
    redoc_url=None,
    lifespan=lifespan,
)

# Strict localhost-only CORS (never wildcard)
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.ALLOWED_ORIGINS),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Content-Type", "Authorization", "X-CSRF-Token"],
)


@app.middleware("http")
async def security_headers_and_host_guard(request: Request, call_next):
    # 1. Anti-DNS-Rebinding: strictly validate Host header
    raw_host = (request.headers.get("host") or "").split(":")[0].lower()
    if raw_host and raw_host not in settings.ALLOWED_HOSTS:
        return JSONResponse(status_code=400, content={"detail": "Invalid Host header."})

    response = await call_next(request)

    # 2. Hardened security headers (Zero-CDN strict CSP, no-store, anti-clickjacking)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        "connect-src 'self' ws://127.0.0.1:8250 ws://localhost:8250 ws://locomo-keylocker.localhost; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store, max-age=0"
    return response


@app.get("/health")
def health_check() -> dict[str, Any]:
    """Minimal liveness & DB readiness check (exposes no secrets or SQL errors)."""
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                db_ok = cur.fetchone() == (1,)
                cur.execute("SELECT EXISTS (SELECT 1 FROM vault_meta WHERE id = 1)")
                initialized = bool(cur.fetchone()[0])
    except Exception:
        logger.exception("Database health probe failed")
        return JSONResponse(
            status_code=503,
            content={"status": "degraded", "service": settings.APP_NAME, "db": False},
        )  # type: ignore[return-value]

    return {
        "status": "ok",
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "db": db_ok,
        "vault_initialized": initialized,
        "vault_unlocked": vault_state.is_unlocked(),
        "tmpfs_ready": settings.TMPFS_DIR.exists(),
    }


app.include_router(auth_router)
app.include_router(vault_router)
app.include_router(hitl_router)
app.include_router(tokens_ui_router)
app.include_router(tokens_machine_router)
app.include_router(ssh_ui_router)
app.include_router(ssh_machine_router)
app.include_router(leases_ui_router)
app.include_router(leases_machine_router)
app.include_router(deploy_ui_router)
app.include_router(deploy_machine_router)
app.include_router(gateways_router)
app.include_router(mcp_router)

# Serve bundled offline React SPA (Zero External CDN)
if (STATIC_DIR / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(STATIC_DIR / "assets")), name="assets")


@app.get("/", include_in_schema=False)
@app.get("/{full_path:path}", include_in_schema=False)
def serve_spa(full_path: str = ""):
    if full_path.startswith(("api/", "v1/", "health")):
        return JSONResponse(status_code=404, content={"detail": "Not found."})
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return JSONResponse(
        status_code=200,
        content={"service": settings.APP_NAME, "ui": "Frontend static bundle not built yet."},
    )
