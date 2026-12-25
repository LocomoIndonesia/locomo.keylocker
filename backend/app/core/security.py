"""Web UI Session Management, CSRF Verification, and Rate Limiting."""

from __future__ import annotations

import secrets
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass

from fastapi import Cookie, Header, HTTPException, Request, Response


def validate_uuid(value: str, label: str = "id") -> str:
    """Validate UUID path parameter strictly (returns HTTP 400 instead of DB 500)."""
    try:
        return str(uuid.UUID(str(value).strip()))
    except (ValueError, AttributeError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid {label} UUID format.") from exc

from app.core.config import settings
from app.core.crypto import constant_time_equals
from app.core.vault_state import vault_state

# TODO(security): Upgrade cookie names to __Host-kl_session & __Host-kl_csrf once local HTTPS (mkcert) is enabled on Nginx.
SESSION_COOKIE_NAME = "kl_session"
CSRF_COOKIE_NAME = "kl_csrf"


@dataclass
class WebSession:
    session_id: str
    csrf_token: str
    created_at: float
    expires_at: float


class SessionStore:
    """Server-side in-memory session registry bound strictly to vault unlock lifecycle."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._sessions: dict[str, WebSession] = {}

    def create(self, ttl_seconds: int | None = None) -> WebSession:
        ttl = ttl_seconds or settings.SESSION_TTL_SECONDS
        now = time.monotonic()
        sess = WebSession(
            session_id=secrets.token_urlsafe(32),
            csrf_token=secrets.token_urlsafe(32),
            created_at=now,
            expires_at=now + ttl,
        )
        with self._lock:
            self._prune_unlocked()
            self._sessions[sess.session_id] = sess
        return sess

    def get(self, session_id: str | None) -> WebSession | None:
        if not session_id:
            return None
        now = time.monotonic()
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                return None
            if now >= sess.expires_at or not vault_state.is_unlocked():
                self._sessions.pop(session_id, None)
                return None
            return sess

    def invalidate_all(self) -> None:
        with self._lock:
            self._sessions.clear()

    def _prune_unlocked(self) -> None:
        now = time.monotonic()
        expired = [sid for sid, s in self._sessions.items() if now >= s.expires_at]
        for sid in expired:
            self._sessions.pop(sid, None)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory rate limiter for auth & API abuse defense."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, max_requests: int, window_seconds: int) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._buckets[key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= max_requests:
                raise HTTPException(
                    status_code=429,
                    detail="Too many requests. Please wait before retrying.",
                )
            q.append(now)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


session_store = SessionStore()
rate_limiter = SlidingWindowRateLimiter()


def is_https_request(request: Request) -> bool:
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme).lower()
    return proto == "https"


def set_csrf_cookie(response: Response, request: Request, csrf_token: str) -> None:
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,  # Readable by same-origin JS to send in X-CSRF-Token header
        secure=is_https_request(request),
        samesite="strict",
        path="/",
    )


def set_session_cookies(response: Response, request: Request, sess: WebSession) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=sess.session_id,
        httponly=True,
        secure=is_https_request(request),
        samesite="strict",
        max_age=settings.SESSION_TTL_SECONDS,
        path="/",
    )
    set_csrf_cookie(response, request, sess.csrf_token)


def clear_session_cookies(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/")


def require_csrf(
    kl_csrf: str | None = Cookie(default=None),
    x_csrf_token: str | None = Header(default=None),
) -> str:
    """Validate Double-Submit CSRF token on all state-changing UI endpoints."""
    if not kl_csrf or not x_csrf_token or not constant_time_equals(kl_csrf, x_csrf_token):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")
    return x_csrf_token


def require_authenticated_session(
    request: Request,
    kl_session: str | None = Cookie(default=None),
) -> WebSession:
    """Require both a valid server-side session and an unlocked vault."""
    client_ip = request.client.host if request.client else "local"
    rate_limiter.check(f"api:{client_ip}", max_requests=240, window_seconds=60)
    sess = session_store.get(kl_session)
    if sess is None:
        raise HTTPException(status_code=401, detail="Vault is locked or session expired.")
    return sess


def require_authenticated_csrf(
    request: Request,
    kl_session: str | None = Cookie(default=None),
    kl_csrf: str | None = Cookie(default=None),
    x_csrf_token: str | None = Header(default=None),
) -> WebSession:
    """Require authenticated session AND matching synchronizer + double-submit CSRF token."""
    sess = require_authenticated_session(request, kl_session)
    if (
        not kl_csrf
        or not x_csrf_token
        or not constant_time_equals(kl_csrf, x_csrf_token)
        or not constant_time_equals(sess.csrf_token, x_csrf_token)
    ):
        raise HTTPException(status_code=403, detail="CSRF verification failed.")
    return sess
