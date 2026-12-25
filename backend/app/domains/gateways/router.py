"""Sensitive Tool Gateways Router: HTTP/API Proxy, Git Proxy, DB Proxy, & Whitelisted CLI Broker."""

from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
import psycopg
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.core.audit import append_audit_event
from app.core.config import settings
from app.core.database import get_conn
from app.core.scrubber import extract_secrets_from_payload, scrub_text
from app.domains.leases.reaper import secure_zero_and_remove_path
from app.domains.ssh.router import _decrypt_item_for_internal_use
from app.domains.tokens.router import AuthenticatedAgentToken, require_agent_token
from app.domains.gateways.ssrf import SSRFBlockedError, validate_outbound_url

router = APIRouter(prefix="/v1", tags=["Sensitive Tool Gateways"])

# Hardcoded allowlist of safe binaries for /v1/broker/exec (NEVER shell, bash, sh, env, printenv, cat)
# python3 is disabled by default (opt-in via KEYLOCKER_ALLOW_PYTHON_BROKER=true) to prevent arbitrary network egress.
_BASE_BROKER_BINARIES: frozenset[str] = frozenset(
    {
        "git",
        "ssh-keygen",
        "tar",
        "gzip",
    }
)
ALLOWED_BROKER_BINARIES: frozenset[str] = (
    _BASE_BROKER_BINARIES | {"python3"}
    if os.getenv("KEYLOCKER_ALLOW_PYTHON_BROKER", "false").lower() in ("true", "1", "yes")
    else _BASE_BROKER_BINARIES
)
FORBIDDEN_BROKER_ARGS: dict[str, tuple[str, ...]] = {
    "git": ("-c", "--exec-path", "--upload-pack", "--receive-pack", "core.sshcommand", "core.pager"),
    "tar": ("--to-command", "--checkpoint-action", "--rsh-command", "-I", "--use-compress-program"),
}

FORBIDDEN_SQL_RE = re.compile(
    r"(?i)\b(?:DROP|TRUNCATE|DELETE|UPDATE|INSERT|ALTER|CREATE|GRANT|REVOKE|COPY|EXECUTE|CALL|DO|SET\s+ROLE|PG_READ_FILE|PG_LS_DIR)\b"
)


class HttpProxyRequest(BaseModel):
    secret_handle: str = Field(..., min_length=6, max_length=255)
    secret_field: str = Field(default="api_key", min_length=1, max_length=64)
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "GET"
    url: str = Field(..., min_length=10, max_length=2048)
    auth_scheme: Literal["bearer", "header", "basic"] = "bearer"
    auth_header_name: str = Field(default="Authorization", min_length=1, max_length=64)
    headers: dict[str, str] = Field(default_factory=dict)
    json_body: Any = None
    timeout_seconds: int = Field(default=30, ge=2, le=120)


class GitProxyRequest(BaseModel):
    secret_handle: str = Field(..., min_length=6, max_length=255)
    repo_url: str = Field(..., min_length=12, max_length=512)
    action: Literal["ls-remote"] = "ls-remote"
    ref: str | None = Field(default=None, max_length=128)


class DbProxyRequest(BaseModel):
    secret_handle: str = Field(..., min_length=6, max_length=255)
    mode: Literal["select_readonly", "schema_inspect"] = "select_readonly"
    query: str = Field(default="", max_length=4000)
    max_rows: int = Field(default=100, ge=1, le=500)


class BrokerExecRequest(BaseModel):
    argv: list[str] = Field(..., min_length=1, max_length=64)
    secret_bindings: dict[str, str] = Field(default_factory=dict)  # ENV_NAME -> lkl://handle#field
    timeout_seconds: int = Field(default=30, ge=2, le=120)


def _lookup_scoped_item(conn: Any, agent: AuthenticatedAgentToken, handle: str) -> tuple[str, str, dict[str, Any]]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id, section_id, meta_public FROM vault_items WHERE handle = %s",
            (handle,),
        )
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail=f"Secret handle not found: {handle}")
    item_id, section_id, meta_public = str(row[0]), str(row[1]), row[2] or {}
    agent.check_item_access(section_id, handle)
    return item_id, section_id, meta_public


def _extract_allowed_domains(meta_public: dict[str, Any], payload: dict[str, Any]) -> list[str]:
    domains: list[str] = []
    raw_allowed = meta_public.get("allowed_domains")
    if isinstance(raw_allowed, list):
        domains.extend(str(d) for d in raw_allowed if d)
    endpoint = str(payload.get("endpoint") or payload.get("host") or "").strip()
    if endpoint:
        parsed = urlparse(endpoint if "://" in endpoint else f"https://{endpoint}")
        if parsed.hostname:
            domains.append(parsed.hostname)
    return list(dict.fromkeys(domains))


# ── 1. HTTP / API Secret Proxy (Anti-SSRF + Strip Redirect) ───────────────────

@router.post("/gateways/http")
def http_secret_proxy(
    data: HttpProxyRequest,
    agent: AuthenticatedAgentToken = Depends(require_agent_token),
) -> dict[str, Any]:
    """Perform an outbound HTTPS API request injecting the vault secret at transport layer."""
    agent.check_mode("http_proxy")

    with get_conn() as conn:
        item_id, _sec, meta_public = _lookup_scoped_item(conn, agent, data.secret_handle)
        _h, _env, payload = _decrypt_item_for_internal_use(conn, item_id)
        allowed_domains = _extract_allowed_domains(meta_public, payload)

        try:
            validated_url = validate_outbound_url(data.url, allowed_domains=allowed_domains, resolve_dns=True)
        except SSRFBlockedError as exc:
            append_audit_event(
                conn=conn,
                actor_type="agent",
                actor_id=f"{agent.agent_harness}:{agent.name}",
                action="HTTP_PROXY",
                target_handle=data.secret_handle,
                result="DENIED",
                metadata={"reason": str(exc), "url_host": urlparse(data.url).hostname},
            )
            raise HTTPException(status_code=403, detail=f"SSRF/Domain policy blocked request: {exc}") from exc

        secret_val = str(payload.get(data.secret_field) or payload.get("api_key") or payload.get("token") or "").strip()
        if not secret_val:
            raise HTTPException(status_code=400, detail=f"Field '{data.secret_field}' not found in vault item.")

        active_secrets = [*extract_secrets_from_payload(payload), secret_val]

        # Sanitize caller headers (strip caller attempts to spoof auth header)
        outbound_headers = {
            k: v
            for k, v in data.headers.items()
            if k.lower() not in ("authorization", "host", "cookie", data.auth_header_name.lower())
        }
        if data.auth_scheme == "bearer":
            outbound_headers["Authorization"] = f"Bearer {secret_val}"
        elif data.auth_scheme == "header":
            outbound_headers[data.auth_header_name] = secret_val
        elif data.auth_scheme == "basic":
            user = str(payload.get("username") or "")
            b64 = base64.b64encode(f"{user}:{secret_val}".encode("utf-8")).decode("ascii")
            outbound_headers["Authorization"] = f"Basic {b64}"

        # CRITICAL: follow_redirects=False guarantees auth headers NEVER leak to cross-domain 302 targets
        try:
            with httpx.Client(timeout=float(data.timeout_seconds), follow_redirects=False) as hc:
                resp = hc.request(
                    method=data.method,
                    url=validated_url,
                    headers=outbound_headers,
                    json=data.json_body,
                )
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"Upstream HTTPS call failed: {type(exc).__name__}") from exc

        scrubbed_body = scrub_text(resp.text[:262144], active_secrets)
        safe_resp_headers = {
            k: scrub_text(v, active_secrets)
            for k, v in resp.headers.items()
            if k.lower() not in ("set-cookie",)
        }

        audit = append_audit_event(
            conn=conn,
            actor_type="agent",
            actor_id=f"{agent.agent_harness}:{agent.name}",
            action="HTTP_PROXY",
            target_handle=data.secret_handle,
            result="OK" if resp.status_code < 400 else "ERROR",
            metadata={
                "method": data.method,
                "target_host": urlparse(validated_url).hostname,
                "status_code": resp.status_code,
            },
        )

    return {
        "status_code": resp.status_code,
        "headers": safe_resp_headers,
        "body": scrubbed_body,
        "audit_seq_id": audit["seq_id"],
    }


# ── 2. Git Remote Proxy (Zero ghp_ in .git/config) ────────────────────────────

@router.post("/gateways/git")
def git_remote_proxy(
    data: GitProxyRequest,
    agent: AuthenticatedAgentToken = Depends(require_agent_token),
) -> dict[str, Any]:
    """Run authenticated read/remote Git queries using PAT from vault without storing token on disk."""
    agent.check_mode("git_proxy")
    git_bin = shutil.which("git")
    if not git_bin:
        raise HTTPException(status_code=503, detail="git binary not installed in KeyLocker container.")

    with get_conn() as conn:
        item_id, _sec, meta_public = _lookup_scoped_item(conn, agent, data.secret_handle)
        _h, _env, payload = _decrypt_item_for_internal_use(conn, item_id)
        allowed_domains = _extract_allowed_domains(meta_public, payload) or ["github.com", "gitlab.com"]

        try:
            validated_url = validate_outbound_url(data.repo_url, allowed_domains=allowed_domains, resolve_dns=True)
        except SSRFBlockedError as exc:
            raise HTTPException(status_code=403, detail=f"Git remote URL blocked: {exc}") from exc

        token_val = str(payload.get("api_key") or payload.get("token") or payload.get("password") or "").strip()
        if not token_val:
            raise HTTPException(status_code=400, detail="Git vault item missing token/password.")

        username = str(payload.get("username") or "x-access-token").strip()
        basic = base64.b64encode(f"{username}:{token_val}".encode("utf-8")).decode("ascii")
        active_secrets = [*extract_secrets_from_payload(payload), token_val, basic]

        # Pass Authorization header via git -c http.extraHeader (never in URL or .git/config)
        cmd = [git_bin, "-c", f"http.extraHeader=Authorization: Basic {basic}", "ls-remote", validated_url]
        if data.ref:
            if data.ref.startswith("-"):
                raise HTTPException(status_code=400, detail="Invalid git ref.")
            cmd.append(data.ref)

        env = {"PATH": "/usr/bin:/bin", "GIT_TERMINAL_PROMPT": "0"}
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30, check=False)

        clean_out = scrub_text(proc.stdout[:131072], active_secrets)
        clean_err = scrub_text(proc.stderr[:65536], active_secrets)

        audit = append_audit_event(
            conn=conn,
            actor_type="agent",
            actor_id=f"{agent.agent_harness}:{agent.name}",
            action="GIT_PROXY",
            target_handle=data.secret_handle,
            result="OK" if proc.returncode == 0 else "ERROR",
            metadata={"git_action": data.action, "host": urlparse(validated_url).hostname, "exit_code": proc.returncode},
        )

    return {
        "exit_code": proc.returncode,
        "stdout": clean_out,
        "stderr": clean_err,
        "audit_seq_id": audit["seq_id"],
    }


# ── 3. Database Read-Only / Schema Proxy ──────────────────────────────────────

@router.post("/gateways/db")
def db_proxy(
    data: DbProxyRequest,
    agent: AuthenticatedAgentToken = Depends(require_agent_token),
) -> dict[str, Any]:
    """Execute strictly read-only SQL or schema inspection using vault DB credentials."""
    agent.check_mode("db_proxy")

    if data.mode == "select_readonly":
        sql = data.query.strip()
        if not sql:
            raise HTTPException(status_code=400, detail="Query is required for select_readonly mode.")
        # Block multi-statement queries & any DDL/DML/dangerous PG functions
        if ";" in sql.rstrip(";"):
            raise HTTPException(status_code=403, detail="Multi-statement SQL queries are forbidden.")
        if FORBIDDEN_SQL_RE.search(sql):
            raise HTTPException(status_code=403, detail="Only strictly read-only SELECT/EXPLAIN queries are allowed.")
        if not re.match(r"(?i)^\s*(?:SELECT|WITH|EXPLAIN)\b", sql):
            raise HTTPException(status_code=403, detail="Query must begin with SELECT, WITH, or EXPLAIN.")
        sql = sql.rstrip(";")
    else:
        sql = (
            "SELECT table_schema, table_name, table_type "
            "FROM information_schema.tables "
            "WHERE table_schema NOT IN ('pg_catalog', 'information_schema') "
            "ORDER BY table_schema, table_name"
        )

    with get_conn() as conn:
        item_id, _sec, _meta = _lookup_scoped_item(conn, agent, data.secret_handle)
        _h, _env, payload = _decrypt_item_for_internal_use(conn, item_id)
        active_secrets = extract_secrets_from_payload(payload)

        dsn = str(payload.get("database_url") or payload.get("dsn") or "").strip()
        if not dsn:
            host = str(payload.get("host") or "").strip()
            port = int(payload.get("port") or 5432)
            dbname = str(payload.get("database") or payload.get("dbname") or "").strip()
            user = str(payload.get("username") or "").strip()
            pw = str(payload.get("password") or "").strip()
            if not (host and dbname and user):
                raise HTTPException(status_code=400, detail="DB vault item missing database_url or host/dbname/username.")
            connect_kwargs: dict[str, Any] = {
                "host": host,
                "port": port,
                "dbname": dbname,
                "user": user,
                "password": pw,
                "connect_timeout": 10,
            }
        else:
            connect_kwargs = {"conninfo": dsn, "connect_timeout": 10}

        try:
            with psycopg.connect(**connect_kwargs) as target_conn:
                with target_conn.cursor() as tcur:
                    tcur.execute("SET TRANSACTION READ ONLY")
                    tcur.execute("SET LOCAL statement_timeout = '10s'")
                    tcur.execute(sql)
                    cols = [d.name for d in (tcur.description or [])]
                    raw_rows = tcur.fetchmany(data.max_rows)
                target_conn.rollback()
        except Exception as exc:
            err_msg = scrub_text(f"Database query error: {type(exc).__name__}", active_secrets)
            raise HTTPException(status_code=400, detail=err_msg) from exc

        safe_rows = [
            [scrub_text(str(cell), active_secrets) if cell is not None else None for cell in row]
            for row in raw_rows
        ]
        audit = append_audit_event(
            conn=conn,
            actor_type="agent",
            actor_id=f"{agent.agent_harness}:{agent.name}",
            action="DB_PROXY",
            target_handle=data.secret_handle,
            metadata={"mode": data.mode, "row_count": len(safe_rows)},
        )

    return {
        "columns": cols,
        "rows": safe_rows,
        "row_count": len(safe_rows),
        "audit_seq_id": audit["seq_id"],
    }


# ── 4. Whitelisted CLI Broker (Zero Shell + Output Scrubber) ──────────────────

@router.post("/broker/exec")
def whitelisted_cli_broker(
    data: BrokerExecRequest,
    agent: AuthenticatedAgentToken = Depends(require_agent_token),
) -> dict[str, Any]:
    """Execute a strictly allowlisted binary (`shell=False`) with RAM-injected env secrets & scrubbing."""
    agent.check_mode("exec_broker")

    binary_name = os.path.basename(data.argv[0])
    if binary_name != data.argv[0] or binary_name not in ALLOWED_BROKER_BINARIES:
        raise HTTPException(
            status_code=403,
            detail=f"Binary '{data.argv[0]}' is not in the exec_broker allowlist ({', '.join(sorted(ALLOWED_BROKER_BINARIES))}).",
        )
    # Block dangerous flags capable of spawning arbitrary commands inside allowed binaries
    blocked_flags = FORBIDDEN_BROKER_ARGS.get(binary_name, ())
    for arg in data.argv[1:]:
        arg_l = arg.lower()
        if any(arg_l == flg or arg_l.startswith(f"{flg}=") or (flg in arg_l and "=" in arg_l) for flg in blocked_flags):
            raise HTTPException(
                status_code=403,
                detail=f"Dangerous argument '{arg[:40]}' blocked for binary '{binary_name}'.",
            )
    resolved_bin = shutil.which(binary_name)
    if not resolved_bin:
        raise HTTPException(status_code=503, detail=f"Binary '{binary_name}' is not available.")

    active_secrets: list[str] = []
    child_env: dict[str, str] = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8"}

    with get_conn() as conn:
        for env_name, binding_ref in data.secret_bindings.items():
            if not re.match(r"^[A-Z_][A-Z0-9_]{0,63}$", env_name):
                raise HTTPException(status_code=400, detail=f"Invalid env var name '{env_name}'.")
            if "#" not in binding_ref:
                raise HTTPException(status_code=400, detail="Binding format must be 'lkl://handle#field'.")
            handle, field_name = binding_ref.rsplit("#", 1)
            item_id, _sec, _meta = _lookup_scoped_item(conn, agent, handle)
            _h, _e, payload = _decrypt_item_for_internal_use(conn, item_id)
            if field_name not in payload:
                raise HTTPException(status_code=404, detail=f"Field '{field_name}' not found in '{handle}'.")
            val = str(payload[field_name])
            child_env[env_name] = val
            active_secrets.append(val)
            active_secrets.extend(extract_secrets_from_payload(payload))

        work_dir = (settings.TMPFS_DIR / f"exec_{os.urandom(8).hex()}").resolve()
        work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            proc = subprocess.run(
                [resolved_bin, *data.argv[1:]],
                cwd=str(work_dir),
                env=child_env,
                capture_output=True,
                text=True,
                timeout=data.timeout_seconds,
                check=False,
            )
        finally:
            secure_zero_and_remove_path(work_dir)

        clean_out = scrub_text(proc.stdout[:131072], active_secrets)
        clean_err = scrub_text(proc.stderr[:65536], active_secrets)

        audit = append_audit_event(
            conn=conn,
            actor_type="agent",
            actor_id=f"{agent.agent_harness}:{agent.name}",
            action="BROKER_EXEC",
            metadata={
                "binary": binary_name,
                "binding_count": len(data.secret_bindings),
                "exit_code": proc.returncode,
            },
        )

    return {
        "exit_code": proc.returncode,
        "stdout": clean_out,
        "stderr": clean_err,
        "audit_seq_id": audit["seq_id"],
    }
