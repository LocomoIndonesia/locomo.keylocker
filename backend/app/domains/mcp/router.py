"""Self-contained MCP Server (`GET /mcp/manifest` & `POST /mcp` JSON-RPC 2.0) for locomo.keylocker.

Allows ANY AI coding agent or ecosystem app (Claude Code, Antigravity, Codex, OpenCode,
locomo.agent, or external clients) to discover and invoke KeyLocker directly via MCP
without coupling KeyLocker into locomo.agent's codebase.

Security rules:
- `tools/list` and `/mcp/manifest` are read-only metadata schemas (0 secrets).
- `tools/call` strictly enforces `Authorization: Bearer lkl_tok_...` via `require_agent_token`.
- `keylocker_request_ssh_cert` strips `ephemeral_private_key` from MCP output so private keys
  never enter an LLM context window (use CLI `lkl cert` for local 0600 file issuance).
"""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from app.core.config import settings
from app.domains.deploy.router import DeployExecutePayload, SecretFileInjection, request_deploy_execution
from app.domains.gateways.router import (
    BrokerExecRequest,
    DbProxyRequest,
    GitProxyRequest,
    HttpProxyRequest,
    db_proxy,
    git_remote_proxy,
    http_secret_proxy,
    whitelisted_cli_broker,
)
from app.domains.leases.router import FileLeaseRequest, agent_request_file_lease, agent_revoke_lease
from app.domains.ssh.router import (
    AgentCertIssuePayload,
    AgentSessionRequestPayload,
    AgentSSHExecPayload,
    agent_issue_ssh_certificate,
    agent_request_ssh_session,
    agent_ssh_exec,
)
from app.domains.tokens.router import (
    AuthenticatedAgentToken,
    list_scoped_secret_metadata,
    require_agent_token,
)

router = APIRouter(tags=["MCP Server (Standalone)"])

MCP_PROTOCOL_VERSION = "2024-11-05"

KEYLOCKER_MCP_MANIFEST: dict[str, Any] = {
    "schema_version": "v1",
    "name": "locomo-keylocker",
    "description": "Zero-Exposure Vault, OpenSSH CA & Sensitive-Tool Courier (Standalone MCP Server)",
    "version": settings.APP_VERSION,
    "auth": {
        "type": "bearer",
        "header": "Authorization",
        "format": "Bearer lkl_tok_<prefix>.<secret>",
    },
    "tools": [
        {
            "name": "keylocker_list_refs",
            "description": "List authorized symbolic secret handles (0 bytes plaintext).",
            "inputSchema": {
                "type": "object",
                "properties": {"project_code": {"type": "string"}},
            },
        },
        {
            "name": "keylocker_ssh_session",
            "description": "Request a time-boxed SSH broker session (Pola 1) for cPanel/VPS (triggers HITL on prod).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_handle": {"type": "string"},
                    "policy_profile": {
                        "type": "string",
                        "enum": ["readonly_diag", "guarded_prod", "free_dev"],
                        "default": "guarded_prod",
                    },
                    "ttl_minutes": {"type": "integer", "default": 60},
                    "reason": {"type": "string"},
                },
                "required": ["target_handle"],
            },
        },
        {
            "name": "keylocker_ssh_exec",
            "description": "Execute a remote SSH command via an active session (policy guardrails + output scrubber).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string"},
                    "command": {"type": "string"},
                    "timeout_seconds": {"type": "integer", "default": 30},
                },
                "required": ["session_id", "command"],
            },
        },
        {
            "name": "keylocker_request_ssh_cert",
            "description": "Issue an OpenSSH CA short-lived cert for Ubuntu VPS (private key omitted from MCP output).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_handle": {"type": "string"},
                    "principal": {"type": "string"},
                    "ca_name": {"type": "string", "default": "locomo-vps-ca"},
                    "ttl_seconds": {"type": "integer", "default": 3600},
                },
                "required": ["target_handle", "principal"],
            },
        },
        {
            "name": "keylocker_deploy_artifact",
            "description": "Deploy a verified sealed artifact to cPanel/VPS/FTP with RAM-only .env injection.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "artifact_id": {"type": "string"},
                    "target_handle": {"type": "string"},
                    "remote_target_dir": {"type": "string"},
                    "strategy": {
                        "type": "string",
                        "enum": ["remote_ssh_extract", "atomic_ssh", "remote_panel_extract", "stream_direct_ftp"],
                        "default": "remote_ssh_extract",
                    },
                    "inject_secret_files": {"type": "array", "items": {"type": "object"}},
                    "post_deploy_commands": {"type": "array", "items": {"type": "string"}},
                    "dry_run": {"type": "boolean", "default": False},
                },
                "required": ["artifact_id", "target_handle", "remote_target_dir"],
            },
        },
        {
            "name": "keylocker_http_proxy",
            "description": "Call an HTTPS API with transport-layer auth injection (anti-SSRF, no redirect leaks).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "secret_handle": {"type": "string"},
                    "url": {"type": "string"},
                    "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"], "default": "GET"},
                    "secret_field": {"type": "string", "default": "api_key"},
                    "auth_scheme": {"type": "string", "enum": ["bearer", "header", "basic"], "default": "bearer"},
                    "auth_header_name": {"type": "string", "default": "Authorization"},
                    "headers": {"type": "object"},
                    "json_body": {},
                },
                "required": ["secret_handle", "url"],
            },
        },
        {
            "name": "keylocker_git_remote",
            "description": "Run authenticated remote Git lookup (ls-remote) without storing PAT in .git/config.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "secret_handle": {"type": "string"},
                    "repo_url": {"type": "string"},
                    "action": {"type": "string", "default": "ls-remote"},
                    "ref": {"type": "string"},
                },
                "required": ["secret_handle", "repo_url"],
            },
        },
        {
            "name": "keylocker_db_proxy",
            "description": "Run strictly read-only SQL or schema inspection using vault DB credentials.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "secret_handle": {"type": "string"},
                    "mode": {"type": "string", "enum": ["select_readonly", "schema_inspect"], "default": "select_readonly"},
                    "query": {"type": "string"},
                    "max_rows": {"type": "integer", "default": 100},
                },
                "required": ["secret_handle"],
            },
        },
        {
            "name": "keylocker_broker_exec",
            "description": "Execute a strictly allowlisted binary (shell=False) with RAM env bindings & scrubbing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "argv": {"type": "array", "items": {"type": "string"}},
                    "secret_bindings": {"type": "object"},
                    "timeout_seconds": {"type": "integer", "default": 30},
                },
                "required": ["argv"],
            },
        },
        {
            "name": "keylocker_manage_lease",
            "description": "Create or revoke an ephemeral RAM-only tmpfs file lease (TTL Reaper enforced).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["create", "revoke"]},
                    "handle": {"type": "string"},
                    "filename": {"type": "string", "default": ".env"},
                    "ttl_seconds": {"type": "integer", "default": 120},
                    "lease_id": {"type": "string"},
                },
                "required": ["action"],
            },
        },
    ],
}


def _dispatch_tool(name: str, args: dict[str, Any], agent: AuthenticatedAgentToken) -> dict[str, Any]:
    if name == "keylocker_list_refs":
        return list_scoped_secret_metadata(project_code=args.get("project_code"), agent=agent)
    if name == "keylocker_ssh_session":
        return agent_request_ssh_session(AgentSessionRequestPayload(**args), agent=agent)
    if name == "keylocker_ssh_exec":
        return agent_ssh_exec(AgentSSHExecPayload(**args), agent=agent)
    if name == "keylocker_request_ssh_cert":
        res = agent_issue_ssh_certificate(AgentCertIssuePayload(**args), agent=agent)
        # Zero-Exposure Guard: never return ephemeral private keys into LLM context via MCP
        res = dict(res)
        res.pop("ephemeral_private_key", None)
        res["private_key_redacted"] = True
        res["note"] = "Use host CLI `lkl cert` to materialize OpenSSH cert private keys locally (chmod 600)."
        return res
    if name == "keylocker_deploy_artifact":
        injects = [SecretFileInjection(**x) for x in (args.get("inject_secret_files") or [])]
        payload = DeployExecutePayload(
            artifact_id=args["artifact_id"],
            target_handle=args["target_handle"],
            remote_target_dir=args["remote_target_dir"],
            strategy=args.get("strategy", "remote_ssh_extract"),
            inject_secret_files=injects,
            post_deploy_commands=args.get("post_deploy_commands") or [],
            dry_run=bool(args.get("dry_run", False)),
        )
        return request_deploy_execution(payload, agent=agent)
    if name == "keylocker_http_proxy":
        return http_secret_proxy(HttpProxyRequest(**args), agent=agent)
    if name == "keylocker_git_remote":
        return git_remote_proxy(GitProxyRequest(**args), agent=agent)
    if name == "keylocker_db_proxy":
        return db_proxy(DbProxyRequest(**args), agent=agent)
    if name == "keylocker_broker_exec":
        return whitelisted_cli_broker(BrokerExecRequest(**args), agent=agent)
    if name == "keylocker_manage_lease":
        action = args.get("action")
        if action == "revoke":
            if not args.get("lease_id"):
                raise HTTPException(status_code=400, detail="lease_id is required for action='revoke'.")
            return agent_revoke_lease(str(args["lease_id"]), agent=agent)
        if action == "create":
            if not args.get("handle"):
                raise HTTPException(status_code=400, detail="handle is required for action='create'.")
            return agent_request_file_lease(
                FileLeaseRequest(
                    handle=args["handle"],
                    filename=args.get("filename", ".env"),
                    ttl_seconds=int(args.get("ttl_seconds", 120)),
                ),
                agent=agent,
            )
        raise HTTPException(status_code=400, detail="action must be 'create' or 'revoke'.")
    raise HTTPException(status_code=404, detail=f"Unknown MCP tool: {name}")


@router.get("/mcp/manifest")
def get_mcp_manifest() -> dict[str, Any]:
    """Public non-sensitive MCP manifest for registry discovery & standalone MCP clients."""
    return KEYLOCKER_MCP_MANIFEST


@router.post("/mcp")
async def mcp_jsonrpc_endpoint(request: Request):
    """Standalone MCP Streamable HTTP JSON-RPC 2.0 endpoint."""
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            status_code=400,
            content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
        )

    req_id = body.get("id")
    method = body.get("method")
    params = body.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "locomo-keylocker", "version": settings.APP_VERSION},
            },
        }
    if method == "notifications/initialized":
        return JSONResponse(status_code=202, content={"ok": True})
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": KEYLOCKER_MCP_MANIFEST["tools"]},
        }
    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid tool arguments"},
            }
        # Enforce scoped Bearer agent token authentication strictly on tool execution
        try:
            agent = require_agent_token(request, authorization=request.headers.get("authorization"))
            result = _dispatch_tool(tool_name, arguments, agent)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except HTTPException as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": exc.detail, "status_code": exc.status_code})}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }
