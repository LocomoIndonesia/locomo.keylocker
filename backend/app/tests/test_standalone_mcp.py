"""Tests for locomo.keylocker's standalone MCP server (/mcp/manifest & /mcp JSON-RPC 2.0)."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from app.core.security import rate_limiter
from app.main import app


def test_standalone_mcp_manifest_initialize_list_and_auth_enforcement():
    rate_limiter.reset()
    with TestClient(app, base_url="http://127.0.0.1:8250") as client:
        # 1. Public manifest exposes 10 standalone tools with zero secrets
        m = client.get("/mcp/manifest")
        assert m.status_code == 200
        data = m.json()
        assert data["name"] == "locomo-keylocker"
        tool_names = [t["name"] for t in data["tools"]]
        assert len(tool_names) == 10
        assert "keylocker_list_refs" in tool_names
        assert "keylocker_db_proxy" in tool_names
        assert "keylocker_broker_exec" in tool_names

        # 2. JSON-RPC initialize
        init_res = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init_res.status_code == 200
        assert init_res.json()["result"]["serverInfo"]["name"] == "locomo-keylocker"

        # 3. JSON-RPC tools/list
        list_res = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert list_res.status_code == 200
        assert len(list_res.json()["result"]["tools"]) == 10

        # 4. JSON-RPC tools/call WITHOUT Bearer token MUST return isError=True (fail-closed)
        call_res = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "keylocker_list_refs", "arguments": {}},
            },
        )
        assert call_res.status_code == 200
        result = call_res.json()["result"]
        assert result["isError"] is True
        err_payload = json.loads(result["content"][0]["text"])
        assert err_payload["status_code"] in (401, 503)
