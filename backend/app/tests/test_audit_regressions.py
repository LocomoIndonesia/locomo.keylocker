"""Regression tests for security audit fixes (#1-#6)."""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from app.core.security import validate_uuid
from app.domains.deploy.strategies import validate_remote_path


def test_validate_remote_path_blocks_traversal_and_newlines():
    for bad in ("", "../etc/passwd", "/var/www/../../etc/shadow", "/public_html\nrm -rf /", "a\\b"):
        with pytest.raises(ValueError):
            validate_remote_path(bad)
    assert validate_remote_path("/public_html/assets") == "/public_html/assets"
    assert validate_remote_path("/home/user/public_html/.env") == "/home/user/public_html/.env"


def test_validate_uuid_rejects_malformed_ids_with_400():
    with pytest.raises(HTTPException) as exc:
        validate_uuid("not-a-valid-uuid", "file_id")
    assert exc.value.status_code == 400
    assert validate_uuid("550e8400-e29b-41d4-a716-446655440000") == "550e8400-e29b-41d4-a716-446655440000"
