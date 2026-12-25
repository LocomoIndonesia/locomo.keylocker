"""Pytest safety fixture: prevent live DB mutation unless explicitly opted in.

Tests that run `/api/ui/setup` against the real `locomo_keylocker` database MUST only
execute when `KEYLOCKER_RUN_DESTRUCTIVE_DB_TESTS=1` is explicitly set (e.g., on CI or
a throwaway test database). Pure unit/security tests always run safely.
"""

from __future__ import annotations

import os
import pytest


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if os.getenv("KEYLOCKER_RUN_DESTRUCTIVE_DB_TESTS") == "1":
        return
    skip_marker = pytest.mark.skip(
        reason="Skipped DB-mutating setup test against live vault; set KEYLOCKER_RUN_DESTRUCTIVE_DB_TESTS=1 on a throwaway DB."
    )
    destructive_names = {
        "test_encrypted_file_and_vault_roundtrip_on_isolated_state",
        "test_phase2_tokens_hitl_ssh_killswitch_and_ca_lifecycle",
        "test_phase3_artifact_isolation_hitl_and_ttl_reaper_crash_safety",
        "test_phase4_gateways_redteam_ssrf_db_and_broker_exec",
    }
    for item in items:
        if item.name in destructive_names:
            item.add_marker(skip_marker)
