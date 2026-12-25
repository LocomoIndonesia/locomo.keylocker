"""Policy Engine: SSH Command Guardrails, Denylist, Profile Checks, and Agent Scope."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

# Commands ALWAYS blocked across every SSH policy profile (anti-disaster & anti-secret-exfiltration)
HARD_DENY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("catastrophic_rm", re.compile(r"\brm\s+[^\n]*-[a-zA-Z]*(?:rf|fr)[^\n]*\s+(?:/(?:\s|$|\*)|~|\$HOME\b)")),
    ("disk_format", re.compile(r"\b(?:mkfs(?:\.[a-z0-9]+)?|fdisk|parted|wipefs)\b")),
    ("raw_disk_dd", re.compile(r"\bdd\s+[^\n]*of=/dev/")),
    ("fork_bomb", re.compile(r":\(\)\s*\{[^}]*:\s*\|\s*:[^}]*\}")),
    ("host_shutdown", re.compile(r"\b(?:shutdown|reboot|poweroff|halt|init\s+[06])\b")),
    ("firewall_flush", re.compile(r"\biptables\s+[^\n]*-F\b|\bufw\s+disable\b")),
    ("shadow_read", re.compile(r"/etc/shadow\b")),
    ("dotenv_read", re.compile(r"\b(?:cat|head|tail|less|more|grep|awk|sed|base64|xxd|od|python|perl|php)\b[^\n]*\.env(?:\.[a-zA-Z0-9_-]+)?(?:\s|$|['\"|;])")),
    ("private_key_read", re.compile(r"\b(?:cat|head|tail|base64|xxd)\b[^\n]*(?:id_rsa|id_ed25519|id_ecdsa|\.pem|\.key)\b")),
    ("env_dump", re.compile(r"(?:^|[;&|]\s*)(?:printenv|env\s*(?:$|[|;&])|set\s*(?:$|[|;&])|export\s+-p\b)")),
    ("proc_environ", re.compile(r"/proc/[^\s]*/environ\b")),
    ("destructive_sql", re.compile(r"(?i)\b(?:DROP\s+(?:DATABASE|SCHEMA|TABLE)|TRUNCATE\s+TABLE)\b")),
)

# Read-only safe command prefixes for `readonly_diag`
READONLY_ALLOW_PREFIXES: tuple[str, ...] = (
    "ls",
    "pwd",
    "whoami",
    "id",
    "uname",
    "uptime",
    "df",
    "du",
    "free",
    "ps",
    "top -bn1",
    "which",
    "php -v",
    "ea-php",
    "node -v",
    "python3 --version",
    "docker ps",
    "docker logs",
    "docker compose ps",
    "docker compose logs",
    "systemctl status",
    "nginx -t",
    "git status",
    "git log",
    "git branch",
    "tail ",
    "head ",
    "wc ",
    "stat ",
)

# Additional safe operational prefixes for `guarded_prod`
GUARDED_PROD_ALLOW_PREFIXES: tuple[str, ...] = READONLY_ALLOW_PREFIXES + (
    "php artisan",
    "/usr/local/bin/ea-php",
    "composer ",
    "git pull",
    "git fetch",
    "git checkout",
    "tar ",
    "unzip ",
    "mkdir ",
    "ln -sfn ",
    "chmod ",
    "systemctl reload ",
    "sudo /usr/bin/systemctl reload ",
    "sudo systemctl reload ",
    "uapi ",
    "mysqldump ",
    "pg_dump ",
    "docker compose up",
    "docker compose restart",
)


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    rule: str


def evaluate_ssh_command(
    command: str,
    policy_profile: str,
    extra_denylist: Iterable[str] = (),
) -> PolicyDecision:
    """Evaluate whether an SSH command is allowed under the active session policy."""
    cmd = (command or "").strip()
    if not cmd:
        return PolicyDecision(False, "Command cannot be empty.", "empty_command")
    if len(cmd) > 4096:
        return PolicyDecision(False, "Command exceeds maximum length (4096 chars).", "max_length")

    # 1. Hard Denylist applies to ALL profiles (including free_dev)
    for rule_name, pat in HARD_DENY_PATTERNS:
        if pat.search(cmd):
            return PolicyDecision(
                False,
                f"Blocked by hard security guardrail ({rule_name}).",
                f"hard_deny:{rule_name}",
            )

    # 2. Session-specific extra denylist substrings/regexes
    for raw_rule in extra_denylist:
        r = str(raw_rule).strip()
        if r and r.lower() in cmd.lower():
            return PolicyDecision(
                False,
                f"Blocked by session denylist rule '{r}'.",
                "session_denylist",
            )

    # 3. Profile-level evaluation
    if policy_profile == "free_dev":
        return PolicyDecision(True, "Allowed under free_dev session policy.", "free_dev")

    # Reject newlines/CR in strict profiles (prevents newline-chained command injection)
    if "\n" in cmd or "\r" in cmd:
        return PolicyDecision(
            False,
            f"Multi-line commands are not permitted in {policy_profile} profile.",
            "multiline_blocked",
        )

    # Split compound commands AND pipes so every segment must pass the profile allowlist
    segments = [s.strip() for s in re.split(r"&&|\|\||;|\|", cmd) if s.strip()]
    if policy_profile == "readonly_diag":
        # Reject output redirection or subshells in readonly mode
        if any(tok in cmd for tok in (">", "`", "$(")):
            return PolicyDecision(False, "Redirection/subshell not allowed in readonly_diag.", "readonly_syntax")
        for seg in segments:
            if not any(seg == p.strip() or seg.startswith(p) for p in READONLY_ALLOW_PREFIXES):
                return PolicyDecision(
                    False,
                    f"Segment '{seg[:40]}' is not permitted in readonly_diag profile.",
                    "readonly_allowlist",
                )
        return PolicyDecision(True, "Allowed under readonly_diag policy.", "readonly_diag")

    if policy_profile == "guarded_prod":
        if any(tok in cmd for tok in ("`", "$(")):
            return PolicyDecision(False, "Command substitution not allowed in guarded_prod.", "guarded_syntax")
        for seg in segments:
            if not any(seg == p.strip() or seg.startswith(p) for p in GUARDED_PROD_ALLOW_PREFIXES):
                return PolicyDecision(
                    False,
                    f"Segment '{seg[:40]}' is not in guarded_prod allowlist; use a free_dev session or explicit approval.",
                    "guarded_allowlist",
                )
        return PolicyDecision(True, "Allowed under guarded_prod policy.", "guarded_prod")

    return PolicyDecision(False, f"Unknown policy profile '{policy_profile}'.", "unknown_profile")
