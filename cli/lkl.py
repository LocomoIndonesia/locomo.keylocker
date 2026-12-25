#!/usr/bin/env python3
"""lkl — Zero-Dependency Host Helper CLI for locomo.keylocker.

Works identically on WSL Linux and Windows without any Docker bind-mounts:
- `lkl refs`   : List authorized symbolic secret handles (0 plaintext)
- `lkl push`   : Pack a build/project folder (or git delta) excluding .git/.env/node_modules & upload sealed artifact
- `lkl deploy` : Execute deployment of a verified artifact + optional .env injection
- `lkl ssh`    : Execute remote SSH command via active KeyLocker Session Token (Pola 1)
- `lkl cert`   : Request a short-lived OpenSSH CA certificate for Ubuntu VPS (Pola 2)
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path

DEFAULT_URL = os.getenv("KEYLOCKER_URL", "http://127.0.0.1:8250")
ENV_SECRET_RE = re.compile(r"^\.env(\.[a-zA-Z0-9_-]+)?$")
ALLOWED_ENV_TEMPLATES = frozenset({".env.example", ".env.sample", ".env.template"})
EXCLUDED_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", ".pytest_cache"})
EXCLUDED_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
EXCLUDED_FILES = frozenset({"id_rsa", "id_ed25519", "id_ecdsa", "api-model-ai.key.txt"})


def _get_token(cli_token: str | None) -> str:
    tok = cli_token or os.getenv("KEYLOCKER_TOKEN", "")
    if not tok:
        sys.stderr.write("ERROR: Provide --token or set KEYLOCKER_TOKEN env var.\n")
        sys.exit(2)
    return tok.strip()


def _should_exclude(rel_parts: tuple[str, ...]) -> bool:
    if any(p in EXCLUDED_DIRS for p in rel_parts):
        return True
    if not rel_parts:
        return True
    base = rel_parts[-1].lower()
    if base in EXCLUDED_FILES:
        return True
    if ENV_SECRET_RE.match(base) and base not in ALLOWED_ENV_TEMPLATES:
        return True
    if any(base.endswith(sfx) for sfx in EXCLUDED_SUFFIXES):
        return True
    return False


def build_clean_archive(source_dir: Path, fmt: str = "tar.gz", delta_git_ref: str | None = None) -> tuple[bytes, int]:
    """Create a sealed archive in memory automatically excluding .git, .env*, private keys, and symlinks."""
    root = source_dir.resolve()
    if not root.is_dir():
        raise ValueError(f"Source directory does not exist: {root}")

    candidate_files: list[Path] = []
    if delta_git_ref:
        proc = subprocess.run(
            ["git", "-C", str(root), "diff", "--name-only", "--diff-filter=ACMR", delta_git_ref],
            capture_output=True,
            text=True,
            check=True,
        )
        for line in proc.stdout.splitlines():
            p = (root / line.strip()).resolve()
            if p.is_file() and not p.is_symlink() and str(p).startswith(str(root) + os.sep):
                candidate_files.append(p)
    else:
        for p in root.rglob("*"):
            if p.is_file() and not p.is_symlink():
                candidate_files.append(p)

    buf = io.BytesIO()
    count = 0
    if fmt == "zip":
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for p in sorted(candidate_files):
                rel = p.relative_to(root)
                if _should_exclude(rel.parts):
                    continue
                zf.write(p, arcname=rel.as_posix())
                count += 1
    else:
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for p in sorted(candidate_files):
                rel = p.relative_to(root)
                if _should_exclude(rel.parts):
                    continue
                tf.add(p, arcname=rel.as_posix(), recursive=False)
                count += 1

    return buf.getvalue(), count


def _http_json(url: str, token: str, method: str = "GET", payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", errors="replace")
        sys.stderr.write(f"HTTP {err.code}: {body}\n")
        sys.exit(1)


def _http_multipart_upload(url: str, token: str, project_code: str, filename: str, raw_bytes: bytes) -> dict:
    boundary = f"----LocomoLkl{uuid.uuid4().hex}"
    body = io.BytesIO()
    body.write(f"--{boundary}\r\n".encode())
    body.write(b'Content-Disposition: form-data; name="project_code"\r\n\r\n')
    body.write(project_code.encode("utf-8") + b"\r\n")
    body.write(f"--{boundary}\r\n".encode())
    body.write(f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'.encode())
    body.write(b"Content-Type: application/octet-stream\r\n\r\n")
    body.write(raw_bytes + b"\r\n")
    body.write(f"--{boundary}--\r\n".encode())

    req = urllib.request.Request(
        url,
        data=body.getvalue(),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        err_body = err.read().decode("utf-8", errors="replace")
        sys.stderr.write(f"HTTP {err.code}: {err_body}\n")
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(prog="lkl", description="Locomo KeyLocker Host Helper CLI")
    parser.add_argument("--url", default=DEFAULT_URL, help="KeyLocker base URL (default: http://127.0.0.1:8250)")
    parser.add_argument("--token", default=None, help="Agent Capability Token (or KEYLOCKER_TOKEN env)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_refs = sub.add_parser("refs", help="List authorized secret handles (0 plaintext)")
    p_refs.add_argument("--project", default=None)

    p_push = sub.add_parser("push", help="Compress & push a clean sealed deployment artifact")
    p_push.add_argument("source_dir")
    p_push.add_argument("--project", required=True)
    p_push.add_argument("--format", choices=("tar.gz", "zip"), default="tar.gz")
    p_push.add_argument("--delta", default=None, help="Git ref for incremental delta bundle (e.g. HEAD~1)")

    p_dep = sub.add_parser("deploy", help="Deploy a verified artifact to cPanel/VPS/FTP")
    p_dep.add_argument("--artifact", required=True)
    p_dep.add_argument("--target", required=True, help="Target server handle (lkl://...)")
    p_dep.add_argument("--remote-dir", required=True)
    p_dep.add_argument("--strategy", default="remote_ssh_extract")
    p_dep.add_argument("--inject-env", action="append", default=[], help="Format: lkl://handle:/remote/path/.env")
    p_dep.add_argument("--post-cmd", action="append", default=[])
    p_dep.add_argument("--dry-run", action="store_true")

    p_ssh = sub.add_parser("ssh", help="Execute command via active KeyLocker SSH session (Pola 1)")
    p_ssh.add_argument("--session", required=True)
    p_ssh.add_argument("remote_command")

    p_cert = sub.add_parser("cert", help="Issue short-lived OpenSSH CA certificate (Pola 2)")
    p_cert.add_argument("--target", required=True)
    p_cert.add_argument("--principal", required=True)
    p_cert.add_argument("--ca", default="locomo-vps-ca")
    p_cert.add_argument("--ttl", type=int, default=3600)

    args = parser.parse_args()
    token = _get_token(args.token)
    base = args.url.rstrip("/")

    if args.cmd == "refs":
        q = f"?project_code={args.project}" if args.project else ""
        print(json.dumps(_http_json(f"{base}/v1/secrets/metadata{q}", token), indent=2))
    elif args.cmd == "push":
        raw, count = build_clean_archive(Path(args.source_dir), fmt=args.format, delta_git_ref=args.delta)
        sha = hashlib.sha256(raw).hexdigest()
        fname = f"{args.project}.{'zip' if args.format == 'zip' else 'tar.gz'}"
        res = _http_multipart_upload(f"{base}/v1/deployments/artifacts", token, args.project, fname, raw)
        res["local_packed_files"] = count
        res["local_sha256"] = sha
        print(json.dumps(res, indent=2))
    elif args.cmd == "deploy":
        injects = []
        for spec in args.inject_env:
            if ":" not in spec:
                sys.stderr.write(f"Invalid --inject-env '{spec}', expected lkl://handle:/remote/path\n")
                sys.exit(2)
            # Split on last ':' because handle contains 'lkl://'
            idx = spec.rfind(":")
            injects.append({"secret_ref": spec[:idx], "remote_path": spec[idx + 1 :]})
        payload = {
            "artifact_id": args.artifact,
            "target_handle": args.target,
            "remote_target_dir": args.remote_dir,
            "strategy": args.strategy,
            "inject_secret_files": injects,
            "post_deploy_commands": args.post_cmd,
            "dry_run": args.dry_run,
        }
        print(json.dumps(_http_json(f"{base}/v1/deployments/execute", token, method="POST", payload=payload), indent=2))
    elif args.cmd == "ssh":
        res = _http_json(
            f"{base}/v1/ssh/exec",
            token,
            method="POST",
            payload={"session_id": args.session, "command": args.remote_command},
        )
        if res.get("stdout"):
            sys.stdout.write(res["stdout"])
        if res.get("stderr"):
            sys.stderr.write(res["stderr"])
        sys.exit(int(res.get("exit_code", 0)))
    elif args.cmd == "cert":
        res = _http_json(
            f"{base}/v1/ssh/certificates/issue",
            token,
            method="POST",
            payload={
                "ca_name": args.ca,
                "target_handle": args.target,
                "principal": args.principal,
                "ttl_seconds": args.ttl,
            },
        )
        print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
