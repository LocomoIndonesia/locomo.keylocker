"""Four Zero-Exposure Deployment Strategies + RAM-Only Secret File Injection.

Strategies:
1. `remote_ssh_extract`   — Upload 1 archive via SFTP -> extract remotely via SSH -> delete archive -> inject .env via SFTP stream.
2. `atomic_ssh`           — Extract into `/releases/<ts>` -> inject .env -> run whitelisted post-deploy -> atomic symlink swap (`current`).
3. `remote_panel_extract` — Upload .zip via FTP -> call cPanel UAPI / DirectAdmin extract API -> inject .env via FTP stream -> delete .zip.
4. `stream_direct_ftp`    — Stream each archive member straight from RAM into `ftp.storbinary()` (zero temp disk extraction!) + stream .env.
"""

from __future__ import annotations

import ftplib
import io
import logging
import posixpath
import shlex
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import paramiko

from app.core.policy import evaluate_ssh_command
from app.core.scrubber import scrub_text
from app.domains.gateways.ssrf import SSRFBlockedError, validate_outbound_url
from app.domains.ssh.router import _load_paramiko_pkey

logger = logging.getLogger("locomo.keylocker.deploy")


def validate_remote_path(path: str, label: str = "remote_path") -> str:
    """Reject traversal ('..'), null bytes, or newlines in remote deployment paths."""
    raw = (path or "").strip()
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw or "\\" in raw:
        raise ValueError(f"Invalid characters in {label}.")
    parts = [p for p in raw.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ValueError(f"Path traversal ('..') forbidden in {label}.")
    return posixpath.normpath(raw)


def _connect_paramiko(target_payload: dict[str, Any]) -> paramiko.SSHClient:
    host = str(target_payload.get("host") or "").strip()
    username = str(target_payload.get("username") or "").strip()
    port = int(target_payload.get("port") or 22)
    private_key_pem = str(target_payload.get("private_key") or "").strip()
    passphrase = str(target_payload.get("passphrase") or "").strip() or None
    password = str(target_payload.get("password") or "").strip() or None

    if not host or not username:
        raise ValueError("Target credential missing 'host' or 'username'.")

    client = paramiko.SSHClient()
    # TODO(security): Pin server host keys per vault item in Phase 4.
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs: dict[str, Any] = {
        "hostname": host,
        "port": port,
        "username": username,
        "timeout": 20,
        "look_for_keys": False,
        "allow_agent": False,
    }
    if private_key_pem:
        kwargs["pkey"] = _load_paramiko_pkey(private_key_pem, passphrase)
    elif password:
        kwargs["password"] = password
    else:
        raise ValueError("Target SSH credential missing 'private_key' or 'password'.")
    client.connect(**kwargs)
    return client


def _ssh_run(client: paramiko.SSHClient, cmd: str, timeout: int = 120) -> tuple[int, str]:
    _stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    code = stdout.channel.recv_exit_status()
    out = stdout.read(131072).decode("utf-8", errors="replace")
    err = stderr.read(65536).decode("utf-8", errors="replace")
    combined = (out + ("\n" + err if err else "")).strip()
    return code, combined


def _ftp_connect(target_payload: dict[str, Any]) -> ftplib.FTP:
    host = str(target_payload.get("host") or "").strip()
    username = str(target_payload.get("username") or "").strip()
    password = str(target_payload.get("password") or "").strip()
    port = int(target_payload.get("port") or 21)
    use_tls = str(target_payload.get("tls", "true")).lower() not in ("false", "0", "no")

    if not host or not username:
        raise ValueError("FTP target missing 'host' or 'username'.")

    # Never silently downgrade from FTPS to plaintext FTP (prevents MITM downgrade)
    if use_tls:
        ftp: ftplib.FTP = ftplib.FTP_TLS()
        ftp.connect(host, port, timeout=20)
        ftp.login(username, password)
        ftp.prot_p()
        return ftp

    logger.warning("Connecting via explicit plaintext FTP (tls=false) to host=%s", host)
    ftp = ftplib.FTP()
    ftp.connect(host, port, timeout=20)
    ftp.login(username, password)
    return ftp


def _ftp_ensure_dir(ftp: ftplib.FTP, remote_dir: str, created_cache: set[str]) -> None:
    norm = posixpath.normpath(remote_dir)
    if norm in ("", ".", "/") or norm in created_cache:
        return
    parts = [p for p in norm.split("/") if p]
    curr = "/" if norm.startswith("/") else ""
    for part in parts:
        curr = posixpath.join(curr, part) if curr else part
        if curr in created_cache:
            continue
        try:
            ftp.mkd(curr)
        except ftplib.error_perm:
            pass
        created_cache.add(curr)


def execute_deployment(
    strategy: str,
    archive_path: Path,
    archive_format: str,
    target_payload: dict[str, Any],
    remote_target_dir: str,
    injected_files: list[tuple[str, bytes]],
    post_deploy_commands: list[str],
    active_secrets: list[str],
    job_id: str,
) -> tuple[bool, str]:
    """Execute one of the 4 deployment strategies and return (success, scrubbed_log)."""
    logs: list[str] = []
    # Validate remote target directory & injected secret file paths against traversal
    try:
        remote_target_dir = validate_remote_path(remote_target_dir, "remote_target_dir")
        injected_files = [(validate_remote_path(rp, "inject_secret_files.remote_path"), data) for rp, data in injected_files]
    except ValueError as exc:
        return False, scrub_text(f"Invalid remote path rejected: {exc}", active_secrets)

    # Validate all post-deploy commands strictly under guarded_prod before opening any connection
    for cmd in post_deploy_commands:
        decision = evaluate_ssh_command(cmd, "guarded_prod")
        if not decision.allowed:
            return False, scrub_text(f"Post-deploy command blocked by policy: {decision.reason}", active_secrets)

    try:
        if strategy == "remote_ssh_extract":
            ok = _run_remote_ssh_extract(
                archive_path, archive_format, target_payload, remote_target_dir, injected_files, post_deploy_commands, job_id, logs
            )
        elif strategy == "atomic_ssh":
            ok = _run_atomic_ssh(
                archive_path, archive_format, target_payload, remote_target_dir, injected_files, post_deploy_commands, job_id, logs
            )
        elif strategy == "remote_panel_extract":
            ok = _run_remote_panel_extract(
                archive_path, archive_format, target_payload, remote_target_dir, injected_files, job_id, logs
            )
        elif strategy == "stream_direct_ftp":
            ok = _run_stream_direct_ftp(
                archive_path, archive_format, target_payload, remote_target_dir, injected_files, logs
            )
        else:
            return False, f"Unknown deployment strategy: {strategy}"
    except Exception as exc:
        logs.append(f"[ERROR] {type(exc).__name__}: {exc}")
        ok = False

    return ok, scrub_text("\n".join(logs), active_secrets)


def _run_remote_ssh_extract(
    archive_path: Path,
    archive_format: str,
    target_payload: dict[str, Any],
    remote_target_dir: str,
    injected_files: list[tuple[str, bytes]],
    post_deploy_commands: list[str],
    job_id: str,
    logs: list[str],
) -> bool:
    ext = "zip" if archive_format == "zip" else "tar.gz"
    stage_remote = posixpath.join(remote_target_dir, f".lkl_stage_{job_id[:8]}.{ext}")
    client = _connect_paramiko(target_payload)
    try:
        code, out = _ssh_run(client, f"mkdir -p {shlex.quote(remote_target_dir)}")
        if code != 0:
            logs.append(f"[mkdir failed] {out}")
            return False

        sftp = client.open_sftp()
        try:
            sftp.put(str(archive_path), stage_remote)
            logs.append(f"[SFTP] Uploaded single sealed archive -> {stage_remote}")

            extract_cmd = (
                f"unzip -o {shlex.quote(stage_remote)} -d {shlex.quote(remote_target_dir)}"
                if ext == "zip"
                else f"tar -xzf {shlex.quote(stage_remote)} -C {shlex.quote(remote_target_dir)}"
            )
            code, out = _ssh_run(client, extract_cmd)
            logs.append(f"[SSH extract exit={code}] {out[:1000]}")
            # Always clean remote staging archive immediately
            _ssh_run(client, f"rm -f {shlex.quote(stage_remote)}")
            if code != 0:
                return False

            # Stream secret files (.env prod) directly from RAM over SFTP
            for remote_path, content_bytes in injected_files:
                rdir = posixpath.dirname(remote_path)
                if rdir:
                    _ssh_run(client, f"mkdir -p {shlex.quote(rdir)}")
                with sftp.open(remote_path, "wb") as rf:
                    rf.write(content_bytes)
                sftp.chmod(remote_path, 0o600)
                logs.append(f"[SFTP inject] Wrote secret file -> {remote_path} ({len(content_bytes)} bytes, chmod 600)")
        finally:
            sftp.close()

        for cmd in post_deploy_commands:
            full_cmd = f"cd {shlex.quote(remote_target_dir)} && {cmd}"
            code, out = _ssh_run(client, full_cmd)
            logs.append(f"[post-deploy exit={code}] {cmd}\n{out[:1000]}")
            if code != 0:
                return False
        return True
    finally:
        client.close()


def _run_atomic_ssh(
    archive_path: Path,
    archive_format: str,
    target_payload: dict[str, Any],
    remote_target_dir: str,
    injected_files: list[tuple[str, bytes]],
    post_deploy_commands: list[str],
    job_id: str,
    logs: list[str],
) -> bool:
    ext = "zip" if archive_format == "zip" else "tar.gz"
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    release_dir = posixpath.join(remote_target_dir, "releases", f"{ts}_{job_id[:8]}")
    current_link = posixpath.join(remote_target_dir, "current")
    stage_remote = posixpath.join(release_dir, f".lkl_stage.{ext}")

    client = _connect_paramiko(target_payload)
    try:
        code, out = _ssh_run(client, f"mkdir -p {shlex.quote(release_dir)}")
        if code != 0:
            logs.append(f"[mkdir release failed] {out}")
            return False

        sftp = client.open_sftp()
        try:
            sftp.put(str(archive_path), stage_remote)
            extract_cmd = (
                f"unzip -o {shlex.quote(stage_remote)} -d {shlex.quote(release_dir)}"
                if ext == "zip"
                else f"tar -xzf {shlex.quote(stage_remote)} -C {shlex.quote(release_dir)}"
            )
            code, out = _ssh_run(client, extract_cmd)
            _ssh_run(client, f"rm -f {shlex.quote(stage_remote)}")
            logs.append(f"[SSH atomic extract exit={code}] {release_dir}")
            if code != 0:
                return False

            for remote_path, content_bytes in injected_files:
                # If relative path given, place inside the new atomic release directory
                dest = remote_path if remote_path.startswith("/") else posixpath.join(release_dir, remote_path)
                with sftp.open(dest, "wb") as rf:
                    rf.write(content_bytes)
                sftp.chmod(dest, 0o600)
                logs.append(f"[SFTP inject] Wrote secret file -> {dest}")
        finally:
            sftp.close()

        for cmd in post_deploy_commands:
            code, out = _ssh_run(client, f"cd {shlex.quote(release_dir)} && {cmd}")
            logs.append(f"[post-deploy exit={code}] {cmd}\n{out[:1000]}")
            if code != 0:
                return False

        code, out = _ssh_run(client, f"ln -sfn {shlex.quote(release_dir)} {shlex.quote(current_link)}")
        logs.append(f"[SSH atomic swap exit={code}] {current_link} -> {release_dir}")
        return code == 0
    finally:
        client.close()


def _run_remote_panel_extract(
    archive_path: Path,
    archive_format: str,
    target_payload: dict[str, Any],
    remote_target_dir: str,
    injected_files: list[tuple[str, bytes]],
    job_id: str,
    logs: list[str],
) -> bool:
    if archive_format != "zip":
        raise ValueError("remote_panel_extract requires a '.zip' archive.")
    panel_url = str(target_payload.get("panel_api_url") or "").strip()
    panel_token = str(target_payload.get("panel_api_token") or "").strip()
    panel_user = str(target_payload.get("panel_username") or target_payload.get("username") or "").strip()
    if not panel_url or not panel_token:
        raise ValueError("Target credential must define 'panel_api_url' and 'panel_api_token' for remote_panel_extract.")

    panel_host = urlparse(panel_url).hostname or ""
    try:
        validate_outbound_url(panel_url, allowed_domains=[panel_host] if panel_host else (), resolve_dns=True)
    except SSRFBlockedError as exc:
        raise ValueError(f"panel_api_url blocked by SSRF guard: {exc}") from exc

    stage_name = f".lkl_stage_{job_id[:8]}.zip"
    stage_remote = posixpath.join(remote_target_dir, stage_name)
    ftp = _ftp_connect(target_payload)
    try:
        cache: set[str] = set()
        _ftp_ensure_dir(ftp, remote_target_dir, cache)
        with open(archive_path, "rb") as f:
            ftp.storbinary(f"STOR {stage_remote}", f)
        logs.append(f"[FTP] Uploaded single zip -> {stage_remote}")

        # Trigger cPanel UAPI Fileman::extract_files (or compatible panel endpoint)
        headers = {"Authorization": f"cpanel {panel_user}:{panel_token}"}
        with httpx.Client(timeout=60.0, follow_redirects=False) as hc:
            resp = hc.post(
                f"{panel_url.rstrip('/')}/execute/Fileman/extract_files",
                headers=headers,
                data={"dir": remote_target_dir, "file": stage_name},
            )
            logs.append(f"[Panel API extract HTTP {resp.status_code}]")
            if resp.status_code >= 400:
                return False

        try:
            ftp.delete(stage_remote)
        except Exception:
            pass

        for remote_path, content_bytes in injected_files:
            _ftp_ensure_dir(ftp, posixpath.dirname(remote_path), cache)
            ftp.storbinary(f"STOR {remote_path}", io.BytesIO(content_bytes))
            logs.append(f"[FTP inject] Streamed secret file -> {remote_path}")
        return True
    finally:
        try:
            ftp.quit()
        except Exception:
            pass


def _run_stream_direct_ftp(
    archive_path: Path,
    archive_format: str,
    target_payload: dict[str, Any],
    remote_target_dir: str,
    injected_files: list[tuple[str, bytes]],
    logs: list[str],
) -> bool:
    """In-memory streaming FTP upload: zero temp folder extraction on disk."""
    ftp = _ftp_connect(target_payload)
    created_dirs: set[str] = set()
    uploaded = 0
    try:
        _ftp_ensure_dir(ftp, remote_target_dir, created_dirs)
        if archive_format == "zip":
            with zipfile.ZipFile(archive_path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    dest = posixpath.join(remote_target_dir, info.filename.lstrip("/"))
                    _ftp_ensure_dir(ftp, posixpath.dirname(dest), created_dirs)
                    with zf.open(info, "r") as member_stream:
                        ftp.storbinary(f"STOR {dest}", member_stream)
                    uploaded += 1
        else:
            with tarfile.open(archive_path, "r:gz") as tf:
                for m in tf.getmembers():
                    if not m.isfile():
                        continue
                    dest = posixpath.join(remote_target_dir, m.name.lstrip("/"))
                    _ftp_ensure_dir(ftp, posixpath.dirname(dest), created_dirs)
                    member_stream = tf.extractfile(m)
                    if member_stream is not None:
                        ftp.storbinary(f"STOR {dest}", member_stream)
                        uploaded += 1

        for remote_path, content_bytes in injected_files:
            _ftp_ensure_dir(ftp, posixpath.dirname(remote_path), created_dirs)
            ftp.storbinary(f"STOR {remote_path}", io.BytesIO(content_bytes))
            logs.append(f"[FTP stream inject] {remote_path} ({len(content_bytes)} bytes)")

        logs.append(f"[FTP direct stream] Uploaded {uploaded} file(s) from RAM archive without disk extraction.")
        return True
    finally:
        try:
            ftp.quit()
        except Exception:
            pass
