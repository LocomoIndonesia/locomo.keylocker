"""OpenSSH CA Engine for Short-Lived Ubuntu VPS Certificates (Pola 2).

Uses OpenSSH's `ssh-keygen` inside RAM-only `tmpfs` (never touching disk) with
hardcoded argv execution (`shell=False`) and immediate zero-fill cleanup.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.core.config import settings
from app.core.crypto import CryptoError

PRINCIPAL_RE = re.compile(r"^[a-z_][a-z0-9._-]{0,31}$")
KEY_ID_RE = re.compile(r"^[a-zA-Z0-9._:@/-]{1,128}$")


@dataclass(frozen=True)
class IssuedSSHCertificate:
    ephemeral_private_key: str
    ephemeral_public_key: str
    certificate_openssh: str
    serial: int
    principals: list[str]
    valid_after: str
    valid_before: str


def _zero_and_unlink(path: Path) -> None:
    if not path.exists():
        return
    try:
        size = path.stat().st_size
        with open(path, "r+b") as f:
            f.write(b"\x00" * size)
            f.flush()
    except OSError:
        pass
    try:
        path.unlink()
    except OSError:
        pass


def _make_ephemeral_workdir() -> Path:
    base = settings.TMPFS_DIR if settings.TMPFS_DIR.exists() else Path("/tmp")
    work = base / f"sshca_{secrets.token_hex(12)}"
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    return work


def _cleanup_workdir(work: Path) -> None:
    if not work.exists():
        return
    for p in work.rglob("*"):
        if p.is_file():
            _zero_and_unlink(p)
    shutil.rmtree(work, ignore_errors=True)


def _find_ssh_keygen() -> str:
    bin_path = shutil.which("ssh-keygen")
    if not bin_path:
        raise CryptoError("ssh-keygen binary not found in container.")
    return bin_path


def generate_ca_keypair(comment: str = "locomo-keylocker-ca") -> tuple[str, bytes]:
    """Generate an Ed25519 OpenSSH CA keypair in tmpfs. Returns (public_key_openssh, private_key_bytes)."""
    ssh_keygen = _find_ssh_keygen()
    work = _make_ephemeral_workdir()
    try:
        key_path = work / "ca_ed25519"
        proc = subprocess.run(
            [ssh_keygen, "-t", "ed25519", "-N", "", "-C", comment, "-f", str(key_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if proc.returncode != 0:
            raise CryptoError(f"Failed to generate OpenSSH CA keypair: {proc.stderr.strip()}")
        pub = (work / "ca_ed25519.pub").read_text(encoding="utf-8").strip()
        priv = key_path.read_bytes()
        return pub, priv
    finally:
        _cleanup_workdir(work)


def issue_ephemeral_ssh_certificate(
    ca_private_key: bytes,
    principals: list[str],
    key_id: str,
    serial: int,
    ttl_seconds: int = 3600,
    force_command: str | None = None,
) -> IssuedSSHCertificate:
    """Mint a fresh Ed25519 user keypair and sign it with the OpenSSH CA for `ttl_seconds`."""
    if not principals:
        raise CryptoError("At least one SSH principal is required.")
    for p in principals:
        if not PRINCIPAL_RE.match(p):
            raise CryptoError(f"Invalid SSH principal '{p}'.")
    if not KEY_ID_RE.match(key_id):
        raise CryptoError("Invalid certificate key_id.")
    if not (60 <= ttl_seconds <= 28800):
        raise CryptoError("Certificate TTL must be between 60 and 28800 seconds.")

    ssh_keygen = _find_ssh_keygen()
    work = _make_ephemeral_workdir()
    try:
        ca_path = work / "ca_key"
        ca_path.write_bytes(ca_private_key)
        os.chmod(ca_path, 0o600)

        user_key_path = work / "eph_ed25519"
        gen = subprocess.run(
            [ssh_keygen, "-t", "ed25519", "-N", "", "-C", key_id, "-f", str(user_key_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if gen.returncode != 0:
            raise CryptoError(f"Failed to generate ephemeral user key: {gen.stderr.strip()}")

        now = datetime.now(timezone.utc)
        valid_after = now - timedelta(seconds=60)
        valid_before = now + timedelta(seconds=ttl_seconds)

        sign_cmd = [
            ssh_keygen,
            "-s",
            str(ca_path),
            "-I",
            key_id,
            "-n",
            ",".join(principals),
            "-V",
            f"-1m:+{ttl_seconds}s",
            "-z",
            str(serial),
            "-O",
            "clear",
            "-O",
            "permit-pty",
        ]
        if force_command:
            sign_cmd.extend(["-O", f"force-command={force_command}"])
        sign_cmd.append(str(work / "eph_ed25519.pub"))

        sign = subprocess.run(
            sign_cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if sign.returncode != 0:
            raise CryptoError(f"Failed to sign OpenSSH certificate: {sign.stderr.strip()}")

        priv_text = user_key_path.read_text(encoding="utf-8")
        pub_text = (work / "eph_ed25519.pub").read_text(encoding="utf-8").strip()
        cert_text = (work / "eph_ed25519-cert.pub").read_text(encoding="utf-8").strip()

        return IssuedSSHCertificate(
            ephemeral_private_key=priv_text,
            ephemeral_public_key=pub_text,
            certificate_openssh=cert_text,
            serial=serial,
            principals=principals,
            valid_after=valid_after.isoformat(),
            valid_before=valid_before.isoformat(),
        )
    finally:
        _cleanup_workdir(work)


def inspect_certificate(cert_openssh: str) -> str:
    """Return `ssh-keygen -L` inspection output for verification/testing."""
    ssh_keygen = _find_ssh_keygen()
    work = _make_ephemeral_workdir()
    try:
        cert_path = work / "inspect-cert.pub"
        cert_path.write_text(cert_openssh.strip() + "\n", encoding="utf-8")
        proc = subprocess.run(
            [ssh_keygen, "-L", "-f", str(cert_path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if proc.returncode != 0:
            raise CryptoError(f"Certificate inspection failed: {proc.stderr.strip()}")
        return proc.stdout
    finally:
        _cleanup_workdir(work)
