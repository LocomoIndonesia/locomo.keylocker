"""Artifact Inspection Gate ('Bea Cukai Paket') for Zero-Mount Sealed Artifact Push.

Defends against:
- Zip-Slip path traversal (`../`, absolute paths, Windows backslashes/drive letters)
- Symlink / hardlink / device-node archive escapes
- Zip/Tar decompression bombs (entry count & uncompressed byte limits)
- Accidental upload of local secrets (`.env`, `.env.*`, `.git/`, `id_ed25519`, `*.pem`, `*.key`)
"""

from __future__ import annotations

import hashlib
import io
import os
import posixpath
import re
import tarfile
import zipfile
from dataclasses import dataclass
from typing import Any

MAX_ARCHIVE_ENTRIES = 5000
MAX_UNCOMPRESSED_BYTES = 150 * 1024 * 1024  # 150 MiB

FORBIDDEN_BASENAMES = frozenset(
    {
        ".env",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "api-model-ai.key.txt",
    }
)
FORBIDDEN_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
FORBIDDEN_ENV_RE = re.compile(r"^\.env(\.[a-zA-Z0-9_-]+)?$")
ALLOWED_ENV_EXAMPLES = frozenset({".env.example", ".env.sample", ".env.template"})


class ArtifactRejectionError(Exception):
    """Raised when an uploaded deployment archive violates security policy."""


@dataclass(frozen=True)
class InspectedArtifact:
    archive_format: str
    sha256_archive: str
    size_bytes: int
    file_count: int
    uncompressed_bytes: int
    manifest: dict[str, Any]


def _validate_member_path(raw_name: str) -> str:
    if not raw_name or "\x00" in raw_name:
        raise ArtifactRejectionError("Archive contains empty or null-byte entry path.")
    if "\\" in raw_name or re.match(r"^[a-zA-Z]:", raw_name):
        raise ArtifactRejectionError(f"Forbidden Windows/backslash path in archive: {raw_name}")
    if raw_name.startswith("/"):
        raise ArtifactRejectionError(f"Absolute path forbidden in archive (Zip-Slip): {raw_name}")

    parts = [p for p in raw_name.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ArtifactRejectionError(f"Path traversal ('..') forbidden in archive (Zip-Slip): {raw_name}")

    normalized = posixpath.normpath("/".join(parts)) if parts else ""
    if normalized.startswith("..") or normalized.startswith("/"):
        raise ArtifactRejectionError(f"Normalized path escapes archive root: {raw_name}")

    # Block .git/ directory and local secret files
    if ".git" in parts:
        raise ArtifactRejectionError(f"Forbidden '.git' metadata inside deployment archive: {raw_name}")

    if parts:
        base = parts[-1]
        base_l = base.lower()
        if base_l in FORBIDDEN_BASENAMES:
            raise ArtifactRejectionError(f"Accidental secret file rejected: {raw_name}")
        if FORBIDDEN_ENV_RE.match(base_l) and base_l not in ALLOWED_ENV_EXAMPLES:
            raise ArtifactRejectionError(
                f"Local '{base}' file rejected from archive. Inject prod .env securely via vault secret_ref instead."
            )
        if any(base_l.endswith(sfx) for sfx in FORBIDDEN_SUFFIXES):
            raise ArtifactRejectionError(f"Private key/certificate file rejected from archive: {raw_name}")

    return normalized


def inspect_archive_bytes(raw: bytes, filename: str) -> InspectedArtifact:
    """Strictly validate a .tar.gz or .zip deployment archive in memory before staging."""
    if not raw:
        raise ArtifactRejectionError("Uploaded archive is empty.")

    fname_l = (filename or "").lower()
    sha256_hex = hashlib.sha256(raw).hexdigest()

    if fname_l.endswith(".zip") or zipfile.is_zipfile(io.BytesIO(raw)):
        return _inspect_zip(raw, sha256_hex)
    if fname_l.endswith((".tar.gz", ".tgz")):
        return _inspect_targz(raw, sha256_hex)
    raise ArtifactRejectionError("Unsupported archive format. Only '.tar.gz', '.tgz', or '.zip' are allowed.")


def _inspect_zip(raw: bytes, sha256_hex: str) -> InspectedArtifact:
    files: list[str] = []
    uncompressed = 0
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                raise ArtifactRejectionError(f"Archive exceeds maximum entry count ({MAX_ARCHIVE_ENTRIES}).")
            for info in infos:
                # Detect Unix symlink mode inside ZIP external_attr (0120000)
                unix_mode = info.external_attr >> 16
                if (unix_mode & 0o170000) == 0o120000:
                    raise ArtifactRejectionError(f"Symlink forbidden in deployment archive: {info.filename}")
                norm = _validate_member_path(info.filename)
                if info.is_dir():
                    continue
                uncompressed += info.file_size
                if uncompressed > MAX_UNCOMPRESSED_BYTES:
                    raise ArtifactRejectionError("Archive exceeds maximum uncompressed size (Zip-Bomb protection).")
                files.append(norm)
    except zipfile.BadZipFile as exc:
        raise ArtifactRejectionError("Corrupted or invalid ZIP archive.") from exc

    return InspectedArtifact(
        archive_format="zip",
        sha256_archive=sha256_hex,
        size_bytes=len(raw),
        file_count=len(files),
        uncompressed_bytes=uncompressed,
        manifest={
            "format": "zip",
            "file_count": len(files),
            "uncompressed_bytes": uncompressed,
            "sample_files": files[:50],
            "truncated_manifest": len(files) > 50,
        },
    )


def _inspect_targz(raw: bytes, sha256_hex: str) -> InspectedArtifact:
    files: list[str] = []
    uncompressed = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
            members = tf.getmembers()
            if len(members) > MAX_ARCHIVE_ENTRIES:
                raise ArtifactRejectionError(f"Archive exceeds maximum entry count ({MAX_ARCHIVE_ENTRIES}).")
            for m in members:
                if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                    raise ArtifactRejectionError(f"Symlink/hardlink/device forbidden in archive: {m.name}")
                norm = _validate_member_path(m.name)
                if m.isdir():
                    continue
                if not m.isfile():
                    raise ArtifactRejectionError(f"Non-regular file forbidden in archive: {m.name}")
                uncompressed += m.size
                if uncompressed > MAX_UNCOMPRESSED_BYTES:
                    raise ArtifactRejectionError("Archive exceeds maximum uncompressed size (Tar-Bomb protection).")
                files.append(norm)
    except tarfile.TarError as exc:
        raise ArtifactRejectionError("Corrupted or invalid tar.gz archive.") from exc

    return InspectedArtifact(
        archive_format="tar.gz",
        sha256_archive=sha256_hex,
        size_bytes=len(raw),
        file_count=len(files),
        uncompressed_bytes=uncompressed,
        manifest={
            "format": "tar.gz",
            "file_count": len(files),
            "uncompressed_bytes": uncompressed,
            "sample_files": files[:50],
            "truncated_manifest": len(files) > 50,
        },
    )
