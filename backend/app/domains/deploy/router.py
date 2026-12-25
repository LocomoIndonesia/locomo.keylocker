"""Zero-Mount Sealed Artifact Push & Deployment Execution Router."""

from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field

from app.core.audit import append_audit_event
from app.core.config import settings
from app.core.database import get_conn
from app.core.scrubber import extract_secrets_from_payload
from app.core.security import require_authenticated_csrf, require_authenticated_session
from app.domains.deploy.inspector import ArtifactRejectionError, inspect_archive_bytes
from app.domains.deploy.strategies import execute_deployment
from app.domains.hitl.router import create_hitl_approval, hitl_hub
from app.domains.leases.reaper import secure_zero_and_remove_path
from app.domains.leases.router import _render_secret_file_bytes
from app.domains.ssh.router import _decrypt_item_for_internal_use
from app.domains.tokens.router import AuthenticatedAgentToken, require_agent_token

ui_router = APIRouter(prefix="/api/ui/deployments", tags=["Deployments (UI)"])
machine_router = APIRouter(prefix="/v1/deployments", tags=["Deployments (Agent API)"])

DeployStrategy = Literal[
    "remote_ssh_extract",
    "atomic_ssh",
    "remote_panel_extract",
    "stream_direct_ftp",
]


class SecretFileInjection(BaseModel):
    secret_ref: str = Field(..., min_length=6, max_length=255)
    remote_path: str = Field(..., min_length=1, max_length=255)


class DeployExecutePayload(BaseModel):
    artifact_id: str
    target_handle: str = Field(..., min_length=6, max_length=255)
    remote_target_dir: str = Field(..., min_length=1, max_length=255)
    strategy: DeployStrategy = "remote_ssh_extract"
    inject_secret_files: list[SecretFileInjection] = Field(default_factory=list)
    post_deploy_commands: list[str] = Field(default_factory=list)
    dry_run: bool = False


def run_deployment_job(job_id: str, actor_type: str, actor_id: str) -> dict[str, Any]:
    """Execute an approved deployment job and purge staging archive upon completion."""
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT j.artifact_id, j.target_item_id, j.strategy, j.injected_secret_refs,
                       j.post_deploy_commands, j.status,
                       a.archive_format, a.staging_path, a.status,
                       i.handle
                FROM deployment_jobs j
                JOIN deployment_artifacts a ON a.artifact_id = j.artifact_id
                JOIN vault_items i ON i.id = j.target_item_id
                WHERE j.job_id = %s
                """,
                (job_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Deployment job not found.")

            (
                artifact_id,
                target_item_id,
                strategy,
                injected_meta,
                post_cmds,
                job_status,
                archive_format,
                staging_path,
                art_status,
                target_handle,
            ) = row

            if job_status in ("SUCCESS", "RUNNING"):
                raise HTTPException(status_code=409, detail=f"Job is already {job_status}.")
            if not staging_path or not Path(staging_path).exists():
                raise HTTPException(status_code=410, detail="Staged artifact has expired or was purged.")

            cur.execute(
                "UPDATE deployment_jobs SET status = 'RUNNING', started_at = NOW() WHERE job_id = %s",
                (job_id,),
            )
        conn.commit()

        # Decrypt target credential + any injected secret files strictly in RAM
        _h, _env, target_payload = _decrypt_item_for_internal_use(conn, str(target_item_id))
        active_secrets = extract_secrets_from_payload(target_payload)

        # injected_meta stores {"remote_target_dir": ..., "files": [{"item_id", "secret_ref", "remote_path"}]}
        meta_dict = injected_meta if isinstance(injected_meta, dict) else {}
        remote_target_dir = str(meta_dict.get("remote_target_dir") or "/public_html")
        injected_files: list[tuple[str, bytes]] = []
        for entry in meta_dict.get("files") or []:
            _sh, _se, s_payload = _decrypt_item_for_internal_use(conn, str(entry["item_id"]))
            active_secrets.extend(extract_secrets_from_payload(s_payload))
            rendered = _render_secret_file_bytes(s_payload)
            active_secrets.append(rendered.decode("utf-8", errors="ignore"))
            injected_files.append((str(entry["remote_path"]), rendered))

        ok, clean_log = execute_deployment(
            strategy=strategy,
            archive_path=Path(staging_path),
            archive_format=archive_format,
            target_payload=target_payload,
            remote_target_dir=remote_target_dir,
            injected_files=injected_files,
            post_deploy_commands=post_cmds or [],
            active_secrets=active_secrets,
            job_id=job_id,
        )

        final_status = "SUCCESS" if ok else "FAILED"
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE deployment_jobs
                SET status = %s, sanitized_log = %s, finished_at = NOW()
                WHERE job_id = %s
                """,
                (final_status, clean_log, job_id),
            )
            if ok:
                cur.execute(
                    """
                    UPDATE deployment_artifacts
                    SET status = 'DEPLOYED', purged_at = NOW(), staging_path = NULL
                    WHERE artifact_id = %s
                    """,
                    (artifact_id,),
                )
        conn.commit()

        if ok and staging_path:
            secure_zero_and_remove_path(Path(staging_path))

        append_audit_event(
            conn=conn,
            actor_type=actor_type,
            actor_id=actor_id,
            action="DEPLOY_EXECUTE",
            target_handle=target_handle,
            result="OK" if ok else "ERROR",
            metadata={"job_id": job_id, "artifact_id": str(artifact_id), "strategy": strategy},
        )

    hitl_hub.broadcast("deployment_updated", {"job_id": job_id, "status": final_status})
    return {"job_id": job_id, "status": final_status, "sanitized_log": clean_log}


@machine_router.post("/artifacts")
async def upload_deployment_artifact(
    project_code: str = Form(..., min_length=1, max_length=100),
    file: UploadFile = File(...),
    agent: AuthenticatedAgentToken = Depends(require_agent_token),
) -> dict[str, Any]:
    """Zero-Mount Sealed Artifact Push: inspect archive in memory, reject threats, stage in tmpfs."""
    agent.check_mode("deploy")
    if not settings.TMPFS_DIR.exists():
        raise HTTPException(status_code=503, detail="RAM-only tmpfs staging is not available.")

    raw = await file.read(settings.MAX_UPLOAD_BYTES + 1)
    if len(raw) > settings.MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Artifact exceeds maximum size ({settings.MAX_UPLOAD_BYTES // (1024 * 1024)} MB).",
        )

    try:
        inspected = inspect_archive_bytes(raw, file.filename or "artifact.tar.gz")
    except ArtifactRejectionError as exc:
        with get_conn() as conn:
            append_audit_event(
                conn=conn,
                actor_type="agent",
                actor_id=f"{agent.agent_harness}:{agent.name}",
                action="ARTIFACT_REJECTED",
                target_handle=f"project:{project_code}",
                result="DENIED",
                metadata={"reason": str(exc)},
            )
        raise HTTPException(status_code=422, detail=f"Artifact Inspection Gate rejected archive: {exc}") from exc

    artifact_id = str(uuid.uuid4())
    ext = "zip" if inspected.archive_format == "zip" else "tar.gz"
    art_dir = (settings.TMPFS_DIR / "artifacts").resolve()
    art_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    staging_path = art_dir / f"{artifact_id}.{ext}"
    staging_path.write_bytes(raw)
    os.chmod(staging_path, 0o600)

    expires_at = datetime.now(timezone.utc) + timedelta(minutes=30)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO deployment_artifacts
                    (artifact_id, token_id, project_code, archive_format, sha256_archive,
                     size_bytes, file_count, manifest_json, staging_path, status, expires_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, 'VERIFIED', %s)
                RETURNING created_at
                """,
                (
                    artifact_id,
                    agent.token_id,
                    project_code.strip(),
                    inspected.archive_format,
                    inspected.sha256_archive,
                    inspected.size_bytes,
                    inspected.file_count,
                    json.dumps(inspected.manifest),
                    str(staging_path),
                    expires_at,
                ),
            )
            created_at = cur.fetchone()[0]
        conn.commit()
        append_audit_event(
            conn=conn,
            actor_type="agent",
            actor_id=f"{agent.agent_harness}:{agent.name}",
            action="ARTIFACT_UPLOAD",
            target_handle=f"project:{project_code.strip()}",
            metadata={
                "artifact_id": artifact_id,
                "sha256": inspected.sha256_archive,
                "file_count": inspected.file_count,
                "size_bytes": inspected.size_bytes,
            },
        )

    return {
        "artifact_id": artifact_id,
        "status": "VERIFIED",
        "archive_format": inspected.archive_format,
        "sha256_archive": inspected.sha256_archive,
        "size_bytes": inspected.size_bytes,
        "file_count": inspected.file_count,
        "expires_at": expires_at.isoformat(),
        "created_at": created_at.isoformat(),
    }


@machine_router.post("/execute")
def request_deploy_execution(
    data: DeployExecutePayload,
    agent: AuthenticatedAgentToken = Depends(require_agent_token),
) -> dict[str, Any]:
    """Execute (or queue HITL approval for prod) deployment of a verified sealed artifact."""
    agent.check_mode("deploy")

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT token_id, project_code, sha256_archive, file_count, size_bytes, status, expires_at
                FROM deployment_artifacts WHERE artifact_id = %s
                """,
                (data.artifact_id,),
            )
            art = cur.fetchone()
            if not art:
                raise HTTPException(status_code=404, detail="Artifact not found.")
            if str(art[0]) != agent.token_id:
                raise HTTPException(status_code=403, detail="Artifact belongs to a different agent token.")
            if art[5] != "VERIFIED" or art[6] <= datetime.now(timezone.utc):
                raise HTTPException(status_code=410, detail=f"Artifact is not deployable (status={art[5]}).")

            cur.execute(
                "SELECT id, section_id, title, environment FROM vault_items WHERE handle = %s",
                (data.target_handle,),
            )
            tgt = cur.fetchone()
            if not tgt:
                raise HTTPException(status_code=404, detail="Target deployment server handle not found.")
            target_item_id, target_sec_id, target_title, env = str(tgt[0]), str(tgt[1]), tgt[2], tgt[3]
            agent.check_item_access(target_sec_id, data.target_handle)

            resolved_injections: list[dict[str, str]] = []
            for inj in data.inject_secret_files:
                cur.execute(
                    "SELECT id, section_id FROM vault_items WHERE handle = %s",
                    (inj.secret_ref,),
                )
                srow = cur.fetchone()
                if not srow:
                    raise HTTPException(status_code=404, detail=f"Injected secret handle not found: {inj.secret_ref}")
                agent.check_item_access(str(srow[1]), inj.secret_ref)
                resolved_injections.append(
                    {"item_id": str(srow[0]), "secret_ref": inj.secret_ref, "remote_path": inj.remote_path}
                )

            if data.dry_run:
                return {
                    "status": "DRY_RUN_OK",
                    "artifact_id": data.artifact_id,
                    "target_handle": data.target_handle,
                    "strategy": data.strategy,
                    "file_count": int(art[3]),
                    "inject_count": len(resolved_injections),
                    "requires_hitl": env == "prod" and agent.require_hitl_for_prod,
                }

            needs_hitl = env == "prod" and agent.require_hitl_for_prod
            job_id = str(uuid.uuid4())
            init_status = "PENDING_HITL" if needs_hitl else "RUNNING"
            injected_meta = {"remote_target_dir": data.remote_target_dir, "files": resolved_injections}

            cur.execute(
                """
                INSERT INTO deployment_jobs
                    (job_id, artifact_id, target_item_id, strategy, injected_secret_refs,
                     post_deploy_commands, status)
                VALUES (%s, %s, %s, %s, %s::jsonb, %s::jsonb, %s)
                """,
                (
                    job_id,
                    data.artifact_id,
                    target_item_id,
                    data.strategy,
                    json.dumps(injected_meta),
                    json.dumps(data.post_deploy_commands),
                    init_status,
                ),
            )
        conn.commit()

        if needs_hitl:
            approval = create_hitl_approval(
                conn=conn,
                action_type="DEPLOY_ARTIFACT",
                actor_agent=f"{agent.agent_harness}:{agent.name}",
                target_ref=data.target_handle,
                summary={
                    "job_id": job_id,
                    "artifact_id": data.artifact_id,
                    "project_code": art[1],
                    "sha256": art[2],
                    "file_count": int(art[3]),
                    "size_bytes": int(art[4]),
                    "target_title": target_title,
                    "strategy": data.strategy,
                    "remote_target_dir": data.remote_target_dir,
                    "inject_secret_refs": [x["secret_ref"] for x in resolved_injections],
                    "post_deploy_commands": data.post_deploy_commands,
                },
            )
            return {
                "job_id": job_id,
                "status": "PENDING_HITL",
                "approval_id": approval["approval_id"],
            }

    return run_deployment_job(job_id, actor_type="agent", actor_id=f"{agent.agent_harness}:{agent.name}")


@ui_router.get("")
def list_deployments_ui(_sess=Depends(require_authenticated_session)) -> dict[str, Any]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT j.job_id, j.artifact_id, a.project_code, a.archive_format, a.sha256_archive,
                       a.file_count, a.size_bytes, i.title, i.handle, j.strategy,
                       j.status, j.sanitized_log, j.created_at, j.finished_at
                FROM deployment_jobs j
                JOIN deployment_artifacts a ON a.artifact_id = j.artifact_id
                JOIN vault_items i ON i.id = j.target_item_id
                ORDER BY j.created_at DESC
                LIMIT 50
                """
            )
            jobs = cur.fetchall()
            cur.execute(
                """
                SELECT artifact_id, project_code, archive_format, sha256_archive,
                       size_bytes, file_count, status, expires_at, created_at
                FROM deployment_artifacts
                ORDER BY created_at DESC
                LIMIT 30
                """
            )
            arts = cur.fetchall()
    return {
        "jobs": [
            {
                "job_id": str(r[0]),
                "artifact_id": str(r[1]),
                "project_code": r[2],
                "archive_format": r[3],
                "sha256_archive": r[4],
                "file_count": int(r[5]),
                "size_bytes": int(r[6]),
                "target_title": r[7],
                "target_handle": r[8],
                "strategy": r[9],
                "status": r[10],
                "sanitized_log": r[11],
                "created_at": r[12].isoformat(),
                "finished_at": r[13].isoformat() if r[13] else None,
            }
            for r in jobs
        ],
        "artifacts": [
            {
                "artifact_id": str(r[0]),
                "project_code": r[1],
                "archive_format": r[2],
                "sha256_archive": r[3],
                "size_bytes": int(r[4]),
                "file_count": int(r[5]),
                "status": r[6],
                "expires_at": r[7].isoformat(),
                "created_at": r[8].isoformat(),
            }
            for r in arts
        ],
    }


@ui_router.post("/{job_id}/run")
def ui_run_approved_job(
    job_id: str,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    return run_deployment_job(job_id, actor_type="human", actor_id="owner")
