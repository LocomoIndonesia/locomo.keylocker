"""Real-Time HITL Approval Queue & WebSocket Event Broadcaster."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel

logger = logging.getLogger("locomo.keylocker.hitl")

from app.core.audit import append_audit_event
from app.core.database import get_conn
from app.core.security import (
    SESSION_COOKIE_NAME,
    require_authenticated_csrf,
    require_authenticated_session,
    session_store,
)

router = APIRouter(prefix="/api/ui", tags=["HITL Approvals"])


class HitlEventHub:
    """Broadcasts real-time vault events (HITL approvals, session revocations) to Web UI clients."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._connections.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._connections.discard(ws)

    async def broadcast_async(self, event_type: str, payload: dict[str, Any]) -> None:
        message = json.dumps({"event": event_type, "data": payload, "ts": datetime.now(timezone.utc).isoformat()})
        dead: list[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._connections.discard(ws)

    def broadcast(self, event_type: str, payload: dict[str, Any]) -> None:
        """Thread-safe broadcast callable from sync FastAPI endpoints."""
        if not self._connections or self._loop is None:
            return
        try:
            asyncio.run_coroutine_threadsafe(self.broadcast_async(event_type, payload), self._loop)
        except Exception:
            pass


hitl_hub = HitlEventHub()


class ApprovalDecision(BaseModel):
    decision: Literal["APPROVED", "DENIED"]


def create_hitl_approval(
    conn: Any,
    action_type: str,
    actor_agent: str,
    target_ref: str,
    summary: dict[str, Any],
    ttl_seconds: int = 300,
) -> dict[str, Any]:
    """Create a pending HITL approval request and notify connected Web UI clients."""
    approval_id = str(uuid.uuid4())
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO hitl_approvals
                (approval_id, action_type, actor_agent, target_ref, summary_json, status, expires_at)
            VALUES (%s, %s, %s, %s, %s::jsonb, 'PENDING', %s)
            RETURNING created_at
            """,
            (approval_id, action_type, actor_agent, target_ref, json.dumps(summary), expires_at),
        )
        created_at = cur.fetchone()[0]
    conn.commit()

    record = {
        "approval_id": approval_id,
        "action_type": action_type,
        "actor_agent": actor_agent,
        "target_ref": target_ref,
        "summary_json": summary,
        "status": "PENDING",
        "expires_at": expires_at.isoformat(),
        "created_at": created_at.isoformat(),
    }
    hitl_hub.broadcast("approval_created", record)
    return record


@router.websocket("/ws/events")
async def ui_events_websocket(ws: WebSocket):
    """Authenticated WebSocket channel for real-time HITL popups and session updates."""
    hitl_hub.bind_loop(asyncio.get_running_loop())
    sess_id = ws.cookies.get(SESSION_COOKIE_NAME)
    if session_store.get(sess_id) is None:
        await ws.close(code=4401)
        return

    await hitl_hub.connect(ws)
    try:
        await ws.send_text(json.dumps({"event": "connected", "ts": datetime.now(timezone.utc).isoformat()}))
        while True:
            # Keepalive / ignore unsolicited client messages; verify session still valid
            try:
                await asyncio.wait_for(ws.receive_text(), timeout=30.0)
            except asyncio.TimeoutError:
                if session_store.get(sess_id) is None:
                    await ws.close(code=4401)
                    break
                await ws.send_text(json.dumps({"event": "ping"}))
    except WebSocketDisconnect:
        pass
    finally:
        hitl_hub.disconnect(ws)


@router.get("/approvals")
def list_approvals(_sess=Depends(require_authenticated_session)) -> dict[str, Any]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            # Auto-expire stale pending approvals
            cur.execute(
                """
                UPDATE hitl_approvals
                SET status = 'EXPIRED'
                WHERE status = 'PENDING' AND expires_at <= NOW()
                """
            )
            cur.execute(
                """
                SELECT approval_id, action_type, actor_agent, target_ref, summary_json,
                       status, expires_at, decided_at, created_at
                FROM hitl_approvals
                ORDER BY
                    CASE WHEN status = 'PENDING' THEN 0 ELSE 1 END,
                    created_at DESC
                LIMIT 100
                """
            )
            rows = cur.fetchall()
        conn.commit()

    return {
        "approvals": [
            {
                "approval_id": str(r[0]),
                "action_type": r[1],
                "actor_agent": r[2],
                "target_ref": r[3],
                "summary_json": r[4] or {},
                "status": r[5],
                "expires_at": r[6].isoformat(),
                "decided_at": r[7].isoformat() if r[7] else None,
                "created_at": r[8].isoformat(),
            }
            for r in rows
        ]
    }


def _run_deploy_bg(job_id: str) -> None:
    try:
        from app.domains.deploy.router import run_deployment_job
        run_deployment_job(job_id, actor_type="human", actor_id="owner")
    except Exception as exc:
        logger.exception("Background deployment job %s failed", job_id)
        try:
            with get_conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE deployment_jobs SET status = 'FAILED', sanitized_log = %s, finished_at = NOW() WHERE job_id = %s AND status IN ('PENDING_HITL', 'RUNNING')",
                        (f"[ERROR] {type(exc).__name__}", job_id),
                    )
                conn.commit()
        except Exception as db_exc:
            logger.debug("Failed to mark job %s as FAILED: %s", job_id, db_exc)


@router.post("/approvals/{approval_id}/decide")
def decide_approval(
    approval_id: str,
    body: ApprovalDecision,
    background_tasks: BackgroundTasks,
    _sess=Depends(require_authenticated_csrf),
) -> dict[str, Any]:
    """Approve or deny a pending HITL request and transition any linked session/job."""
    try:
        uuid.UUID(approval_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid approval_id UUID format.") from exc

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT action_type, actor_agent, target_ref, summary_json, status, expires_at
                FROM hitl_approvals WHERE approval_id = %s
                """,
                (approval_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Approval request not found.")
            action_type, actor_agent, target_ref, summary_json, status, expires_at = row
            if status != "PENDING":
                raise HTTPException(status_code=409, detail=f"Approval already resolved ({status}).")
            if expires_at <= datetime.now(timezone.utc):
                cur.execute("UPDATE hitl_approvals SET status = 'EXPIRED' WHERE approval_id = %s", (approval_id,))
                conn.commit()
                raise HTTPException(status_code=410, detail="Approval request has expired.")

            cur.execute(
                """
                UPDATE hitl_approvals
                SET status = %s, decided_at = NOW()
                WHERE approval_id = %s
                """,
                (body.decision, approval_id),
            )

            # Activate or revoke linked SSH session if present
            linked_session_id = (summary_json or {}).get("session_id")
            if linked_session_id and action_type == "SSH_SESSION_REQUEST":
                new_sess_status = "ACTIVE" if body.decision == "APPROVED" else "REVOKED"
                cur.execute(
                    """
                    UPDATE ssh_sessions
                    SET status = %s,
                        revoked_at = CASE WHEN %s = 'REVOKED' THEN NOW() ELSE revoked_at END
                    WHERE session_id = %s AND status = 'PENDING_HITL'
                    """,
                    (new_sess_status, new_sess_status, linked_session_id),
                )

            # Reject linked deployment job if denied (approved jobs execute right after commit)
            linked_job_id = (summary_json or {}).get("job_id")
            if linked_job_id and action_type == "DEPLOY_ARTIFACT" and body.decision == "DENIED":
                cur.execute(
                    "UPDATE deployment_jobs SET status = 'REJECTED', finished_at = NOW() WHERE job_id = %s AND status = 'PENDING_HITL'",
                    (linked_job_id,),
                )
        conn.commit()

        append_audit_event(
            conn=conn,
            actor_type="human",
            actor_id="owner",
            action=f"HITL_{body.decision}",
            target_handle=target_ref,
            result="OK" if body.decision == "APPROVED" else "DENIED",
            metadata={"approval_id": approval_id, "action_type": action_type, "actor_agent": actor_agent},
        )

    deploy_queued = False
    if linked_job_id and action_type == "DEPLOY_ARTIFACT" and body.decision == "APPROVED":
        background_tasks.add_task(_run_deploy_bg, linked_job_id)
        deploy_queued = True

    hitl_hub.broadcast(
        "approval_decided",
        {"approval_id": approval_id, "decision": body.decision, "action_type": action_type},
    )
    return {"approval_id": approval_id, "status": body.decision, "deploy_queued": deploy_queued}
