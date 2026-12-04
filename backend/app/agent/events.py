"""WebSocket event hub for live streaming AI upgrade job events and terminal output."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from fastapi import WebSocket
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import run_with_sqlite_retry
from app.models.models import UpgradeEvent


class JobEventHub:
    """Broadcasts persisted UpgradeEvents and ephemeral terminal chunks to WebSocket subscribers."""

    def __init__(self) -> None:
        self._subscribers: dict[str, set[WebSocket]] = defaultdict(set)
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._write_lock = asyncio.Lock()

    async def subscribe(self, job_id: str, ws: WebSocket) -> None:
        self._subscribers[job_id].add(ws)

    def unsubscribe(self, job_id: str, ws: WebSocket) -> None:
        self._subscribers[job_id].discard(ws)
        if not self._subscribers[job_id]:
            self._subscribers.pop(job_id, None)

    async def broadcast_raw(self, job_id: str, message: dict[str, Any]) -> None:
        sockets = list(self._subscribers.get(job_id, set()))
        if not sockets:
            return
        dead: list[WebSocket] = []
        for ws in sockets:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.unsubscribe(job_id, ws)

    async def emit_event(
        self,
        db: AsyncSession,
        job_id: str,
        event_type: str,
        payload: dict[str, Any],
    ) -> UpgradeEvent:
        async with self._locks[job_id]:
            async with self._write_lock:
                async def _persist() -> UpgradeEvent:
                    res = await db.execute(
                        select(func.coalesce(func.max(UpgradeEvent.seq), 0)).where(UpgradeEvent.job_id == job_id)
                    )
                    next_seq = int(res.scalar_one()) + 1
                    ev_row = UpgradeEvent(
                        job_id=job_id,
                        seq=next_seq,
                        event_type=event_type,
                        payload_json=payload,
                        created_at=datetime.now(timezone.utc),
                    )
                    db.add(ev_row)
                    await db.commit()
                    await db.refresh(ev_row)
                    return ev_row

                ev = await run_with_sqlite_retry(db, _persist)

        await self.broadcast_raw(
            job_id,
            {
                "kind": "event",
                "event": {
                    "id": ev.id,
                    "job_id": ev.job_id,
                    "seq": ev.seq,
                    "event_type": ev.event_type,
                    "payload_json": ev.payload_json,
                    "created_at": ev.created_at.isoformat(),
                },
            },
        )
        return ev

    async def emit_stream_chunk(self, job_id: str, call_id: str, stream: str, chunk: str) -> None:
        await self.broadcast_raw(
            job_id,
            {
                "kind": "stream_chunk",
                "job_id": job_id,
                "call_id": call_id,
                "stream": stream,
                "chunk": chunk,
            },
        )


job_event_hub = JobEventHub()
