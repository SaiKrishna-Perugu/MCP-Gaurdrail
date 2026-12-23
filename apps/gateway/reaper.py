"""Active background reaper for stuck leases, expired approvals, and revoked tokens."""

import argparse
import asyncio
import json
from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime

import sqlalchemy as sa
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from apps.gateway.audit_anchor import AuditAnchorService, build_audit_anchor_service
from apps.gateway.metrics import GatewayMetrics
from apps.shared.config import get_settings
from apps.shared.db.engine import create_async_db_engine, create_session_factory
from apps.shared.db.models import AuditChainHead
from apps.shared.db.repositories import (
    AgentJobRepo,
    ApprovalRepo,
    IdempotencyRepo,
    TokenRevocationRepo,
)
from apps.shared.telemetry import get_logger

logger = get_logger(__name__)


class BackgroundReaper:
    """Periodically recovers stuck idempotency/job leases and expires stale records."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        metrics: GatewayMetrics | None = None,
        interval_seconds: float = 30.0,
        job_retry_base_backoff_seconds: int = 5,
        tenant_id: str | None = None,
        anchor_service: AuditAnchorService | None = None,
        audit_prune_enabled: bool = False,
        audit_retention_days: int = 365,
        utc_clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be > 0")
        self._session_factory = session_factory
        self._metrics = metrics
        self._interval_seconds = interval_seconds
        self._job_retry_base_backoff_seconds = job_retry_base_backoff_seconds
        self._tenant_id = tenant_id
        self._anchor_service = anchor_service
        self._audit_prune_enabled = audit_prune_enabled
        self._audit_retention_days = audit_retention_days
        self._utc_clock = utc_clock
        self._stop_event: asyncio.Event | None = None
        self._task: asyncio.Task[None] | None = None

    async def run_once(self) -> dict[str, int]:
        """Run all four reaper sweeps in independent short transactions."""
        now = self._utc_clock()
        counts: dict[str, int] = {
            "idempotency": 0,
            "approval": 0,
            "job_retry": 0,
            "job_dead_letter": 0,
            "revoked_token": 0,
        }

        try:
            async with self._session_factory() as session:
                counts["idempotency"] = await IdempotencyRepo(session).reap_stale_in_progress(
                    now=now,
                    tenant_id=self._tenant_id,
                )
                await session.commit()
        except Exception as exc:
            logger.warning("reaper_sweep_failed", sweep="idempotency", error=str(exc))

        try:
            async with self._session_factory() as session:
                counts["approval"] = await ApprovalRepo(session).expire_stale_approvals(
                    now=now,
                    tenant_id=self._tenant_id,
                )
                await session.commit()
        except Exception as exc:
            logger.warning("reaper_sweep_failed", sweep="approval", error=str(exc))

        try:
            async with self._session_factory() as session:
                retried, dead_letter = await AgentJobRepo(session).reap_stale_running_jobs(
                    now=now,
                    tenant_id=self._tenant_id,
                    base_backoff_seconds=self._job_retry_base_backoff_seconds,
                )
                await session.commit()
            counts["job_retry"] = retried
            counts["job_dead_letter"] = dead_letter
        except Exception as exc:
            logger.warning("reaper_sweep_failed", sweep="agent_job", error=str(exc))

        try:
            async with self._session_factory() as session:
                counts["revoked_token"] = await TokenRevocationRepo(session).purge_expired(
                    now=now,
                    tenant_id=self._tenant_id,
                )
                await session.commit()
        except Exception as exc:
            logger.warning("reaper_sweep_failed", sweep="revoked_token", error=str(exc))

        if self._anchor_service is not None:
            anchored_count = 0
            pruned_count = 0
            try:
                if self._tenant_id is not None:
                    tenant_ids = [self._tenant_id]
                else:
                    async with self._session_factory() as session:
                        rows = (
                            (await session.execute(sa.select(AuditChainHead.tenant_id)))
                            .scalars()
                            .all()
                        )
                        tenant_ids = sorted({str(tid) for tid in rows})

                for tid in tenant_ids:
                    anchor = await self._anchor_service.anchor_tenant(tid)
                    if anchor is not None:
                        anchored_count += 1
                    if self._audit_prune_enabled:
                        pruned_count += await self._anchor_service.prune_expired_anchored(
                            tid,
                            self._audit_retention_days,
                            now=now,
                        )
            except Exception as exc:
                logger.warning("reaper_sweep_failed", sweep="audit_anchor", error=str(exc))
            counts["audit_anchored"] = anchored_count
            if self._audit_prune_enabled:
                counts["audit_pruned"] = pruned_count

        if self._metrics is not None:
            for kind, value in counts.items():
                if value > 0:
                    self._metrics.reaper_recovered_total.labels(kind=kind).inc(value)

        if sum(counts.values()) > 0:
            logger.info("reaper_sweep_recovered", **counts)

        return counts

    async def _run_loop(self) -> None:
        stop_event = self._stop_event
        if stop_event is None:
            return
        while not stop_event.is_set():
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=self._interval_seconds)
                break
            except TimeoutError:
                pass
            if stop_event.is_set():
                break
            await self.run_once()

    def start(self) -> None:
        """Start the background reaper loop task if not already running."""
        if self._task is not None and not self._task.done():
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._run_loop(), name="mcp-guardrail-reaper")

    async def stop(self) -> None:
        """Signal the background reaper loop to stop and wait for clean termination."""
        if self._stop_event is not None:
            self._stop_event.set()
        task = self._task
        self._task = None
        if task is not None:
            with suppress(asyncio.CancelledError):
                await task


async def _run_cli(args: argparse.Namespace) -> None:
    settings = get_settings()
    engine = create_async_db_engine(settings.DATABASE_URL)
    session_factory = create_session_factory(engine)
    try:
        anchor_service = build_audit_anchor_service(settings, session_factory)
        reaper = BackgroundReaper(
            session_factory,
            interval_seconds=settings.REAPER_INTERVAL_SECONDS,
            job_retry_base_backoff_seconds=settings.JOB_RETRY_BASE_BACKOFF_SECONDS,
            tenant_id=args.tenant_id,
            anchor_service=anchor_service,
            audit_prune_enabled=settings.AUDIT_PRUNE_ENABLED,
            audit_retention_days=settings.AUDIT_RETENTION_DAYS,
        )
        if args.once:
            counts = await reaper.run_once()
            print(json.dumps(counts))
            return

        reaper.start()
        try:
            while True:
                await asyncio.sleep(3600)
        except (asyncio.CancelledError, KeyboardInterrupt):
            pass
        finally:
            await reaper.stop()
    finally:
        await engine.dispose()


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for one-shot or continuous reaper execution."""
    parser = argparse.ArgumentParser(description="MCP Guardrail background reaper")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single sweep across all recovery targets and exit.",
    )
    parser.add_argument(
        "--tenant-id",
        default=None,
        help="Optional tenant ID to scope reaper sweeps.",
    )
    args = parser.parse_args(argv)
    try:
        asyncio.run(_run_cli(args))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
