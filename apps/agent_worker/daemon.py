"""Async polling, lease-heartbeat, and auto-resume worker daemon."""

import asyncio
import contextlib
import signal
import time
import uuid
from collections.abc import Callable
from typing import Any, Literal, cast

import httpx

from apps.agent_worker.connectors import Connectors
from apps.agent_worker.mcp_client import McpGatewayClient
from apps.agent_worker.state import TriageInput, TriageRunResult
from apps.agent_worker.worker import TriageAgentWorker
from apps.shared.contracts import (
    MAX_ERROR_MSG_LEN,
    MAX_WORKER_ID_LEN,
    AgentJobDTO,
    AgentJobType,
    validate_bounded_identifier,
)
from apps.shared.telemetry import get_logger

logger = get_logger(__name__)


class AgentWorkerDaemon:
    """Durable background worker polling Gateway jobs, heartbeating leases, and resuming HITL."""

    def __init__(
        self,
        worker: TriageAgentWorker,
        mcp_client: McpGatewayClient,
        *,
        worker_id: str | None = None,
        poll_interval_seconds: float = 2.0,
        lease_seconds: int = 120,
        drain_timeout_seconds: float = 30.0,
        max_idle_seconds: float | None = None,
        environment: str = "production",
        checkpoint_backend: str = "sqlite",
        connectors: Connectors | None = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            environment.strip().lower() == "production"
            and checkpoint_backend.strip().lower() == "memory"
        ):
            raise ValueError(
                "AgentWorkerDaemon cannot use CHECKPOINT_BACKEND='memory' in production; "
                "configure 'sqlite' or 'postgres'"
            )
        if poll_interval_seconds <= 0:
            raise ValueError("poll_interval_seconds must be positive")
        if lease_seconds < 10:
            raise ValueError("lease_seconds must be >= 10")
        if drain_timeout_seconds < 0:
            raise ValueError("drain_timeout_seconds must be >= 0")

        raw_worker_id = worker_id or f"wrk-{uuid.uuid4().hex[:12]}"
        self.worker_id = validate_bounded_identifier(raw_worker_id, MAX_WORKER_ID_LEN, "worker_id")
        self._worker = worker
        self._mcp_client = mcp_client
        self._connectors = connectors
        self.poll_interval_seconds = poll_interval_seconds
        self.lease_seconds = lease_seconds
        self.drain_timeout_seconds = drain_timeout_seconds
        self.max_idle_seconds = max_idle_seconds
        self._clock = monotonic_clock
        self._stop_event = asyncio.Event()

    def request_shutdown(self) -> None:
        """Signal the daemon loop to drain in-flight work and exit cleanly."""
        self._stop_event.set()

    async def _heartbeat_loop(
        self,
        job_id: str,
        lease_lost: asyncio.Event,
        exec_task: asyncio.Task[TriageRunResult],
        correlation_id: str,
    ) -> None:
        interval = max(1.0, float(self.lease_seconds) / 3.0)
        while not lease_lost.is_set():
            await asyncio.sleep(interval)
            if exec_task.done():
                return
            try:
                await self._mcp_client.heartbeat_job(
                    job_id,
                    worker_id=self.worker_id,
                    lease_seconds=self.lease_seconds,
                    correlation_id=correlation_id,
                )
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code == 409:
                    logger.warning(
                        "worker_lease_lost",
                        job_id=job_id,
                        worker_id=self.worker_id,
                    )
                    lease_lost.set()
                    exec_task.cancel()
                    return
                logger.warning(
                    "worker_heartbeat_http_error",
                    job_id=job_id,
                    worker_id=self.worker_id,
                    status_code=exc.response.status_code,
                )
            except Exception as exc:
                logger.warning(
                    "worker_heartbeat_error",
                    job_id=job_id,
                    worker_id=self.worker_id,
                    error=str(exc),
                )

    async def _execute_job(self, job: AgentJobDTO) -> TriageRunResult:
        payload = dict(job.payload_json or {})
        if job.job_type == AgentJobType.TRIAGE.value:
            triage_input = TriageInput(
                incident_id=job.incident_id,
                tenant_id=job.tenant_id,
                title=str(payload.get("title") or f"Incident {job.incident_id}"),
                description=str(payload.get("description") or ""),
                service=str(payload.get("service") or "unknown"),
                repo=payload.get("repo"),
                pr_number=payload.get("pr_number"),
                trace_id=payload.get("trace_id"),
                require_remediation_write=bool(payload.get("require_remediation_write", False)),
                max_steps=int(payload.get("max_steps", 8)),
                max_cost_microusd=int(payload.get("max_cost_microusd", 500_000)),
                correlation_id=payload.get("correlation_id"),
            )
            return await self._worker.start_triage(triage_input, thread_id=job.thread_id)

        if job.job_type == AgentJobType.RESUME.value:
            raw_decision = job.approval_decision or payload.get("decision")
            if raw_decision not in ("approved", "rejected"):
                raise ValueError(f"Resume job {job.id} missing valid approval decision")
            decision = cast(Literal["approved", "rejected"], raw_decision)
            reason = str(payload.get("reason") or "")
            return await self._worker.resume_hitl(
                thread_id=job.thread_id,
                decision=decision,
                approval_id=job.approval_id,
                reason=reason,
            )

        raise ValueError(f"Unsupported job_type: {job.job_type!r}")

    async def _report_result(
        self,
        job: AgentJobDTO,
        result: TriageRunResult,
        correlation_id: str,
    ) -> None:
        if result.status == "failed":
            await self._mcp_client.fail_job(
                job.id,
                worker_id=self.worker_id,
                error_message=(result.error_message or "Triage execution failed")[
                    :MAX_ERROR_MSG_LEN
                ],
                correlation_id=correlation_id,
            )
            return

        if result.status == "awaiting_approval":
            pending_apr_id = (
                result.pending_approval.approval_id if result.pending_approval is not None else None
            )
            if not pending_apr_id:
                await self._mcp_client.fail_job(
                    job.id,
                    worker_id=self.worker_id,
                    error_message="Triage paused awaiting_approval without pending_approval_id",
                    correlation_id=correlation_id,
                )
                return
            await self._mcp_client.complete_job(
                job.id,
                worker_id=self.worker_id,
                outcome="awaiting_approval",
                thread_id=result.thread_id,
                pending_approval_id=pending_apr_id,
                result_json=result.model_dump(mode="json"),
                correlation_id=correlation_id,
            )
            return

        await self._mcp_client.complete_job(
            job.id,
            worker_id=self.worker_id,
            outcome=result.status,
            thread_id=result.thread_id,
            result_json=result.model_dump(mode="json"),
            correlation_id=correlation_id,
        )

    async def _safe_fail_job(
        self,
        job_id: str,
        error_message: str,
        correlation_id: str,
    ) -> None:
        try:
            await self._mcp_client.fail_job(
                job_id,
                worker_id=self.worker_id,
                error_message=error_message[:MAX_ERROR_MSG_LEN],
                correlation_id=correlation_id,
            )
        except Exception as exc:
            logger.warning(
                "worker_fail_report_error",
                job_id=job_id,
                worker_id=self.worker_id,
                error=str(exc),
            )

    async def run_once(self) -> bool:
        """Claim and process a single job if available; return True if a job was processed."""
        job = await self._mcp_client.claim_job(
            worker_id=self.worker_id,
            lease_seconds=self.lease_seconds,
        )
        if job is None:
            return False

        correlation_id = str(
            (job.payload_json or {}).get("correlation_id") or f"cid_{uuid.uuid4().hex[:12]}"
        )
        logger.info(
            "worker_job_claimed",
            job_id=job.id,
            job_type=job.job_type,
            incident_id=job.incident_id,
            thread_id=job.thread_id,
            worker_id=self.worker_id,
            attempts=job.attempts,
        )

        lease_lost = asyncio.Event()
        exec_task = asyncio.create_task(self._execute_job(job))
        hb_task = asyncio.create_task(
            self._heartbeat_loop(job.id, lease_lost, exec_task, correlation_id)
        )

        try:
            result = await exec_task
        except asyncio.CancelledError:
            if lease_lost.is_set():
                return True
            raise
        except Exception as exc:
            logger.error(
                "worker_job_failed",
                job_id=job.id,
                worker_id=self.worker_id,
                error=str(exc),
            )
            await self._safe_fail_job(job.id, str(exc) or exc.__class__.__name__, correlation_id)
            return True
        finally:
            hb_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await hb_task

        if lease_lost.is_set():
            return True

        try:
            await self._report_result(job, result, correlation_id)
        except Exception as exc:
            logger.error(
                "worker_report_result_failed",
                job_id=job.id,
                worker_id=self.worker_id,
                error=str(exc),
            )
            await self._safe_fail_job(job.id, str(exc) or exc.__class__.__name__, correlation_id)
        return True

    async def _cycle(self) -> bool:
        """Bring in new incidents, process one job, and send any messages it caused."""
        if self._connectors is None:
            return await self.run_once()
        await self._connectors.import_incidents()
        did_work = await self.run_once()
        await self._connectors.send_messages(now=did_work)
        return did_work

    async def run_forever(self) -> None:
        """Continuously poll for jobs until shutdown is requested or max_idle_seconds elapses."""
        loop = asyncio.get_running_loop()
        installed_loop_signals: list[signal.Signals] = []
        previous_handlers: dict[signal.Signals, Any] = {}

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self.request_shutdown)
                installed_loop_signals.append(sig)
            except (NotImplementedError, RuntimeError):
                try:
                    previous_handlers[sig] = signal.getsignal(sig)
                    signal.signal(sig, lambda _s, _f: self.request_shutdown())
                except (ValueError, OSError):
                    pass

        last_active = self._clock()
        try:
            while not self._stop_event.is_set():
                job_task = asyncio.create_task(self._cycle())
                stop_task = asyncio.create_task(self._stop_event.wait())
                done, _pending = await asyncio.wait(
                    {job_task, stop_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )

                if job_task in done:
                    stop_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await stop_task
                    try:
                        did_work = job_task.result()
                    except Exception as exc:
                        logger.error(
                            "worker_poll_error",
                            worker_id=self.worker_id,
                            error=str(exc),
                        )
                        did_work = False

                    if did_work:
                        last_active = self._clock()
                        continue

                    if self.max_idle_seconds is not None:
                        elapsed = self._clock() - last_active
                        if elapsed >= self.max_idle_seconds:
                            logger.info(
                                "worker_max_idle_reached",
                                worker_id=self.worker_id,
                                idle_seconds=elapsed,
                            )
                            break

                    wait_timeout = self.poll_interval_seconds
                    if self.max_idle_seconds is not None:
                        remaining = max(0.0, self.max_idle_seconds - (self._clock() - last_active))
                        wait_timeout = min(wait_timeout, remaining)
                    if wait_timeout > 0:
                        with contextlib.suppress(TimeoutError):
                            await asyncio.wait_for(self._stop_event.wait(), timeout=wait_timeout)
                else:
                    # Shutdown requested while run_once() is executing; drain up to timeout.
                    if not job_task.done():
                        try:
                            await asyncio.wait_for(job_task, timeout=self.drain_timeout_seconds)
                        except TimeoutError:
                            logger.warning(
                                "worker_drain_timeout",
                                worker_id=self.worker_id,
                                drain_timeout_seconds=self.drain_timeout_seconds,
                            )
                            job_task.cancel()
                            with contextlib.suppress(asyncio.CancelledError):
                                await job_task
                    break
        finally:
            for sig in installed_loop_signals:
                with contextlib.suppress(NotImplementedError, RuntimeError):
                    loop.remove_signal_handler(sig)
            for sig, handler in previous_handlers.items():
                with contextlib.suppress(ValueError, OSError):
                    signal.signal(sig, handler)
