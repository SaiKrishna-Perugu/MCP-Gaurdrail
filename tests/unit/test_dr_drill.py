"""Unit tests for scripts/dr_drill.py on temporary SQLite databases."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa

from apps.shared.contracts import AgentJobStatus, AgentJobType, ApprovalStatus
from apps.shared.db.engine import create_async_db_engine, create_session_factory, init_db_schema
from apps.shared.db.models import (
    AgentJob,
    Approval,
    BudgetUsage,
    DailyBudgetUsage,
    IdempotencyLedger,
    Incident,
    RevokedToken,
)
from apps.shared.db.repositories import AuditRepo, IncidentRepo, RunbookRepo
from scripts.dr_drill import (
    check_rollback_readiness,
    export_backup,
    main,
    restore_backup,
    verify_all_audit_chains,
)


async def _seed_sqlite_db(db_url: str) -> str:
    engine = create_async_db_engine(db_url)
    await init_db_schema(engine)
    session_factory = create_session_factory(engine)
    now = datetime(2026, 12, 23, 14, 15, 16, 123456, tzinfo=UTC)

    async with session_factory() as session:
        inc = await IncidentRepo(session).create(
            tenant_id="tenant-a",
            service="payments-api",
            severity="sev1",
            title="DR drill unit test incident",
            description="Testing export and restore fidelity",
            created_by="intake-1",
        )
        session.add(
            Approval(
                id="apr_dr_1",
                tenant_id="tenant-a",
                incident_id=inc.id,
                requested_by="agent-1",
                tool_name="github__post_pr_comment",
                tool_schema_hash="a" * 64,
                args_hash="b" * 64,
                args_redacted={"repo": "acme/payments-api", "pr_number": 7},
                risk_level="medium",
                status=ApprovalStatus.APPROVED.value,
                approved_by="approver-1",
                expires_at=now + timedelta(minutes=15),
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            IdempotencyLedger(
                id="idem_dr_1",
                tenant_id="tenant-a",
                idempotency_key="key-dr-1",
                actor_sub="agent-1",
                tool_name="github__post_pr_comment",
                args_hash="b" * 64,
                status="completed",
                response_payload={"ok": True},
                expires_at=now + timedelta(hours=1),
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            BudgetUsage(
                id="bdg_dr_1",
                tenant_id="tenant-a",
                incident_id=inc.id,
                tool_calls_count=2,
                llm_input_tokens=100,
                llm_output_tokens=50,
                cost_microusd=500,
                updated_at=now,
            )
        )
        session.add(
            DailyBudgetUsage(
                id="dbdg_dr_1",
                tenant_id="tenant-a",
                scope_type="tenant",
                scope_id="tenant-a",
                usage_date="2026-12-23",
                tool_calls_count=2,
                llm_input_tokens=100,
                llm_output_tokens=50,
                cost_microusd=500,
                updated_at=now,
            )
        )
        session.add(
            AgentJob(
                id="job_dr_1",
                tenant_id="tenant-a",
                incident_id=inc.id,
                job_type=AgentJobType.TRIAGE.value,
                status=AgentJobStatus.PENDING.value,
                thread_id="thread-dr-1",
                approval_id="apr_dr_1",
                payload_json={"incident_id": inc.id},
                attempts=0,
                max_attempts=3,
                available_at=now,
                created_at=now,
                updated_at=now,
            )
        )
        session.add(
            RevokedToken(
                jti="jti-dr-1",
                tenant_id="tenant-a",
                revoked_by="admin-1",
                reason="dr test",
                expires_at=now + timedelta(hours=1),
                revoked_at=now,
            )
        )

        audit_repo = AuditRepo(session)
        await audit_repo.append_event(
            tenant_id="tenant-a",
            event_type="tool_call",
            actor_sub="agent-1",
            correlation_id="corr-dr-1",
            decision="allowed",
            payload={"step": 1},
            now=now,
        )
        await audit_repo.append_event(
            tenant_id="tenant-a",
            event_type="tool_call",
            actor_sub="agent-1",
            correlation_id="corr-dr-2",
            decision="allowed",
            payload={"step": 2},
            now=now + timedelta(microseconds=456789),
        )

        await RunbookRepo(session).upsert_chunks(
            "tenant-a",
            [
                {
                    "doc_id": "rb-payments-timeout",
                    "chunk_index": 0,
                    "service": "payments-api",
                    "title": "Payments DB Pool Exhaustion",
                    "content": "Increase pool_size and check idle connection reaper.",
                }
            ],
            now=now,
        )
        await session.commit()
        incident_id = inc.id

    await engine.dispose()
    return incident_id


async def test_dr_drill_export_tamper_dry_run_restore_and_verify(tmp_path: Path) -> None:
    src_db = tmp_path / "source.db"
    dst_db = tmp_path / "target.db"
    src_url = f"sqlite+aiosqlite:///{src_db.as_posix()}"
    dst_url = f"sqlite+aiosqlite:///{dst_db.as_posix()}"

    incident_id = await _seed_sqlite_db(src_url)
    backup_path = tmp_path / "backup.json"

    export_summary = await export_backup(src_url, backup_path)
    assert backup_path.exists()
    assert export_summary["row_counts"]["incidents"] == 1
    assert export_summary["row_counts"]["audit_events"] == 2
    assert export_summary["row_counts"]["runbook_chunks"] == 1

    # Prepare clean empty target schema
    dst_engine = create_async_db_engine(dst_url)
    await init_db_schema(dst_engine)
    await dst_engine.dispose()

    # 1. Tamper rejection BEFORE touching DB
    tampered_path = tmp_path / "tampered.json"
    tampered_doc = json.loads(backup_path.read_text(encoding="utf-8"))
    tampered_doc["tables"]["incidents"][0]["title"] = "Tampered title"
    tampered_path.write_text(json.dumps(tampered_doc), encoding="utf-8")

    with pytest.raises(ValueError, match="Backup checksum mismatch"):
        await restore_backup(dst_url, tampered_path)

    # 2. Dry-run validates without writing
    dry_summary = await restore_backup(dst_url, backup_path, dry_run=True)
    assert dry_summary["dry_run"] is True
    assert dry_summary["restored"] is False

    check_engine = create_async_db_engine(dst_url)
    async with check_engine.connect() as conn:
        inc_count = await conn.scalar(sa.select(sa.func.count()).select_from(Incident))
        assert inc_count == 0
    await check_engine.dispose()

    # 3. Actual restore succeeds
    restore_summary = await restore_backup(dst_url, backup_path)
    assert restore_summary["restored"] is True
    assert restore_summary["row_counts"]["incidents"] == 1
    assert restore_summary["row_counts"]["audit_events"] == 2

    # 4. Non-empty target refusal unless allow_non_empty=True
    with pytest.raises(RuntimeError, match="not empty"):
        await restore_backup(dst_url, backup_path)

    # 5. Audit chain verification passes on restored DB (microseconds preserved)
    verify_res = await verify_all_audit_chains(dst_url)
    assert verify_res == {
        "verified": True,
        "tenants": {
            "tenant-a": {"ok": True, "count": 2, "error": None},
        },
    }

    # 6. Verify runbook search and incident persistence on restored DB
    verify_engine = create_async_db_engine(dst_url)
    verify_sf = create_session_factory(verify_engine)
    async with verify_sf() as session:
        restored_inc = await IncidentRepo(session).get(incident_id, "tenant-a")
        assert restored_inc is not None
        assert restored_inc.title == "DR drill unit test incident"
        hits = await RunbookRepo(session).hybrid_search(
            "tenant-a",
            "pool exhaustion",
            service="payments-api",
        )
        assert len(hits) == 1
        assert hits[0].chunk.doc_id == "rb-payments-timeout"
    await verify_engine.dispose()

    # 7. Read-only rollback-check returns expected tables
    rb_info = await check_rollback_readiness(dst_url)
    assert rb_info["missing_tables"] == []
    assert "audit_events" in rb_info["expected_tables"]


def test_dr_drill_cli_never_leaks_database_url(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_file = tmp_path / "cli_secret_marker_db.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    import asyncio

    asyncio.run(_seed_sqlite_db(db_url))

    out_path = tmp_path / "cli_backup.json"
    assert main(["export", "--database-url", db_url, "--output", str(out_path)]) == 0
    assert main(["verify-audit", "--database-url", db_url]) == 0
    assert main(["rollback-check", "--database-url", db_url]) == 0

    captured = capsys.readouterr()
    assert "sqlite+aiosqlite://" not in captured.out
    assert "sqlite+aiosqlite://" not in captured.err
