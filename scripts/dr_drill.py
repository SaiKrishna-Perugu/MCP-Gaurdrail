"""Disaster-recovery backup export, verified restore, audit-chain check, and rollback check."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import json
import os
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import sqlalchemy as sa

from apps.shared.db.engine import create_async_db_engine, create_session_factory
from apps.shared.db.models import AuditChainHead, AuditEvent, Base
from apps.shared.db.repositories import AuditRepo
from apps.shared.db.types import EmbeddingVector, UTCDateTime

_ALEMBIC_VERSION_TABLE = sa.Table(
    "alembic_version",
    sa.MetaData(),
    sa.Column("version_num", sa.String(length=32), primary_key=True),
)
_BATCH_SIZE = 500
_STATIC_RUNBOOK_TSV_SQL = sa.text(
    "UPDATE runbook_chunks "
    "SET content_tsv = to_tsvector('english', coalesce(title, '') || ' ' || content)"
)


def _utc_iso(value: datetime) -> str:
    utc_dt = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return utc_dt.isoformat()


def _parse_utc_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _compute_tables_checksum(tables_payload: dict[str, list[dict[str, Any]]]) -> str:
    canonical_bytes = json.dumps(
        tables_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def _exportable_columns(table: sa.Table) -> list[sa.Column[Any]]:
    return [
        col
        for col in table.columns
        if not (table.name == "runbook_chunks" and col.name == "content_tsv")
    ]


def _serialize_cell(col: sa.Column[Any], value: Any) -> Any:
    if value is None:
        return None
    if isinstance(col.type, UTCDateTime) or isinstance(value, datetime):
        if isinstance(value, datetime):
            return _utc_iso(value)
        return _utc_iso(_parse_utc_iso(str(value)))
    if isinstance(col.type, EmbeddingVector):
        if hasattr(value, "tolist"):
            return [float(x) for x in value.tolist()]
        return [float(x) for x in value]
    return value


def _deserialize_row(table: sa.Table, raw_row: dict[str, Any]) -> dict[str, Any]:
    row_out: dict[str, Any] = {}
    for col in _exportable_columns(table):
        if col.name not in raw_row:
            continue
        val = raw_row[col.name]
        if val is not None:
            if isinstance(col.type, UTCDateTime):
                if isinstance(val, datetime):
                    val = val.replace(tzinfo=UTC) if val.tzinfo is None else val.astimezone(UTC)
                else:
                    val = _parse_utc_iso(str(val))
            elif isinstance(col.type, EmbeddingVector):
                val = [float(x) for x in val]
        row_out[col.name] = val
    return row_out


async def _read_alembic_version(conn: Any) -> str | None:
    has_table = await conn.run_sync(
        lambda sync_conn: sa.inspect(sync_conn).has_table("alembic_version")
    )
    if not has_table:
        return None
    rows = (await conn.execute(sa.select(_ALEMBIC_VERSION_TABLE.c.version_num))).all()
    if not rows:
        return None
    if len(rows) == 1:
        return str(rows[0][0])
    return ",".join(str(row[0]) for row in rows)


async def export_backup(
    database_url: str,
    output_path: Path,
    *,
    tenant_id: str | None = None,
) -> dict[str, Any]:
    """Export all ORM tables in FK-safe order to a checksummed JSON backup file."""
    engine = create_async_db_engine(database_url)
    tables_payload: dict[str, list[dict[str, Any]]] = {}
    row_counts: dict[str, int] = {}
    alembic_version: str | None = None

    try:
        async with engine.connect() as conn:
            alembic_version = await _read_alembic_version(conn)
            for table in Base.metadata.sorted_tables:
                cols = _exportable_columns(table)
                stmt = sa.select(*cols)
                if tenant_id is not None and "tenant_id" in table.c:
                    stmt = stmt.where(table.c.tenant_id == tenant_id)
                pk_cols = list(table.primary_key.columns)
                if pk_cols:
                    stmt = stmt.order_by(*pk_cols)
                mappings = (await conn.execute(stmt)).mappings().all()
                serialized_rows = [
                    {col.name: _serialize_cell(col, row[col.name]) for col in cols}
                    for row in mappings
                ]
                tables_payload[table.name] = serialized_rows
                row_counts[table.name] = len(serialized_rows)
    finally:
        await engine.dispose()

    checksum_sha256 = _compute_tables_checksum(tables_payload)
    exported_at = _utc_iso(datetime.now(UTC))
    backup_doc: dict[str, Any] = {
        "format_version": 1,
        "exported_at": exported_at,
        "tenant_id": tenant_id,
        "alembic_version": alembic_version,
        "checksum_sha256": checksum_sha256,
        "row_counts": row_counts,
        "tables": tables_payload,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(backup_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return {
        "format_version": 1,
        "exported_at": exported_at,
        "tenant_id": tenant_id,
        "alembic_version": alembic_version,
        "checksum_sha256": checksum_sha256,
        "row_counts": row_counts,
        "output_path": str(output_path),
    }


async def restore_backup(
    database_url: str,
    input_path: Path,
    *,
    dry_run: bool = False,
    allow_non_empty: bool = False,
) -> dict[str, Any]:
    """Verify backup checksum and restore all tables into a target database."""
    raw_doc = json.loads(input_path.read_text(encoding="utf-8"))
    if not isinstance(raw_doc, dict):
        raise ValueError("Backup checksum mismatch")

    tables_raw = raw_doc.get("tables")
    expected_checksum = raw_doc.get("checksum_sha256")
    if not isinstance(tables_raw, dict) or not isinstance(expected_checksum, str):
        raise ValueError("Backup checksum mismatch")

    actual_checksum = _compute_tables_checksum(tables_raw)
    if not hmac.compare_digest(expected_checksum, actual_checksum):
        raise ValueError("Backup checksum mismatch")

    parsed_tables: dict[str, list[dict[str, Any]]] = {}
    row_counts: dict[str, int] = {}
    for table in Base.metadata.sorted_tables:
        raw_rows = tables_raw.get(table.name, [])
        if not isinstance(raw_rows, list):
            raise ValueError(f"Invalid table payload for {table.name}")
        deserialized = [_deserialize_row(table, item) for item in raw_rows]
        parsed_tables[table.name] = deserialized
        row_counts[table.name] = len(deserialized)

    engine = create_async_db_engine(database_url)
    try:
        async with engine.begin() as conn:
            existing_counts: dict[str, int] = {}
            for table in Base.metadata.sorted_tables:
                cnt = int(await conn.scalar(sa.select(sa.func.count()).select_from(table)) or 0)
                existing_counts[table.name] = cnt

            non_empty = [name for name, cnt in existing_counts.items() if cnt > 0]
            if non_empty and not allow_non_empty:
                raise RuntimeError(
                    "Target database is not empty ("
                    + ", ".join(non_empty)
                    + "); pass allow_non_empty=True to override"
                )

            if dry_run:
                return {
                    "dry_run": True,
                    "restored": False,
                    "checksum_sha256": actual_checksum,
                    "alembic_version": raw_doc.get("alembic_version"),
                    "row_counts": row_counts,
                    "existing_counts": existing_counts,
                }

            for table in Base.metadata.sorted_tables:
                rows = parsed_tables.get(table.name, [])
                if not rows:
                    continue
                for idx in range(0, len(rows), _BATCH_SIZE):
                    batch = rows[idx : idx + _BATCH_SIZE]
                    await conn.execute(sa.insert(table), batch)

            if conn.dialect.name == "postgresql" and parsed_tables.get("runbook_chunks"):
                await conn.execute(_STATIC_RUNBOOK_TSV_SQL)
    finally:
        await engine.dispose()

    return {
        "dry_run": False,
        "restored": True,
        "checksum_sha256": actual_checksum,
        "alembic_version": raw_doc.get("alembic_version"),
        "row_counts": row_counts,
    }


async def verify_all_audit_chains(
    database_url: str,
    *,
    tenant_id: str | None = None,
) -> dict[str, Any]:
    """Verify cryptographic audit hash chains for one or all discovered tenants."""
    engine = create_async_db_engine(database_url)
    session_factory = create_session_factory(engine)
    tenants_result: dict[str, dict[str, Any]] = {}
    all_ok = True

    try:
        async with session_factory() as session:
            if tenant_id is not None:
                tenant_ids = [tenant_id]
            else:
                union_stmt = sa.union(
                    sa.select(AuditChainHead.tenant_id),
                    sa.select(AuditEvent.tenant_id),
                )
                rows = (await session.execute(union_stmt)).all()
                tenant_ids = sorted({str(row[0]) for row in rows})

            repo = AuditRepo(session)
            for tid in tenant_ids:
                ok, count, bad_seq = await repo.verify_chain(tid)
                if not ok:
                    all_ok = False
                tenants_result[tid] = {
                    "ok": ok,
                    "count": count,
                    "error": None if ok else f"Audit chain verification failed at seq {bad_seq}",
                }
    finally:
        await engine.dispose()

    return {
        "verified": all_ok,
        "tenants": tenants_result,
    }


async def check_rollback_readiness(database_url: str) -> dict[str, Any]:
    """Inspect Alembic revision and expected ORM tables without mutating the database."""
    engine = create_async_db_engine(database_url)
    try:
        async with engine.connect() as conn:
            current_revision = await _read_alembic_version(conn)
            existing_tables = sorted(
                await conn.run_sync(lambda sc: sa.inspect(sc).get_table_names())
            )
    finally:
        await engine.dispose()

    expected_tables = [table.name for table in Base.metadata.sorted_tables]
    existing_set = set(existing_tables)
    missing_tables = [name for name in expected_tables if name not in existing_set]
    return {
        "current_revision": current_revision,
        "expected_tables": expected_tables,
        "missing_tables": missing_tables,
        "existing_tables": existing_tables,
        "ready_for_rollback_drill": current_revision is not None and not missing_tables,
    }


def _resolve_db_url(cli_value: str | None) -> str:
    resolved = cli_value or os.environ.get("DATABASE_URL")
    if not resolved:
        raise ValueError("Provide --database-url or set DATABASE_URL in the environment")
    return resolved


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for DR backup export, verified restore, audit check, and rollback check."""
    parser = argparse.ArgumentParser(
        description="Disaster-recovery export, verified restore, audit verify, and rollback check."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    export_p = subparsers.add_parser("export", help="Export database tables to checksummed JSON.")
    export_p.add_argument("--database-url", default=None)
    export_p.add_argument("--output", required=True, type=Path)
    export_p.add_argument("--tenant-id", default=None)

    restore_p = subparsers.add_parser("restore", help="Verify checksum and restore JSON backup.")
    restore_p.add_argument("--database-url", default=None)
    restore_p.add_argument("--input", required=True, type=Path)
    restore_p.add_argument("--dry-run", action="store_true")
    restore_p.add_argument("--allow-non-empty", action="store_true")

    verify_p = subparsers.add_parser("verify-audit", help="Verify audit hash chains.")
    verify_p.add_argument("--database-url", default=None)
    verify_p.add_argument("--tenant-id", default=None)

    rollback_p = subparsers.add_parser(
        "rollback-check",
        help="Read-only check of alembic_version and expected tables + rollback instructions.",
    )
    rollback_p.add_argument("--database-url", default=None)

    args = parser.parse_args(list(argv) if argv is not None else None)
    db_url = _resolve_db_url(args.database_url)

    if args.command == "export":
        summary = asyncio.run(export_backup(db_url, args.output, tenant_id=args.tenant_id))
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0

    if args.command == "restore":
        summary = asyncio.run(
            restore_backup(
                db_url,
                args.input,
                dry_run=args.dry_run,
                allow_non_empty=args.allow_non_empty,
            )
        )
        print(json.dumps(summary, indent=2, sort_keys=True))
        return 0

    if args.command == "verify-audit":
        result = asyncio.run(verify_all_audit_chains(db_url, tenant_id=args.tenant_id))
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["verified"] else 1

    if args.command == "rollback-check":
        info = asyncio.run(check_rollback_readiness(db_url))
        print(json.dumps(info, indent=2, sort_keys=True))
        print("\nSafe Alembic & Application Rollback Procedure:")
        print(
            "  1. Export pre-rollback backup: "
            "uv run python scripts/dr_drill.py export --output backup.json"
        )
        print("  2. Roll back traffic to prior Cloud Run revision or ECS task definition.")
        print("  3. Downgrade one Alembic step (staging/drill): uv run alembic downgrade -1")
        print("  4. Verify audit chain integrity: uv run python scripts/dr_drill.py verify-audit")
        print("  5. Re-apply head after drill: uv run alembic upgrade head")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
