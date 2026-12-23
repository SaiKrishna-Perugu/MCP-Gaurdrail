"""Unit tests for WORM audit anchoring, sinks, verification, pruning, and RBAC routes."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import sqlalchemy as sa

from apps.gateway.app import create_gateway_app
from apps.gateway.audit_anchor import (
    AuditAnchorService,
    GcsWormAnchorSink,
    LocalWormFileAnchorSink,
    S3WormAnchorSink,
    build_audit_anchor_sink,
)
from apps.gateway.audit_anchor import main as anchor_cli_main
from apps.gateway.metrics import GatewayMetrics
from apps.shared.canonical import canonical_json_bytes
from apps.shared.config import GatewaySettings, get_settings
from apps.shared.db.engine import create_async_db_engine, create_session_factory, init_db_schema
from apps.shared.db.models import AuditAnchor, AuditEvent
from apps.shared.db.repositories import GENESIS_HASH, AuditAnchorRepo, AuditRepo
from tests.conftest import TEST_JWT_SECRET, build_gateway_test_env


async def test_local_worm_sink_atomic_create_only_and_path_traversal(tmp_path: Path) -> None:
    sink = LocalWormFileAnchorSink(tmp_path, prefix="anchors")
    payload = canonical_json_bytes({"tenant_id": "t1", "first_seq": 1, "last_seq": 2})

    uri = await sink.write_anchor(
        tenant_id="t1",
        first_seq=1,
        last_seq=2,
        anchor_hash="a" * 64,
        payload=payload,
    )
    assert uri.startswith("file:")
    assert await sink.read_anchor(uri) == payload

    # Atomic create-only: second write for identical key/hash MUST raise FileExistsError
    with pytest.raises(FileExistsError):
        await sink.write_anchor(
            tenant_id="t1",
            first_seq=1,
            last_seq=2,
            anchor_hash="a" * 64,
            payload=payload,
        )

    # Path traversal in tenant_id or read_anchor URI MUST be rejected
    for bad_tenant in ("../escape", "..", "a/b", "a\\b", "t1\x00x"):
        with pytest.raises(ValueError):
            await sink.write_anchor(
                tenant_id=bad_tenant,
                first_seq=1,
                last_seq=2,
                anchor_hash="b" * 64,
                payload=payload,
            )

    outside = tmp_path.parent / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="escapes local WORM root"):
        await sink.read_anchor(outside.as_uri())


async def test_gcs_worm_sink_if_generation_match_and_412() -> None:
    captured: list[httpx.Request] = []
    stored: dict[str, bytes] = {}

    def _handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        if request.method == "POST":
            assert request.url.path == "/upload/storage/v1/b/my-worm-bucket/o"
            assert request.url.params["uploadType"] == "media"
            assert request.url.params["ifGenerationMatch"] == "0"
            assert request.headers["authorization"] == "Bearer gcs-test-token"
            obj_name = request.url.params["name"]
            if obj_name in stored:
                return httpx.Response(412, json={"error": {"code": 412}})
            stored[obj_name] = request.content
            return httpx.Response(200, json={"name": obj_name})
        if request.method == "GET":
            assert request.url.params.get("alt") == "media"
            assert request.headers["authorization"] == "Bearer gcs-test-token"
            key = next(iter(stored))
            return httpx.Response(200, content=stored[key])
        return httpx.Response(405)

    async def _token() -> str:
        return "gcs-test-token"

    sink = GcsWormAnchorSink(
        "my-worm-bucket",
        prefix="audit-anchors",
        token_provider=_token,
        transport=httpx.MockTransport(_handler),
    )
    payload = b'{"ok":true}'
    uri = await sink.write_anchor(
        tenant_id="t-gcs",
        first_seq=1,
        last_seq=5,
        anchor_hash="c" * 64,
        payload=payload,
    )
    assert uri.startswith("gs://my-worm-bucket/audit-anchors/t-gcs/")
    assert await sink.read_anchor(uri) == payload

    # Second write triggers HTTP 412 -> FileExistsError
    with pytest.raises(FileExistsError, match="412"):
        await sink.write_anchor(
            tenant_id="t-gcs",
            first_seq=1,
            last_seq=5,
            anchor_hash="c" * 64,
            payload=payload,
        )

    with pytest.raises(ValueError, match="Invalid GCS anchor URI"):
        await sink.read_anchor("gs://other-bucket/audit-anchors/x.json")

    with pytest.raises(ValueError, match="Unsupported URL scheme"):
        GcsWormAnchorSink("my-worm-bucket", api_base_url="http://storage.googleapis.com")


async def test_s3_worm_sink_sigv4_object_lock_headers_and_412() -> None:
    seen_requests: list[httpx.Request] = []
    objects: dict[str, bytes] = {}
    fixed_now = datetime(2026, 12, 23, 18, 0, 0, tzinfo=UTC)

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        if request.method == "PUT":
            assert request.headers["if-none-match"] == "*"
            assert request.headers["x-amz-object-lock-mode"] == "COMPLIANCE"
            assert request.headers["x-amz-object-lock-retain-until-date"] == "2027-12-23T18:00:00Z"
            assert request.headers["authorization"].startswith(
                "AWS4-HMAC-SHA256 Credential=ak-test/"
            )
            assert "content-md5" in request.headers
            assert "x-amz-content-sha256" in request.headers
            assert request.headers["x-amz-security-token"] == "st-test"
            if request.url.path in objects:
                return httpx.Response(412)
            objects[request.url.path] = request.content
            return httpx.Response(200)
        if request.method == "GET":
            assert request.headers["authorization"].startswith(
                "AWS4-HMAC-SHA256 Credential=ak-test/"
            )
            return httpx.Response(200, content=objects[request.url.path])
        return httpx.Response(405)

    sink = S3WormAnchorSink(
        "my-s3-worm-bucket",
        region="us-east-1",
        retention_days=365,
        access_key_id="ak-test",
        secret_access_key="sk-test-secret",
        session_token="st-test",
        transport=httpx.MockTransport(_handler),
        clock=lambda: fixed_now,
    )
    payload = b'{"seq":10}'
    uri = await sink.write_anchor(
        tenant_id="t-s3",
        first_seq=1,
        last_seq=10,
        anchor_hash="d" * 64,
        payload=payload,
    )
    assert uri.startswith("s3://my-s3-worm-bucket/audit-anchors/t-s3/")
    assert await sink.read_anchor(uri) == payload

    with pytest.raises(FileExistsError, match="412"):
        await sink.write_anchor(
            tenant_id="t-s3",
            first_seq=1,
            last_seq=10,
            anchor_hash="d" * 64,
            payload=payload,
        )

    with pytest.raises(ValueError, match="Unsupported URL scheme"):
        S3WormAnchorSink("my-s3-worm-bucket", endpoint_url="http://s3.us-east-1.amazonaws.com")


async def test_anchor_service_write_ahead_failure_and_tamper_detection(tmp_path: Path) -> None:
    engine = create_async_db_engine("sqlite+aiosqlite:///:memory:")
    await init_db_schema(engine)
    sf = create_session_factory(engine)
    base_time = datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)

    class _FailingSink:
        backend_name = "local_worm"

        async def write_anchor(self, **_kwargs: Any) -> str:
            raise OSError("disk full")

        async def read_anchor(self, _uri: str) -> bytes:
            return b""

    try:
        async with sf() as s:
            repo = AuditRepo(s)
            for idx in range(3):
                await repo.append_event(
                    tenant_id="t1",
                    event_type="tool_call",
                    actor_sub="agent-1",
                    correlation_id=f"cid-{idx}",
                    decision="allowed",
                    payload={"idx": idx},
                    now=base_time + timedelta(seconds=idx),
                )
            await s.commit()

        metrics = GatewayMetrics()
        failing_svc = AuditAnchorService(
            sf, _FailingSink(), metrics=metrics, utc_clock=lambda: base_time
        )
        with pytest.raises(OSError, match="disk full"):
            await failing_svc.anchor_tenant("t1")

        assert metrics.audit_anchors_total.labels(status="error")._value.get() == 1.0
        async with sf() as s:
            assert await AuditAnchorRepo(s).get_latest("t1") is None

        # Now anchor cleanly to LocalWormFileAnchorSink
        worm_dir = tmp_path / "worm"
        sink = LocalWormFileAnchorSink(worm_dir)
        svc = AuditAnchorService(
            sf,
            sink,
            metrics=metrics,
            utc_clock=lambda: base_time + timedelta(minutes=1),
        )

        anc1 = await svc.anchor_tenant("t1")
        assert anc1 is not None
        assert anc1.first_seq == 1
        assert anc1.last_seq == 3
        assert anc1.previous_anchor_hash == GENESIS_HASH
        assert metrics.audit_anchors_total.labels(status="success")._value.get() == 1.0

        # Idempotent no-op when no new events exist
        assert await svc.anchor_tenant("t1") is None

        # Append 2 more events and anchor batch 2
        async with sf() as s:
            repo = AuditRepo(s)
            for idx in range(3, 5):
                await repo.append_event(
                    tenant_id="t1",
                    event_type="tool_call",
                    actor_sub="agent-1",
                    correlation_id=f"cid-{idx}",
                    decision="allowed",
                    payload={"idx": idx},
                    now=base_time + timedelta(minutes=2, seconds=idx),
                )
            await s.commit()

        anc2 = await svc.anchor_tenant("t1")
        assert anc2 is not None
        assert anc2.first_seq == 4
        assert anc2.last_seq == 5
        assert anc2.previous_anchor_hash == anc1.anchor_hash

        ok_res = await svc.verify_anchors("t1")
        assert ok_res["valid"] is True
        assert ok_res["anchors_checked"] == 2
        assert ok_res["events_checked"] == 5

        # Tampering with DB audit_anchors row is detected
        async with sf() as s:
            await s.execute(
                sa.update(AuditAnchor).where(AuditAnchor.id == anc2.id).values(head_hash="0" * 64)
            )
            await s.commit()

        tampered_db = await svc.verify_anchors("t1")
        assert tampered_db["valid"] is False
        assert "DB anchor_hash mismatch" in (tampered_db["error"] or "")

        # Restore DB row and tamper WORM sink file payload (make writable to simulate tamper)
        async with sf() as s:
            await s.execute(
                sa.update(AuditAnchor)
                .where(AuditAnchor.id == anc2.id)
                .values(head_hash=anc2.head_hash)
            )
            await s.commit()

        from urllib.parse import urlsplit
        from urllib.request import url2pathname

        sink_file = Path(url2pathname(urlsplit(anc2.anchor_uri).path))
        sink_file.chmod(0o644)
        tampered_payload = json.loads(sink_file.read_text(encoding="utf-8"))
        tampered_payload["head_hash"] = "f" * 64
        sink_file.write_text(json.dumps(tampered_payload), encoding="utf-8")

        tampered_sink = await svc.verify_anchors("t1")
        assert tampered_sink["valid"] is False
        assert "WORM sink payload mismatch" in (tampered_sink["error"] or "")
    finally:
        await engine.dispose()


async def test_verify_chain_post_prune_and_unanchored_rejection(tmp_path: Path) -> None:
    engine = create_async_db_engine("sqlite+aiosqlite:///:memory:")
    await init_db_schema(engine)
    sf = create_session_factory(engine)
    now = datetime(2026, 12, 23, 18, 0, 0, tzinfo=UTC)
    old_ts = now - timedelta(days=400)

    try:
        async with sf() as s:
            repo = AuditRepo(s)
            for idx in range(3):
                await repo.append_event(
                    tenant_id="t-prune",
                    event_type="tool_call",
                    actor_sub="agent-1",
                    correlation_id=f"cid-old-{idx}",
                    decision="allowed",
                    payload={"i": idx},
                    now=old_ts + timedelta(seconds=idx),
                )
            await s.commit()

        sink = LocalWormFileAnchorSink(tmp_path / "worm_prune")
        svc = AuditAnchorService(sf, sink, utc_clock=lambda: now)
        anc = await svc.anchor_tenant("t-prune")
        assert anc is not None and anc.last_seq == 3

        # Append 2 fresh events (seq 4, 5) NOT yet anchored
        async with sf() as s:
            repo = AuditRepo(s)
            for idx in range(2):
                await repo.append_event(
                    tenant_id="t-prune",
                    event_type="tool_call",
                    actor_sub="agent-1",
                    correlation_id=f"cid-new-{idx}",
                    decision="allowed",
                    payload={"i": idx + 3},
                    now=now + timedelta(seconds=idx),
                )
            await s.commit()

        # Direct prune of seq <= 3 (old_ts < cutoff) leaves seq 4..5
        async with sf() as s:
            pruned = await AuditRepo(s).prune_anchored_before(
                "t-prune",
                cutoff=now - timedelta(days=365),
                max_anchored_seq=3,
            )
            await s.commit()
            assert pruned == 3

            ok, checked, broken = await AuditRepo(s).verify_chain("t-prune")
            assert ok is True
            assert checked == 2
            assert broken is None

            # Delete seq 4 illegally (gap before seq 5; boundary anchor is last_seq=3, not 4)
            await s.execute(
                sa.delete(AuditEvent).where(AuditEvent.tenant_id == "t-prune", AuditEvent.seq == 4)
            )
            await s.commit()

            ok_gap, _, broken_gap = await AuditRepo(s).verify_chain("t-prune")
            assert ok_gap is False
            assert broken_gap == 5

            # Delete seq 5 as well -> empty events while head.last_seq=5 > latest_anchor.last_seq=3
            await s.execute(
                sa.delete(AuditEvent).where(AuditEvent.tenant_id == "t-prune", AuditEvent.seq == 5)
            )
            await s.commit()

            ok_empty, _, broken_empty = await AuditRepo(s).verify_chain("t-prune")
            assert ok_empty is False
            assert broken_empty == 5
    finally:
        await engine.dispose()


async def test_audit_anchor_routes_rbac_and_startup_fail_closed(tmp_path: Path) -> None:
    # Startup fail-closed when AUDIT_ANCHOR_BACKEND != none and dir/bucket missing
    with pytest.raises(ValueError, match="AUDIT_ANCHOR_LOCAL_DIR"):
        build_audit_anchor_sink(
            GatewaySettings(
                ENVIRONMENT="test",
                JWT_SECRET="a" * 32,
                AUDIT_ANCHOR_BACKEND="local_worm",
            )
        )
    with pytest.raises(ValueError, match="AUDIT_ANCHOR_BUCKET"):
        build_audit_anchor_sink(
            GatewaySettings(
                ENVIRONMENT="test",
                JWT_SECRET="a" * 32,
                AUDIT_ANCHOR_BACKEND="gcs_worm",
            )
        )
    with pytest.raises(ValueError, match="AUDIT_ANCHOR_BUCKET"):
        build_audit_anchor_sink(
            GatewaySettings(
                ENVIRONMENT="test",
                JWT_SECRET="a" * 32,
                AUDIT_ANCHOR_BACKEND="s3_worm",
            )
        )

    with pytest.raises(ValueError, match="AUDIT_ANCHOR_LOCAL_DIR"):
        create_gateway_app(
            settings=GatewaySettings(
                ENVIRONMENT="test",
                JWT_SECRET=TEST_JWT_SECRET,
                AUDIT_ANCHOR_BACKEND="local_worm",
                REAPER_ENABLED=False,
            )
        )

    # Default backend="none" -> POST /v1/audit/anchor returns 400 for admin, 403 for non-admin
    async with build_gateway_test_env() as env_none:
        admin_tok = env_none.mint_jwt(role="admin", sub="admin-1")
        viewer_tok = env_none.mint_jwt(role="viewer", sub="viewer-1")
        async with env_none.http_client() as client:
            assert (
                await client.post(
                    "/v1/audit/anchor",
                    headers={"Authorization": f"Bearer {viewer_tok}"},
                )
            ).status_code == 403
            resp_none = await client.post(
                "/v1/audit/anchor",
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert resp_none.status_code == 400

    # Configured local_worm backend -> admin can anchor and list anchors; other roles 403
    worm_dir = tmp_path / "gw_worm"
    settings = GatewaySettings(
        ENVIRONMENT="test",
        JWT_SECRET=TEST_JWT_SECRET,
        AUDIT_ANCHOR_BACKEND="local_worm",
        AUDIT_ANCHOR_LOCAL_DIR=str(worm_dir),
        REAPER_ENABLED=False,
        DOWNSTREAM_REDISCOVERY_INTERVAL_SECONDS=0.0,
    )
    async with build_gateway_test_env(settings_override=settings) as env:
        admin_tok = env.mint_jwt(role="admin", sub="admin-gw")
        intake_tok = env.mint_jwt(role="intake", sub="intake-gw")
        approver_tok = env.mint_jwt(role="approver", sub="approver-gw")

        async with env.http_client() as client:
            # Create an incident to generate an audit event
            inc_resp = await client.post(
                "/v1/incidents",
                headers={"Authorization": f"Bearer {intake_tok}"},
                json={
                    "service": "payments-api",
                    "severity": "sev1",
                    "title": "Anchor route test",
                    "description": "Testing POST /v1/audit/anchor",
                },
            )
            assert inc_resp.status_code == 201

            for non_admin in (intake_tok, approver_tok):
                assert (
                    await client.post(
                        "/v1/audit/anchor",
                        headers={"Authorization": f"Bearer {non_admin}"},
                    )
                ).status_code == 403
                assert (
                    await client.get(
                        "/v1/audit/anchors",
                        headers={"Authorization": f"Bearer {non_admin}"},
                    )
                ).status_code == 403

            anc_resp = await client.post(
                "/v1/audit/anchor",
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert anc_resp.status_code == 200, anc_resp.text
            body = anc_resp.json()
            assert body["anchored"] is True
            assert body["anchor"]["first_seq"] == 1
            assert body["anchor"]["last_seq"] >= 1
            assert body["anchor"]["sink_backend"] == "local_worm"

            list_resp = await client.get(
                "/v1/audit/anchors",
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert list_resp.status_code == 200
            assert len(list_resp.json()) == 1

            verify_resp = await client.post(
                "/v1/audit/verify",
                headers={"Authorization": f"Bearer {admin_tok}"},
            )
            assert verify_resp.status_code == 200
            assert verify_resp.json()["valid"] is True


def test_audit_anchor_cli_once_verify_and_prune(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import asyncio

    db_file = tmp_path / "cli_anchor.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    worm_dir = tmp_path / "cli_worm"
    old_ts = datetime.now(UTC) - timedelta(days=400)

    async def _seed() -> None:
        engine = create_async_db_engine(db_url)
        await init_db_schema(engine)
        sf = create_session_factory(engine)
        async with sf() as s:
            await AuditRepo(s).append_event(
                tenant_id="tenant-cli",
                event_type="tool_call",
                actor_sub="agent-cli",
                correlation_id="cid-cli-1",
                decision="allowed",
                payload={"x": 1},
                now=old_ts,
            )
            await s.commit()
        await engine.dispose()

    asyncio.run(_seed())

    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("AUDIT_ANCHOR_BACKEND", "local_worm")
    monkeypatch.setenv("AUDIT_ANCHOR_LOCAL_DIR", str(worm_dir))
    monkeypatch.setenv("AUDIT_RETENTION_DAYS", "365")
    get_settings.cache_clear()
    try:
        rc = anchor_cli_main(["--once", "--verify", "--prune", "--tenant-id", "tenant-cli"])
        assert rc == 0
    finally:
        get_settings.cache_clear()

    out = capsys.readouterr().out.strip()
    summary = json.loads(out.splitlines()[-1])
    assert summary["tenants"]["tenant-cli"]["anchored_seq"] == 1
    assert summary["tenants"]["tenant-cli"]["pruned_count"] == 1
    assert summary["tenants"]["tenant-cli"]["verify"]["valid"] is True
