"""Guards for a clean `cp .env.example .env && docker compose up` on any host OS."""

from __future__ import annotations

from pathlib import Path

import yaml

from apps.agent_worker.auth import AgentTokenProvider

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _env_example() -> dict[str, str]:
    lines = (_REPO_ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    pairs = (line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))
    return {key: value for key, value in pairs}


def test_container_scripts_are_checked_out_with_lf() -> None:
    # With CRLF the Postgres init script cannot run, and the database starts without its roles.
    compose = yaml.safe_load((_REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    mounted = [
        volume.split(":", 1)[0]
        for volume in compose["services"]["postgres"]["volumes"]
        if volume.startswith("./")
    ]
    assert mounted
    attributes = (_REPO_ROOT / ".gitattributes").read_text(encoding="utf-8")
    for source in mounted:
        assert f"*{Path(source).suffix} text eol=lf" in attributes
        assert b"\r" not in (_REPO_ROOT / source).read_bytes()


def test_env_example_gives_the_worker_an_identity() -> None:
    env = _env_example()
    provider = AgentTokenProvider(
        static_token=env["AGENT_JWT_TOKEN"],
        client_id=env["AGENT_CLIENT_ID"],
        client_secret=env["AGENT_CLIENT_SECRET"],
        gateway_url="http://gateway:8000",
        environment=env["ENVIRONMENT"],
    )
    assert provider.supports_refresh
