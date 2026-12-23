"""Unit tests for Phase B delivery hardening (CI scans, remote backends, branch protection)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from scripts.configure_branch_protection import (
    REQUIRED_STATUS_CHECKS,
    apply_branch_protection,
    build_branch_protection_payload,
    main,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
AWS_MAIN_TF_PATH = REPO_ROOT / "infra" / "terraform" / "main.tf"
AWS_BACKEND_EXAMPLE_PATH = REPO_ROOT / "infra" / "terraform" / "backend.hcl.example"
GCP_MAIN_TF_PATH = REPO_ROOT / "infra" / "terraform-gcp" / "main.tf"
GCP_BACKEND_EXAMPLE_PATH = REPO_ROOT / "infra" / "terraform-gcp" / "backend.hcl.example"
DELIVERY_DOC_PATH = REPO_ROOT / "docs" / "delivery-security.md"

_PINNED_USES_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")


def _load_ci_workflow() -> dict[str, Any]:
    raw = yaml.safe_load(CI_WORKFLOW_PATH.read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    return raw


def test_branch_protection_payload_matches_ci_job_names() -> None:
    workflow = _load_ci_workflow()
    jobs = workflow["jobs"]
    ci_job_names = {job_cfg["name"] for job_cfg in jobs.values()}

    payload = build_branch_protection_payload()

    assert len(REQUIRED_STATUS_CHECKS) == 6
    assert set(REQUIRED_STATUS_CHECKS) == ci_job_names
    assert payload["required_status_checks"] == {
        "strict": True,
        "contexts": list(REQUIRED_STATUS_CHECKS),
    }
    assert payload["enforce_admins"] is True
    assert payload["required_pull_request_reviews"] == {
        "dismiss_stale_reviews": True,
        "require_code_owner_reviews": False,
        "required_approving_review_count": 1,
    }
    assert payload["restrictions"] is None
    assert payload["required_linear_history"] is True
    assert payload["allow_force_pushes"] is False
    assert payload["allow_deletions"] is False
    assert payload["required_conversation_resolution"] is True


def test_cli_dry_run_outputs_valid_json_without_network(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def _fail_if_called(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("HTTP request must not be made during --dry-run")

    monkeypatch.setattr(httpx, "Client", _fail_if_called)

    exit_code = main(["--owner", "acme-org", "--repo", "mcp-guardrail"])
    assert exit_code == 0

    captured = capsys.readouterr()
    parsed = json.loads(captured.out)
    assert parsed == build_branch_protection_payload()


@pytest.mark.parametrize(
    ("flag", "bad_value"),
    [
        ("--owner", "../evil"),
        ("--owner", "org/sub"),
        ("--repo", "../evil"),
        ("--repo", "repo name"),
        ("--branch", "../evil"),
        ("--branch", "feature/../main"),
        ("--branch", "/main"),
    ],
)
def test_cli_rejects_invalid_identifiers(flag: str, bad_value: str) -> None:
    argv = ["--owner", "acme-org", "--repo", "mcp-guardrail", "--branch", "main"]
    flag_index = argv.index(flag)
    argv[flag_index + 1] = bad_value

    with pytest.raises(ValueError):
        main(argv)


def test_apply_branch_protection_sends_put_and_never_leaks_token(
    capsys: pytest.CaptureFixture[str],
) -> None:
    captured_requests: list[httpx.Request] = []
    synthetic_token = "synthetic-ci-test-token-do-not-leak"

    def _handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(200, json={"url": str(request.url)})

    transport = httpx.MockTransport(_handler)
    result = apply_branch_protection(
        "acme-org",
        "mcp-guardrail",
        "main",
        token=synthetic_token,
        transport=transport,
    )

    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.method == "PUT"
    assert req.url.path == "/repos/acme-org/mcp-guardrail/branches/main/protection"
    assert req.headers["accept"] == "application/vnd.github+json"
    assert req.headers["x-github-api-version"] == "2022-11-28"
    assert req.headers["authorization"] == f"Bearer {synthetic_token}"
    assert json.loads(req.content.decode("utf-8")) == build_branch_protection_payload()
    assert (
        result["url"]
        == "https://api.github.com/repos/acme-org/mcp-guardrail/branches/main/protection"
    )

    out = capsys.readouterr()
    assert synthetic_token not in out.out
    assert synthetic_token not in out.err


def test_cli_apply_requires_github_token_and_never_leaks_token(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    exit_code = main(["--owner", "acme-org", "--repo", "mcp-guardrail", "--apply"])
    assert exit_code == 1
    assert "GITHUB_TOKEN" in capsys.readouterr().err

    synthetic_token = "synthetic-cli-token-never-printed"
    monkeypatch.setenv("GITHUB_TOKEN", synthetic_token)
    called: list[tuple[str, str, str]] = []

    def _fake_apply(
        owner: str,
        repo: str,
        branch: str = "main",
        **kwargs: Any,
    ) -> dict[str, Any]:
        called.append((owner, repo, branch))
        assert kwargs["token"] == synthetic_token
        return {"status": "applied"}

    monkeypatch.setattr("scripts.configure_branch_protection.apply_branch_protection", _fake_apply)

    ok_code = main(["--owner", "acme-org", "--repo", "mcp-guardrail", "--apply"])
    assert ok_code == 0
    assert called == [("acme-org", "mcp-guardrail", "main")]
    captured = capsys.readouterr()
    assert synthetic_token not in captured.out
    assert synthetic_token not in captured.err


def test_ci_workflow_pins_all_actions_and_configures_trivy_scans() -> None:
    workflow = _load_ci_workflow()
    jobs = workflow["jobs"]

    uses_entries: list[str] = []
    for job_cfg in jobs.values():
        for step in job_cfg.get("steps", []):
            uses_val = step.get("uses")
            if uses_val is not None:
                uses_entries.append(str(uses_val))

    assert uses_entries, "Expected GitHub Actions steps with 'uses:' in ci.yml"
    for uses_val in uses_entries:
        action_ref = uses_val.split("#", 1)[0].strip()
        assert _PINNED_USES_RE.fullmatch(action_ref), f"Unpinned GitHub Action: {uses_val!r}"

    for tf_job in ("terraform-validate", "terraform-gcp-validate"):
        setup_step = next(
            s
            for s in jobs[tf_job]["steps"]
            if str(s.get("uses", "")).startswith("hashicorp/setup-terraform@")
        )
        assert setup_step["with"]["terraform_version"] == "1.10.5"

    scan_job = jobs["dependency-and-image-scan"]
    assert scan_job["name"] == "Dependency & Container Scan"
    trivy_steps = [
        s
        for s in scan_job["steps"]
        if str(s.get("uses", "")).startswith("aquasecurity/trivy-action@")
    ]
    assert len(trivy_steps) == 2

    by_type = {step["with"]["scan-type"]: step["with"] for step in trivy_steps}
    assert set(by_type.keys()) == {"fs", "image"}

    assert by_type["fs"]["scan-ref"] == "."
    assert by_type["fs"]["scanners"] == "vuln"
    assert by_type["fs"]["severity"] == "CRITICAL,HIGH"
    assert by_type["fs"]["ignore-unfixed"] is True
    assert by_type["fs"]["exit-code"] == "1"

    assert by_type["image"]["image-ref"] == "mcp-guardrail:ci"
    assert by_type["image"]["scanners"] == "vuln"
    assert by_type["image"]["severity"] == "CRITICAL,HIGH"
    assert by_type["image"]["ignore-unfixed"] is True
    assert by_type["image"]["exit-code"] == "1"


def test_remote_terraform_backends_and_docs_exist() -> None:
    aws_main = AWS_MAIN_TF_PATH.read_text(encoding="utf-8")
    gcp_main = GCP_MAIN_TF_PATH.read_text(encoding="utf-8")
    assert 'backend "s3" {}' in aws_main
    assert 'backend "gcs" {}' in gcp_main

    aws_example = AWS_BACKEND_EXAMPLE_PATH.read_text(encoding="utf-8")
    gcp_example = GCP_BACKEND_EXAMPLE_PATH.read_text(encoding="utf-8")

    assert 'bucket       = "REPLACE-ME-mcp-guardrail-tfstate"' in aws_example
    assert "encrypt      = true" in aws_example
    assert "use_lockfile = true" in aws_example
    assert 'bucket = "REPLACE-ME-mcp-guardrail-tfstate"' in gcp_example
    assert "REPLACE-ME" in aws_example
    assert "REPLACE-ME" in gcp_example

    doc_text = DELIVERY_DOC_PATH.read_text(encoding="utf-8")
    assert "scripts/configure_branch_protection.py" in doc_text
    assert "-migrate-state" in doc_text
    assert "ignore-unfixed: true" in doc_text
