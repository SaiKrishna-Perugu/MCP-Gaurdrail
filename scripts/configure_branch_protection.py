"""Configure GitHub branch protection rules for MCP-Guardrail CI enforcement."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote

import httpx

from apps.shared.http_utils import validate_base_url

REQUIRED_STATUS_CHECKS: tuple[str, ...] = (
    "Lint & Typecheck",
    "Tests & Adversarial Eval Harness",
    "Semgrep SAST & Secret Scan",
    "Terraform Validate",
    "Terraform GCP Validate",
    "Dependency & Container Scan",
)

_OWNER_OR_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")


def validate_owner_or_repo(value: str, label: str) -> str:
    """Validate a GitHub repository owner or name segment."""
    cleaned = value.strip()
    if (
        not cleaned
        or not _OWNER_OR_REPO_RE.fullmatch(cleaned)
        or cleaned in {".", ".."}
        or ".." in cleaned
    ):
        raise ValueError(f"Invalid GitHub {label}: {value!r}")
    return cleaned


def validate_branch_name(branch: str) -> str:
    """Validate a GitHub branch name without path traversal segments."""
    cleaned = branch.strip()
    if (
        not cleaned
        or not _BRANCH_RE.fullmatch(cleaned)
        or ".." in cleaned
        or cleaned.startswith("/")
        or cleaned.endswith("/")
        or "//" in cleaned
    ):
        raise ValueError(f"Invalid branch name: {branch!r}")
    return cleaned


def build_branch_protection_payload(
    required_checks: Sequence[str] = REQUIRED_STATUS_CHECKS,
    required_approving_review_count: int = 1,
) -> dict[str, Any]:
    """Build the GitHub REST API branch protection JSON payload."""
    checks = [check.strip() for check in required_checks if check.strip()]
    if not checks:
        raise ValueError("required_checks must contain at least one status check name")
    if required_approving_review_count < 0 or required_approving_review_count > 6:
        raise ValueError("required_approving_review_count must be between 0 and 6")

    return {
        "required_status_checks": {
            "strict": True,
            "contexts": checks,
        },
        "enforce_admins": True,
        "required_pull_request_reviews": {
            "dismiss_stale_reviews": True,
            "require_code_owner_reviews": False,
            "required_approving_review_count": required_approving_review_count,
        },
        "restrictions": None,
        "required_linear_history": True,
        "allow_force_pushes": False,
        "allow_deletions": False,
        "required_conversation_resolution": True,
    }


def apply_branch_protection(
    owner: str,
    repo: str,
    branch: str = "main",
    *,
    token: str,
    api_base_url: str = "https://api.github.com",
    transport: httpx.BaseTransport | None = None,
    required_checks: Sequence[str] = REQUIRED_STATUS_CHECKS,
    required_approving_review_count: int = 1,
    timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """Apply GitHub branch protection via PUT /repos/{owner}/{repo}/branches/{branch}/protection."""
    safe_owner = validate_owner_or_repo(owner, "owner")
    safe_repo = validate_owner_or_repo(repo, "repo")
    safe_branch = validate_branch_name(branch)
    safe_base_url = validate_base_url(api_base_url, allow_http=False)

    clean_token = token.strip()
    if not clean_token:
        raise ValueError("GitHub token must not be empty")

    payload = build_branch_protection_payload(
        required_checks=required_checks,
        required_approving_review_count=required_approving_review_count,
    )
    encoded_branch = quote(safe_branch, safe="/")
    path = f"/repos/{safe_owner}/{safe_repo}/branches/{encoded_branch}/protection"

    with httpx.Client(
        base_url=safe_base_url,
        transport=transport,
        follow_redirects=False,
        timeout=httpx.Timeout(timeout_seconds),
    ) as client:
        response = client.put(
            path,
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "Authorization": f"Bearer {clean_token}",
            },
            json=payload,
        )

    if response.status_code >= 400:
        raise RuntimeError(
            f"GitHub branch protection API failed with HTTP {response.status_code} on {path}"
        )

    if not response.content:
        return {"status": "applied", "path": path}

    body = response.json()
    if isinstance(body, dict):
        return body
    return {"status": "applied", "path": path}


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for previewing or applying GitHub branch protection."""
    parser = argparse.ArgumentParser(
        description="Configure GitHub branch protection rules for MCP-Guardrail."
    )
    parser.add_argument("--owner", required=True, help="GitHub repository owner or organization.")
    parser.add_argument("--repo", required=True, help="GitHub repository name.")
    parser.add_argument(
        "--branch",
        default="main",
        help="Target branch to protect (default: main).",
    )
    parser.add_argument(
        "--api-base-url",
        default="https://api.github.com",
        help="GitHub REST API base URL (HTTPS required).",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the branch protection JSON payload without making network calls (default).",
    )
    mode_group.add_argument(
        "--apply",
        action="store_true",
        help="Apply branch protection rules to GitHub using GITHUB_TOKEN.",
    )

    args = parser.parse_args(list(argv) if argv is not None else None)

    safe_owner = validate_owner_or_repo(args.owner, "owner")
    safe_repo = validate_owner_or_repo(args.repo, "repo")
    safe_branch = validate_branch_name(args.branch)
    safe_base_url = validate_base_url(args.api_base_url, allow_http=False)
    payload = build_branch_protection_payload()

    if not args.apply:
        print(json.dumps(payload, indent=2))
        return 0

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        print(
            "Error: GITHUB_TOKEN environment variable must be set when --apply is specified.",
            file=sys.stderr,
        )
        return 1

    apply_branch_protection(
        safe_owner,
        safe_repo,
        safe_branch,
        token=token,
        api_base_url=safe_base_url,
    )
    print(
        json.dumps(
            {
                "status": "applied",
                "owner": safe_owner,
                "repo": safe_repo,
                "branch": safe_branch,
                "required_status_checks": list(REQUIRED_STATUS_CHECKS),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
