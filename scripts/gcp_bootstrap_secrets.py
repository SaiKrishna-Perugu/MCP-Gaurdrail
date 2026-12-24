"""Bootstrap Google Cloud Secret Manager versions for mcp-guardrail without disk/stdout leaks."""

import argparse
import os
import re
import secrets
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from urllib.parse import quote_plus

from apps.shared.db.roles import render_init_roles_sql, render_post_migration_grants_sql

_SAFE_IDENT_RE = re.compile(r"^[a-zA-Z0-9._:/-]+$")
_SAFE_SQL_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")

_OPTIONAL_ENV_SECRET_MAP: tuple[tuple[str, str], ...] = (
    ("ANTHROPIC_API_KEY", "anthropic-api-key"),
    ("GEMINI_API_KEY", "gemini-api-key"),
    ("GITHUB_TOKEN", "github-token"),
    ("DATADOG_API_KEY", "datadog-api-key"),
    ("DATADOG_APP_KEY", "datadog-app-key"),
    ("OPENSEARCH_USERNAME", "opensearch-username"),
    ("OPENSEARCH_PASSWORD", "opensearch-password"),
)


def _validate_identifier(value: str, label: str) -> str:
    cleaned = value.strip()
    if not cleaned or not _SAFE_IDENT_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid {label}: {value!r}")
    return cleaned


def _validate_sql_identifier(value: str, label: str) -> str:
    cleaned = value.strip()
    if not cleaned or not _SAFE_SQL_IDENT_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid SQL identifier for {label}: {value!r}")
    return cleaned


def build_gateway_database_url(
    *,
    user: str,
    password: str,
    host: str,
    database: str = "mcp_guardrail",
) -> str:
    """Build asyncpg DATABASE_URL enforcing TLS (?ssl=require)."""
    safe_user = quote_plus(_validate_sql_identifier(user, "gateway_db_user"))
    safe_pass = quote_plus(password)
    safe_host = _validate_identifier(host, "gateway_db_host")
    safe_db = _validate_sql_identifier(database, "gateway_db_name")
    return f"postgresql+asyncpg://{safe_user}:{safe_pass}@{safe_host}:5432/{safe_db}?ssl=require"


def build_migrate_database_url(
    *,
    user: str = "mcp_migrate",
    password: str,
    host: str,
    database: str = "mcp_guardrail",
) -> str:
    """Build asyncpg MIGRATE_DATABASE_URL enforcing TLS (?ssl=require)."""
    safe_user = quote_plus(_validate_sql_identifier(user, "migrate_db_user"))
    safe_pass = quote_plus(password)
    safe_host = _validate_identifier(host, "migrate_db_host")
    safe_db = _validate_sql_identifier(database, "migrate_db_name")
    return f"postgresql+asyncpg://{safe_user}:{safe_pass}@{safe_host}:5432/{safe_db}?ssl=require"


def build_runbooks_database_url(
    *,
    user: str = "mcp_runbooks",
    password: str,
    host: str,
    database: str = "mcp_guardrail",
) -> str:
    """Build asyncpg RUNBOOKS_DATABASE_URL enforcing TLS (?ssl=require)."""
    safe_user = quote_plus(_validate_sql_identifier(user, "runbooks_db_user"))
    safe_pass = quote_plus(password)
    safe_host = _validate_identifier(host, "runbooks_db_host")
    safe_db = _validate_sql_identifier(database, "runbooks_db_name")
    return f"postgresql+asyncpg://{safe_user}:{safe_pass}@{safe_host}:5432/{safe_db}?ssl=require"


def build_checkpoint_database_url(
    *,
    user: str,
    password: str,
    host: str,
    database: str = "mcp_checkpoint",
) -> str:
    """Build psycopg CHECKPOINT_DATABASE_URL enforcing TLS (?sslmode=require)."""
    safe_user = quote_plus(_validate_sql_identifier(user, "checkpoint_db_user"))
    safe_pass = quote_plus(password)
    safe_host = _validate_identifier(host, "checkpoint_db_host")
    safe_db = _validate_sql_identifier(database, "checkpoint_db_name")
    return f"postgresql://{safe_user}:{safe_pass}@{safe_host}:5432/{safe_db}?sslmode=require"


def build_sql_hardening_statements(
    *,
    gateway_db: str = "mcp_guardrail",
    checkpoint_db: str = "mcp_checkpoint",
    checkpoint_user: str = "mcp_checkpoint",
    migrate_user: str = "mcp_migrate",
    gateway_user: str = "mcp_gateway",
    runbooks_user: str = "mcp_runbooks",
) -> str:
    """Return non-secret SQL statements enforcing Phase A + Phase B DB role isolation."""
    gw_db = _validate_sql_identifier(gateway_db, "gateway_db")
    cp_db = _validate_sql_identifier(checkpoint_db, "checkpoint_db")
    cp_user = _validate_sql_identifier(checkpoint_user, "checkpoint_db_user")
    mig_user = _validate_sql_identifier(migrate_user, "migrate_db_user")
    gw_user = _validate_sql_identifier(gateway_user, "gateway_db_user")
    rb_user = _validate_sql_identifier(runbooks_user, "runbooks_db_user")

    init_sql = render_init_roles_sql(
        migrate_role=mig_user,
        gateway_role=gw_user,
        runbooks_role=rb_user,
        database_name=gw_db,
    )
    grants_sql = render_post_migration_grants_sql(
        migrate_role=mig_user,
        gateway_role=gw_user,
        runbooks_role=rb_user,
        database_name=gw_db,
        checkpoint_role=cp_user,
    )
    return (
        f"-- Phase A role initialization\n"
        f"{init_sql}\n\n"
        f"-- Phase A + Phase B least-privilege grants\n"
        f"{grants_sql}\n\n"
        f"-- Checkpoint DB isolation\n"
        f"REVOKE ALL ON DATABASE {gw_db} FROM PUBLIC, {cp_user};\n"
        f"GRANT ALL PRIVILEGES ON DATABASE {cp_db} TO {cp_user};"
    )


def generate_secret_payloads(
    *,
    prefix: str,
    gateway_db_host: str,
    checkpoint_db_host: str,
    migrate_db_user: str = "mcp_migrate",
    gateway_db_user: str = "mcp_gateway",
    runbooks_db_user: str = "mcp_runbooks",
    checkpoint_db_user: str = "mcp_checkpoint",
    jwt_issuer: str = "mcp-guardrail",
    jwt_audience: str = "mcp-guardrail-gateway",
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Generate CSPRNG secret values, workload client credentials, and TLS-enforcing DB DSNs."""
    _ = jwt_issuer, jwt_audience
    safe_prefix = _validate_identifier(prefix, "prefix")
    jwt_secret = secrets.token_urlsafe(32)
    agent_client_id = "agent-worker"
    agent_client_secret = secrets.token_urlsafe(32)
    metrics_auth_token = secrets.token_urlsafe(32)
    logs_token = secrets.token_urlsafe(32)
    github_token = secrets.token_urlsafe(32)
    runbooks_token = secrets.token_urlsafe(32)
    migrate_db_password = secrets.token_urlsafe(32)
    gateway_db_password = secrets.token_urlsafe(32)
    runbooks_db_password = secrets.token_urlsafe(32)
    checkpoint_db_password = secrets.token_urlsafe(32)

    payloads: dict[str, str] = {
        f"{safe_prefix}-jwt-secret": jwt_secret,
        f"{safe_prefix}-agent-client-id": agent_client_id,
        f"{safe_prefix}-agent-client-secret": agent_client_secret,
        f"{safe_prefix}-metrics-auth-token": metrics_auth_token,
        f"{safe_prefix}-logs-service-token": logs_token,
        f"{safe_prefix}-github-service-token": github_token,
        f"{safe_prefix}-runbooks-service-token": runbooks_token,
        f"{safe_prefix}-migrate-database-url": build_migrate_database_url(
            user=migrate_db_user,
            password=migrate_db_password,
            host=gateway_db_host,
        ),
        f"{safe_prefix}-gateway-database-url": build_gateway_database_url(
            user=gateway_db_user,
            password=gateway_db_password,
            host=gateway_db_host,
        ),
        f"{safe_prefix}-runbooks-database-url": build_runbooks_database_url(
            user=runbooks_db_user,
            password=runbooks_db_password,
            host=gateway_db_host,
        ),
        f"{safe_prefix}-checkpoint-database-url": build_checkpoint_database_url(
            user=checkpoint_db_user,
            password=checkpoint_db_password,
            host=checkpoint_db_host,
        ),
    }

    env_source = environ if environ is not None else os.environ
    for env_key, suffix in _OPTIONAL_ENV_SECRET_MAP:
        raw_val = env_source.get(env_key, "")
        if raw_val.strip():
            payloads[f"{safe_prefix}-{suffix}"] = raw_val.strip()

    return payloads


def _resolve_gcloud_bin() -> str:
    return shutil.which("gcloud") or "gcloud"


def secret_has_enabled_version(
    secret_name: str,
    *,
    project_id: str,
    gcloud_bin: str | None = None,
) -> bool:
    """Check whether a Secret Manager secret already has at least one ENABLED version."""
    bin_path = gcloud_bin or _resolve_gcloud_bin()
    safe_secret = _validate_identifier(secret_name, "secret_name")
    safe_project = _validate_identifier(project_id, "project_id")
    proc = subprocess.run(  # noqa: S603
        [
            bin_path,
            "secrets",
            "versions",
            "list",
            safe_secret,
            "--project",
            safe_project,
            "--filter=state=ENABLED",
            "--format=value(name)",
            "--limit=1",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return bool(proc.stdout.strip())


def push_secret_version(
    secret_name: str,
    value: str,
    *,
    project_id: str,
    gcloud_bin: str | None = None,
) -> None:
    """Push a new Secret Manager version via stdin (--data-file=-) with zero stdout leakage."""
    bin_path = gcloud_bin or _resolve_gcloud_bin()
    safe_secret = _validate_identifier(secret_name, "secret_name")
    safe_project = _validate_identifier(project_id, "project_id")
    try:
        subprocess.run(  # noqa: S603
            [
                bin_path,
                "secrets",
                "versions",
                "add",
                safe_secret,
                "--project",
                safe_project,
                "--data-file=-",
            ],
            input=value.encode("utf-8"),
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(
            f"Failed to push secret version for {safe_secret!r} (exit={exc.returncode})"
        ) from None


def ensure_cloudsql_user(
    *,
    instance: str,
    user: str,
    password: str,
    project_id: str,
    gcloud_bin: str | None = None,
) -> None:
    """Create or update a Cloud SQL PostgreSQL user password with zero stdout leakage."""
    bin_path = gcloud_bin or _resolve_gcloud_bin()
    safe_instance = _validate_identifier(instance, "cloudsql_instance")
    safe_user = _validate_sql_identifier(user, "db_user")
    safe_project = _validate_identifier(project_id, "project_id")
    create_proc = subprocess.run(  # noqa: S603
        [
            bin_path,
            "sql",
            "users",
            "create",
            safe_user,
            "--instance",
            safe_instance,
            "--project",
            safe_project,
            f"--password={password}",
            "--quiet",
        ],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    if create_proc.returncode == 0:
        return
    if "already exists" not in (create_proc.stderr or "").lower():
        raise RuntimeError(
            f"Failed to create Cloud SQL user {safe_user!r} on {safe_instance!r} "
            f"(exit={create_proc.returncode})"
        )
    update_proc = subprocess.run(  # noqa: S603
        [
            bin_path,
            "sql",
            "users",
            "set-password",
            safe_user,
            "--instance",
            safe_instance,
            "--project",
            safe_project,
            f"--password={password}",
            "--quiet",
        ],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    if update_proc.returncode != 0:
        raise RuntimeError(
            f"Failed to update Cloud SQL user {safe_user!r} on {safe_instance!r} "
            f"(exit={update_proc.returncode})"
        )


def restrict_cloudsql_user(
    *, instance: str, user: str, project_id: str, gcloud_bin: str | None = None
) -> None:
    """Remove cloudsqlsuperuser, which Cloud SQL gives every new user, from a runtime login."""
    bin_path = gcloud_bin or _resolve_gcloud_bin()
    safe_user = _validate_sql_identifier(user, "db_user")
    proc = subprocess.run(  # noqa: S603
        [
            bin_path,
            "sql",
            "users",
            "assign-roles",
            safe_user,
            "--instance",
            _validate_identifier(instance, "cloudsql_instance"),
            "--project",
            _validate_identifier(project_id, "project_id"),
            "--type=BUILT_IN",
            "--revoke-existing-roles",
            "--quiet",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to restrict Cloud SQL user {safe_user!r}: {proc.stderr}")
    print(f"[ok] Removed admin role from Cloud SQL user: {safe_user}")


def bootstrap_secrets(
    *,
    project_id: str,
    prefix: str,
    gateway_db_host: str,
    checkpoint_db_host: str,
    migrate_db_user: str = "mcp_migrate",
    gateway_db_user: str = "mcp_gateway",
    runbooks_db_user: str = "mcp_runbooks",
    checkpoint_db_user: str = "mcp_checkpoint",
    cloudsql_instance: str | None = None,
    checkpoint_cloudsql_instance: str | None = None,
    jwt_issuer: str = "mcp-guardrail",
    jwt_audience: str = "mcp-guardrail-gateway",
    skip_existing: bool = False,
    dry_run: bool = False,
    environ: Mapping[str, str] | None = None,
    push_fn: Callable[[str, str, str], None] | None = None,
    exists_fn: Callable[[str, str], bool] | None = None,
) -> list[str]:
    """Generate and push Secret Manager versions, returning names of processed secrets."""
    safe_project = _validate_identifier(project_id, "project_id")
    safe_prefix = _validate_identifier(prefix, "prefix")
    payloads = generate_secret_payloads(
        prefix=prefix,
        gateway_db_host=gateway_db_host,
        checkpoint_db_host=checkpoint_db_host,
        migrate_db_user=migrate_db_user,
        gateway_db_user=gateway_db_user,
        runbooks_db_user=runbooks_db_user,
        checkpoint_db_user=checkpoint_db_user,
        jwt_issuer=jwt_issuer,
        jwt_audience=jwt_audience,
        environ=environ,
    )

    active_push = push_fn or (
        lambda name, val, proj: push_secret_version(name, val, project_id=proj)
    )
    active_exists = exists_fn or (
        lambda name, proj: secret_has_enabled_version(name, project_id=proj)
    )
    skipped = {
        name
        for name in payloads
        if skip_existing and not dry_run and active_exists(name, safe_project)
    }

    if cloudsql_instance and not dry_run:
        from urllib.parse import unquote_plus, urlsplit

        for secret_suffix, db_user in (
            ("migrate-database-url", migrate_db_user),
            ("gateway-database-url", gateway_db_user),
            ("runbooks-database-url", runbooks_db_user),
        ):
            secret_name = f"{safe_prefix}-{secret_suffix}"
            if secret_name in skipped:
                # The kept secret holds the current password; a reset would lock the app out.
                continue
            dsn = payloads[secret_name]
            db_pass = unquote_plus(urlsplit(dsn).password or "")
            ensure_cloudsql_user(
                instance=cloudsql_instance,
                user=db_user,
                password=db_pass,
                project_id=safe_project,
            )
            print(f"[ok] Provisioned Cloud SQL user: {db_user} on {cloudsql_instance}")

        cp_secret = f"{safe_prefix}-checkpoint-database-url"
        if cp_secret not in skipped:
            cp_pass = unquote_plus(urlsplit(payloads[cp_secret]).password or "")
            cp_inst = checkpoint_cloudsql_instance or cloudsql_instance
            ensure_cloudsql_user(
                instance=cp_inst,
                user=checkpoint_db_user,
                password=cp_pass,
                project_id=safe_project,
            )
            print(f"[ok] Provisioned Cloud SQL user: {checkpoint_db_user} on {cp_inst}")

    updated: list[str] = []
    for secret_name, secret_value in payloads.items():
        if secret_name in skipped:
            print(f"[skip] Secret already has an enabled version: {secret_name}")
            continue
        if dry_run:
            print(f"[dry-run] Would push secret version: {secret_name}")
        else:
            active_push(secret_name, secret_value, safe_project)
            print(f"[ok] Pushed secret version: {secret_name}")
        updated.append(secret_name)
    return updated


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for Secret Manager bootstrap and out-of-band SQL hardening output."""
    parser = argparse.ArgumentParser(
        description="Bootstrap Google Cloud Secret Manager versions for mcp-guardrail."
    )
    parser.add_argument("--project-id", required=False, help="GCP project ID.")
    parser.add_argument(
        "--prefix",
        default="mcp-guardrail-prod",
        help="Secret Manager secret ID prefix (default: mcp-guardrail-prod).",
    )
    parser.add_argument(
        "--gateway-db-host",
        default=None,
        help="Private IP/host of the Gateway Cloud SQL instance.",
    )
    parser.add_argument(
        "--checkpoint-db-host",
        default=None,
        help="Private IP/host of the checkpoint Cloud SQL instance (defaults to gateway host).",
    )
    parser.add_argument("--migrate-db-user", default="mcp_migrate")
    parser.add_argument("--gateway-db-user", default="mcp_gateway")
    parser.add_argument("--runbooks-db-user", default="mcp_runbooks")
    parser.add_argument("--checkpoint-db-user", default="mcp_checkpoint")
    parser.add_argument(
        "--cloudsql-instance",
        default=None,
        help="Optional Cloud SQL instance name to create/update DB users with matching passwords.",
    )
    parser.add_argument(
        "--checkpoint-cloudsql-instance",
        default=None,
        help="Optional separate checkpoint Cloud SQL instance name.",
    )
    parser.add_argument("--jwt-issuer", default="mcp-guardrail")
    parser.add_argument("--jwt-audience", default="mcp-guardrail-gateway")
    parser.add_argument("--skip-existing", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--emit-sql-hardening", action="store_true")
    parser.add_argument(
        "--restrict-db-users",
        action="store_true",
        help="Remove cloudsqlsuperuser from the runtime logins. Run after migrations, which "
        "grant the access those logins need.",
    )

    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.emit_sql_hardening:
        print(
            build_sql_hardening_statements(
                checkpoint_user=args.checkpoint_db_user,
                migrate_user=args.migrate_db_user,
                gateway_user=args.gateway_db_user,
                runbooks_user=args.runbooks_db_user,
            )
        )
        if not args.gateway_db_host:
            return 0

    if not args.project_id:
        parser.error("--project-id is required unless running --emit-sql-hardening alone")
    if args.restrict_db_users:
        if not args.cloudsql_instance:
            parser.error("--restrict-db-users requires --cloudsql-instance")
        runtime_users = [args.gateway_db_user, args.runbooks_db_user]
        # On its own instance the checkpoint login has no other data to reach, and migrations
        # cannot grant it access there.
        if not args.checkpoint_cloudsql_instance:
            runtime_users.append(args.checkpoint_db_user)
        for db_user in runtime_users:
            restrict_cloudsql_user(
                instance=args.cloudsql_instance, user=db_user, project_id=args.project_id
            )
        return 0
    if not args.gateway_db_host:
        parser.error("--gateway-db-host is required unless running --emit-sql-hardening alone")

    checkpoint_host = args.checkpoint_db_host or args.gateway_db_host
    bootstrap_secrets(
        project_id=args.project_id,
        prefix=args.prefix,
        gateway_db_host=args.gateway_db_host,
        checkpoint_db_host=checkpoint_host,
        migrate_db_user=args.migrate_db_user,
        gateway_db_user=args.gateway_db_user,
        runbooks_db_user=args.runbooks_db_user,
        checkpoint_db_user=args.checkpoint_db_user,
        cloudsql_instance=args.cloudsql_instance,
        checkpoint_cloudsql_instance=args.checkpoint_cloudsql_instance,
        jwt_issuer=args.jwt_issuer,
        jwt_audience=args.jwt_audience,
        skip_existing=args.skip_existing,
        dry_run=args.dry_run,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
