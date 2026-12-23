"""CLI printing PostgreSQL role initialization and post-migration least-privilege SQL."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from apps.shared.db.roles import render_init_roles_sql, render_post_migration_grants_sql


def main(argv: Sequence[str] | None = None) -> int:
    """Print non-secret PostgreSQL role initialization and post-migration grant SQL."""
    parser = argparse.ArgumentParser(
        description="Render PostgreSQL init-role and post-migration least-privilege grant SQL."
    )
    parser.add_argument("--migrate-role", default="mcp_migrate")
    parser.add_argument("--gateway-role", default="mcp_gateway")
    parser.add_argument("--runbooks-role", default="mcp_runbooks")
    parser.add_argument("--checkpoint-role", default="mcp_checkpoint")
    parser.add_argument("--database-name", default="mcp_guardrail")
    args = parser.parse_args(list(argv) if argv is not None else None)

    init_sql = render_init_roles_sql(
        migrate_role=args.migrate_role,
        gateway_role=args.gateway_role,
        runbooks_role=args.runbooks_role,
        database_name=args.database_name,
    )
    grants_sql = render_post_migration_grants_sql(
        migrate_role=args.migrate_role,
        gateway_role=args.gateway_role,
        runbooks_role=args.runbooks_role,
        database_name=args.database_name,
        checkpoint_role=args.checkpoint_role,
    )
    print(f"-- Role initialization\n{init_sql}\n\n-- Post-migration grants\n{grants_sql}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
