#!/usr/bin/env sh
set -eu

psql -v ON_ERROR_STOP=1 \
  --username "${POSTGRES_USER}" \
  --dbname "${POSTGRES_DB}" \
  -v db_name="${POSTGRES_DB}" \
  -v migrate_password="${MCP_MIGRATE_PASSWORD:?MCP_MIGRATE_PASSWORD must be set}" \
  -v gateway_password="${MCP_GATEWAY_PASSWORD:?MCP_GATEWAY_PASSWORD must be set}" \
  -v runbooks_password="${MCP_RUNBOOKS_PASSWORD:?MCP_RUNBOOKS_PASSWORD must be set}" \
  -f /opt/mcp-guardrail/init-roles.sql
