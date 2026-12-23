-- Least-privilege PostgreSQL role initialization for mcp-guardrail.
-- Executed via psql with -v variables (never hardcode passwords in SQL).

CREATE EXTENSION IF NOT EXISTS vector;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_migrate') THEN
        CREATE ROLE mcp_migrate LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_gateway') THEN
        CREATE ROLE mcp_gateway LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_runbooks') THEN
        CREATE ROLE mcp_runbooks LOGIN;
    END IF;
END
$$;

ALTER ROLE mcp_migrate WITH LOGIN PASSWORD :'migrate_password';
ALTER ROLE mcp_gateway WITH LOGIN PASSWORD :'gateway_password';
ALTER ROLE mcp_runbooks WITH LOGIN PASSWORD :'runbooks_password';

ALTER DATABASE :"db_name" OWNER TO mcp_migrate;
ALTER SCHEMA public OWNER TO mcp_migrate;

REVOKE ALL ON DATABASE :"db_name" FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

GRANT CONNECT ON DATABASE :"db_name" TO mcp_migrate, mcp_gateway, mcp_runbooks;
GRANT ALL ON SCHEMA public TO mcp_migrate;
