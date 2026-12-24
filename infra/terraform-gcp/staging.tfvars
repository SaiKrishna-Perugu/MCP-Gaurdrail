# Small, low-cost staging sizing. Not for production or load tests.
# Usage: .\scripts\deploy_gcp.ps1 -ProjectId <id> -Environment staging -VarFile staging.tfvars

cloudsql_tier                = "db-f1-micro"
cloudsql_disk_gb             = 10
cloudsql_availability_type   = "ZONAL"
cloudsql_retained_backups    = 7
cloudsql_deletion_protection = false

# db-f1-micro allows few database connections, so each service stays at one instance.
gateway_min_instances         = 0
gateway_max_instances         = 1
gateway_cpu_always_allocated  = false
mcp_server_min_instances      = 0
mcp_server_max_instances      = 1
cloud_run_deletion_protection = false

# Every minute would keep the worker running, and billed, around the clock.
worker_schedule = "*/15 * * * *"

# Vertex AI needs no API key; mock backends call no outside service.
llm_primary_provider  = "gemini"
llm_fallback_provider = "none"
github_backend        = "mock"
logs_backend          = "mock"
allow_mock_backends   = true

audit_retention_days = 1
