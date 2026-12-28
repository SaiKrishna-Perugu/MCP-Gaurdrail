variable "project_id" {
  description = "Google Cloud project ID for mcp-guardrail deployment."
  type        = string
}

variable "region" {
  description = "Google Cloud region for Cloud Run, Cloud SQL, Artifact Registry, and VPC subnets."
  type        = string
  default     = "us-central1"
}

variable "project_name" {
  description = "Project identifier prefix for GCP resources."
  type        = string
  default     = "mcp-guardrail"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,24}$", var.project_name))
    error_message = "project_name must be lowercase alphanumeric/hyphens, start with a letter, and be <= 25 chars."
  }
}

variable "environment" {
  description = "Deployment environment name (e.g., staging, prod)."
  type        = string
  default     = "prod"

  validation {
    condition     = can(regex("^[a-z0-9-]{1,12}$", var.environment))
    error_message = "environment must be lowercase alphanumeric/hyphens and <= 12 chars."
  }
}

variable "container_image" {
  description = "Artifact Registry container image URI (with immutable tag or digest) for mcp-guardrail services."
  type        = string
}

variable "cloudsql_tier" {
  description = "Cloud SQL PostgreSQL 16 machine tier (e.g., db-custom-2-4096 for prod HA, db-f1-micro for dev/sandbox)."
  type        = string
  default     = "db-custom-2-4096"
}

variable "cloudsql_disk_gb" {
  description = "Initial Cloud SQL PD-SSD disk size in GB."
  type        = number
  default     = 20
}

variable "cloudsql_availability_type" {
  description = "Cloud SQL high availability mode ('REGIONAL' for prod HA, 'ZONAL' for dev/sandbox)."
  type        = string
  default     = "REGIONAL"

  validation {
    condition     = contains(["ZONAL", "REGIONAL"], var.cloudsql_availability_type)
    error_message = "cloudsql_availability_type must be either 'ZONAL' or 'REGIONAL'."
  }
}

variable "cloudsql_retained_backups" {
  description = "Number of automated Cloud SQL backups to retain (7..365)."
  type        = number
  default     = 14

  validation {
    condition     = var.cloudsql_retained_backups >= 7 && var.cloudsql_retained_backups <= 365
    error_message = "cloudsql_retained_backups must be between 7 and 365: Cloud SQL rejects fewer backups than days of transaction logs (7)."
  }
}

variable "cloudsql_deletion_protection" {
  description = "Enable deletion protection on Cloud SQL PostgreSQL instances."
  type        = bool
  default     = true
}

variable "gateway_min_instances" {
  description = "Minimum Cloud Run v2 instance count for the north-facing Gateway (2 for prod HA, 0 for dev)."
  type        = number
  default     = 2

  validation {
    condition     = var.gateway_min_instances >= 0
    error_message = "gateway_min_instances must be >= 0."
  }
}

variable "gateway_max_instances" {
  description = "Maximum Cloud Run v2 instance count for the north-facing Gateway."
  type        = number
  default     = 6

  validation {
    condition     = var.gateway_max_instances >= 1
    error_message = "gateway_max_instances must be >= 1."
  }
}

variable "gateway_cpu_always_allocated" {
  description = "Bill the Gateway for its whole lifetime so background cleanup also runs between requests. Set false to pay only while requests are served."
  type        = bool
  default     = true
}

variable "mcp_server_min_instances" {
  description = "Minimum Cloud Run v2 instance count for each south MCP server (1 for prod HA, 0 for dev)."
  type        = number
  default     = 1

  validation {
    condition     = var.mcp_server_min_instances >= 0
    error_message = "mcp_server_min_instances must be >= 0."
  }
}

variable "mcp_server_max_instances" {
  description = "Maximum Cloud Run v2 instance count for each south MCP server."
  type        = number
  default     = 4

  validation {
    condition     = var.mcp_server_max_instances >= 1
    error_message = "mcp_server_max_instances must be >= 1."
  }
}

variable "ready_require_all_downstream" {
  description = "Require all downstream MCP servers to be healthy for Gateway /readyz to return 200."
  type        = bool
  default     = true
}

variable "enable_redis" {
  description = "Provision Memorystore for Redis (TLS + AUTH) for distributed rate limiting and circuit breaking."
  type        = bool
  default     = false
}

variable "redis_tier" {
  description = "Memorystore for Redis service tier ('STANDARD_HA' or 'BASIC')."
  type        = string
  default     = "STANDARD_HA"

  validation {
    condition     = contains(["BASIC", "STANDARD_HA"], var.redis_tier)
    error_message = "redis_tier must be either 'BASIC' or 'STANDARD_HA'."
  }
}

variable "redis_memory_size_gb" {
  description = "Memorystore for Redis capacity in GB (1..300)."
  type        = number
  default     = 1

  validation {
    condition     = var.redis_memory_size_gb >= 1 && var.redis_memory_size_gb <= 300
    error_message = "redis_memory_size_gb must be between 1 and 300."
  }
}

variable "redis_auth_enabled" {
  description = "Enable Redis AUTH on the Memorystore for Redis instance."
  type        = bool
  default     = true
}

variable "separate_checkpoint_instance" {
  description = "Provision a dedicated second Cloud SQL instance for LangGraph agent_worker checkpoints."
  type        = bool
  default     = false
}

variable "enable_cloud_nat" {
  description = "Provision Cloud Router and Cloud NAT for outbound internet access from the VPC. Only the gateway, runbooks server and migration job send all traffic through the VPC; the GitHub and logs servers reach the internet without it."
  type        = bool
  default     = false
}

variable "enable_migrate_job" {
  description = "Create the Cloud Run v2 Alembic migration job."
  type        = bool
  default     = true
}

variable "enable_cloud_run_services" {
  description = "Create the Cloud Run v2 services (gateway, logs-server, github-server, runbooks-server) and agent-worker job."
  type        = bool
  default     = true
}

variable "cloud_run_deletion_protection" {
  description = "Enable deletion protection on Cloud Run v2 services."
  type        = bool
  default     = true
}

variable "gateway_allow_unauthenticated" {
  description = "Grant roles/run.invoker to allUsers on the north-facing Gateway (application JWT auth still enforced at /mcp and /v1/*)."
  type        = bool
  default     = true
}

variable "llm_primary_provider" {
  description = "Primary LLM provider for agent_worker (gemini or anthropic)."
  type        = string
  default     = "gemini"

  validation {
    condition     = contains(["gemini", "anthropic"], var.llm_primary_provider)
    error_message = "llm_primary_provider must be 'gemini' or 'anthropic'."
  }
}

variable "llm_fallback_provider" {
  description = "Fallback LLM provider for agent_worker (anthropic, gemini, or none)."
  type        = string
  default     = "anthropic"

  validation {
    condition     = contains(["gemini", "anthropic", "none"], var.llm_fallback_provider)
    error_message = "llm_fallback_provider must be 'gemini', 'anthropic', or 'none'."
  }
}

variable "github_backend" {
  description = "GitHub MCP server backend implementation ('mock' or 'live')."
  type        = string
  default     = "mock"

  validation {
    condition     = contains(["mock", "live"], var.github_backend)
    error_message = "github_backend must be either 'mock' or 'live'."
  }
}

variable "logs_backend" {
  description = "Logs MCP server backend implementation ('mock', 'datadog', or 'opensearch')."
  type        = string
  default     = "mock"

  validation {
    condition     = contains(["mock", "datadog", "opensearch"], var.logs_backend)
    error_message = "logs_backend must be one of 'mock', 'datadog', or 'opensearch'."
  }
}

variable "github_api_base_url" {
  description = "GitHub REST API v3 base URL (e.g., https://api.github.com or internal GHES URL)."
  type        = string
  default     = "https://api.github.com"
}

variable "datadog_site" {
  description = "Datadog site domain (e.g., datadoghq.com, datadoghq.eu)."
  type        = string
  default     = "datadoghq.com"
}

variable "opensearch_url" {
  description = "OpenSearch cluster base URL when logs_backend is 'opensearch'."
  type        = string
  default     = ""
}

variable "opensearch_index" {
  description = "OpenSearch index or index pattern when logs_backend is 'opensearch'."
  type        = string
  default     = "logs-*"
}

variable "jwt_issuer" {
  description = "Expected JWT issuer claim."
  type        = string
  default     = "mcp-guardrail"
}

variable "jwt_audience" {
  description = "Expected JWT audience claim."
  type        = string
  default     = "mcp-guardrail-gateway"
}

variable "anthropic_model" {
  description = "Anthropic Claude model identifier used by agent_worker."
  type        = string
  default     = "claude-sonnet-5-6"
}

variable "allow_mock_backends" {
  description = "Allow mock south backends in production (default false; fail-closed)."
  type        = bool
  default     = false
}

variable "policy_allowed_repos" {
  description = "Optional comma-separated owner/repo allowlist overriding github__* repo ABAC constraints."
  type        = string
  default     = ""
}

variable "policy_read_only_mode" {
  description = "When true, hides and denies all mutating/write MCP tools at the Gateway."
  type        = bool
  default     = false
}

variable "max_token_ttl_seconds" {
  description = "Maximum permitted JWT lifetime (exp - iat) enforced by Gateway."
  type        = number
  default     = 3600
}

variable "audit_retention_days" {
  description = "WORM retention period in days for GCS audit chain-hash anchors."
  type        = number
  default     = 365

  validation {
    condition     = var.audit_retention_days >= 1 && var.audit_retention_days <= 3650
    error_message = "audit_retention_days must be between 1 and 3650."
  }
}

variable "audit_worm_lock_retention_policy" {
  description = "Irreversibly lock the GCS retention policy on the audit WORM bucket (irreversible when true)."
  type        = bool
  default     = false
}

variable "worker_schedule" {
  description = "Cron schedule (UTC) that starts the agent-worker job. Bounds how long a queued job or approval waits."
  type        = string
  default     = "* * * * *"
}

variable "alert_email" {
  description = "Email address for Cloud Monitoring alerts. Leave empty to create no alert policies."
  type        = string
  default     = ""
}

variable "oidc_client_id" {
  description = "OAuth client ID that lets people sign in to the review page. Leave empty to keep sign-in off. Store the client secret in <prefix>-oidc-client-secret first."
  type        = string
  default     = ""
}

variable "oidc_issuer_url" {
  description = "Sign-in provider. The default is Google. The gateway reaches Google through Private Google Access; any other provider also needs enable_cloud_nat."
  type        = string
  default     = "https://accounts.google.com"
}

variable "oidc_email_roles" {
  description = "People allowed to sign in and their roles, for example { \"alice@example.com\" = [\"approver\"] }. Everyone else is refused."
  type        = map(list(string))
  default     = {}

  validation {
    condition = alltrue([
      for roles in values(var.oidc_email_roles) :
      length(roles) > 0 && length(setsubtract(roles, ["viewer", "intake", "approver", "admin"])) == 0
    ])
    error_message = "Each person needs at least one role out of viewer, intake, approver, and admin."
  }
}

variable "pagerduty_enabled" {
  description = "Let PagerDuty start the agent. Store the webhook's signing secret in <prefix>-pagerduty-webhook-secret first."
  type        = bool
  default     = false
}

variable "pagerduty_services" {
  description = "PagerDuty service IDs, with the name each service has in the logs and its repository, for example { PF9KMXH = { service = \"payments-api\", repo = \"acme/payments-api\" } }."
  type = map(object({
    service = string
    repo    = optional(string)
  }))
  default = {}
}

variable "servicenow_enabled" {
  description = "Bring in new ServiceNow incidents and write reports back as work notes. Store the OAuth client secret in <prefix>-servicenow-client-secret first."
  type        = bool
  default     = false
}

variable "servicenow_instance_url" {
  description = "Address of the ServiceNow instance, for example https://acme.service-now.com."
  type        = string
  default     = ""

  validation {
    condition     = var.servicenow_instance_url == "" || startswith(var.servicenow_instance_url, "https://")
    error_message = "servicenow_instance_url must start with https://."
  }
}

variable "servicenow_client_id" {
  description = "OAuth client ID from the ServiceNow application registry."
  type        = string
  default     = ""
}

variable "servicenow_query" {
  description = "ServiceNow filter that chooses which incidents the agent investigates, for example active=true^priority<=2."
  type        = string
  default     = "active=true"
}

variable "servicenow_services" {
  description = "Business service or configuration item names in ServiceNow, with the name each one has in the logs and its repository, for example { \"Payments API\" = { service = \"payments-api\", repo = \"acme/payments-api\" } }."
  type = map(object({
    service = string
    repo    = optional(string)
  }))
  default = {}
}

variable "email_enabled" {
  description = "Email approval requests and reports with Microsoft Graph. Store the app's client secret in <prefix>-graph-client-secret first."
  type        = bool
  default     = false
}

variable "graph_tenant_id" {
  description = "Directory (tenant) ID of the Microsoft 365 organization that sends the email."
  type        = string
  default     = ""
}

variable "graph_client_id" {
  description = "Application (client) ID of the Microsoft Entra app that sends the email."
  type        = string
  default     = ""
}

variable "email_sender" {
  description = "Mailbox that sends the email."
  type        = string
  default     = ""
}

variable "email_recipients" {
  description = "Addresses that receive every approval request and report (at most 20)."
  type        = list(string)
  default     = []
}

variable "gateway_public_url" {
  description = "Public HTTPS address of the gateway when it has a custom domain. Leave empty to use its Cloud Run address."
  type        = string
  default     = ""

  validation {
    condition     = var.gateway_public_url == "" || startswith(var.gateway_public_url, "https://")
    error_message = "gateway_public_url must start with https://."
  }
}
