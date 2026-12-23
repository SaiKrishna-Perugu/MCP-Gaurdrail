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
  description = "Cloud SQL PostgreSQL 16 machine tier (e.g., db-f1-micro for dev/staging, db-custom-2-4096 for prod)."
  type        = string
  default     = "db-f1-micro"
}

variable "cloudsql_disk_gb" {
  description = "Initial Cloud SQL PD-SSD disk size in GB."
  type        = number
  default     = 10
}

variable "cloudsql_deletion_protection" {
  description = "Enable deletion protection on Cloud SQL PostgreSQL instances."
  type        = bool
  default     = true
}

variable "separate_checkpoint_instance" {
  description = "Provision a dedicated second Cloud SQL instance for LangGraph agent_worker checkpoints."
  type        = bool
  default     = false
}

variable "enable_cloud_nat" {
  description = "Provision Cloud Router and Cloud NAT for outbound internet egress from VPC subnets (required for live SaaS connectors)."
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
