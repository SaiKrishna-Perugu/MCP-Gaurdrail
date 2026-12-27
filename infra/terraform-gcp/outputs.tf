output "project_number" {
  description = "Google Cloud project number."
  value       = data.google_project.current.number
}

output "artifact_registry_repository" {
  description = "Artifact Registry Docker repository path (<region>-docker.pkg.dev/<project>/<repo>)."
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.docker.repository_id}"
}

output "vpc_id" {
  description = "Custom VPC network ID."
  value       = google_compute_network.main.id
}

output "cloudsql_private_ip" {
  description = "Private IP address of the primary Cloud SQL PostgreSQL 16 (pgvector) instance."
  value       = google_sql_database_instance.postgres.private_ip_address
}

output "checkpoint_cloudsql_private_ip" {
  description = "Private IP address of the LangGraph checkpoint Cloud SQL instance (dedicated if separate_checkpoint_instance=true, else shared primary)."
  value       = var.separate_checkpoint_instance ? google_sql_database_instance.checkpoint_postgres[0].private_ip_address : google_sql_database_instance.postgres.private_ip_address
}

output "gateway_url" {
  description = "HTTPS URL of the north-facing Cloud Run Gateway service."
  value       = var.enable_cloud_run_services ? google_cloud_run_v2_service.gateway[0].uri : null
}

output "sign_in_redirect_uri" {
  description = "Redirect address to register with the sign-in provider."
  value       = "${local.gateway_public_url}/v1/auth/oidc/callback"
}

output "south_service_urls" {
  description = "Deterministic internal Cloud Run URLs for the three south MCP tool servers."
  value = var.enable_cloud_run_services ? {
    logs_server     = google_cloud_run_v2_service.logs_server[0].uri
    github_server   = google_cloud_run_v2_service.github_server[0].uri
    runbooks_server = google_cloud_run_v2_service.runbooks_server[0].uri
    } : {
    logs_server     = "https://${local.logs_host}"
    github_server   = "https://${local.github_host}"
    runbooks_server = "https://${local.runbooks_host}"
  }
}

output "audit_worm_bucket_name" {
  description = "GCS WORM retention bucket name for audit chain-hash anchoring."
  value       = google_storage_bucket.audit_worm.name
}

output "secret_ids" {
  description = "Secret Manager secret IDs to populate out-of-band via scripts/gcp_bootstrap_secrets.py."
  value = {
    jwt_secret              = google_secret_manager_secret.jwt_secret.secret_id
    agent_client_id         = google_secret_manager_secret.agent_client_id.secret_id
    agent_client_secret     = google_secret_manager_secret.agent_client_secret.secret_id
    metrics_auth_token      = google_secret_manager_secret.metrics_auth_token.secret_id
    logs_service_token      = google_secret_manager_secret.logs_service_token.secret_id
    github_service_token    = google_secret_manager_secret.github_service_token.secret_id
    runbooks_service_token  = google_secret_manager_secret.runbooks_service_token.secret_id
    migrate_database_url    = google_secret_manager_secret.migrate_database_url.secret_id
    gateway_database_url    = google_secret_manager_secret.gateway_database_url.secret_id
    runbooks_database_url   = google_secret_manager_secret.runbooks_database_url.secret_id
    checkpoint_database_url = google_secret_manager_secret.checkpoint_database_url.secret_id
    anthropic_api_key       = google_secret_manager_secret.anthropic_api_key.secret_id
    gemini_api_key          = google_secret_manager_secret.gemini_api_key.secret_id
    github_token            = google_secret_manager_secret.github_token.secret_id
    datadog_api_key         = google_secret_manager_secret.datadog_api_key.secret_id
    datadog_app_key         = google_secret_manager_secret.datadog_app_key.secret_id
    opensearch_username     = google_secret_manager_secret.opensearch_username.secret_id
    opensearch_password     = google_secret_manager_secret.opensearch_password.secret_id
    redis_url               = var.enable_redis ? google_secret_manager_secret.redis_url[0].secret_id : null
  }
}

output "redis_host" {
  description = "Private IP address of the Memorystore Redis instance (null when enable_redis=false)."
  value       = var.enable_redis ? google_redis_instance.main[0].host : null
}

output "redis_port" {
  description = "Port of the Memorystore Redis instance (null when enable_redis=false)."
  value       = var.enable_redis ? google_redis_instance.main[0].port : null
}

output "redis_url_secret_id" {
  description = "Secret Manager secret ID for REDIS_URL (null when enable_redis=false)."
  value       = var.enable_redis ? google_secret_manager_secret.redis_url[0].secret_id : null
}

output "pagerduty_webhook_url" {
  description = "Webhook URL to enter in PagerDuty."
  value       = "${local.gateway_public_url}/v1/alerts/pagerduty"
}
