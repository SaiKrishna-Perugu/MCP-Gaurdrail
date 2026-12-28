locals {
  sa_prefix = substr(local.name_prefix, 0, min(length(local.name_prefix), 20))
}

# ---- 5 Least-Privilege Service Accounts ----

resource "google_service_account" "gateway" {
  project      = var.project_id
  account_id   = "${local.sa_prefix}-gw-sa"
  display_name = "${local.name_prefix} Gateway Service Account"

  depends_on = [google_project_service.apis["iam.googleapis.com"]]
}

resource "google_service_account" "logs_server" {
  project      = var.project_id
  account_id   = "${local.sa_prefix}-logs-sa"
  display_name = "${local.name_prefix} Logs MCP Server Service Account"

  depends_on = [google_project_service.apis["iam.googleapis.com"]]
}

resource "google_service_account" "github_server" {
  project      = var.project_id
  account_id   = "${local.sa_prefix}-gh-sa"
  display_name = "${local.name_prefix} GitHub MCP Server Service Account"

  depends_on = [google_project_service.apis["iam.googleapis.com"]]
}

resource "google_service_account" "runbooks_server" {
  project      = var.project_id
  account_id   = "${local.sa_prefix}-rb-sa"
  display_name = "${local.name_prefix} Runbooks MCP Server Service Account"

  depends_on = [google_project_service.apis["iam.googleapis.com"]]
}

resource "google_service_account" "agent_worker" {
  project      = var.project_id
  account_id   = "${local.sa_prefix}-wrk-sa"
  display_name = "${local.name_prefix} Agent Worker Service Account"

  depends_on = [google_project_service.apis["iam.googleapis.com"]]
}

resource "google_service_account" "migrate" {
  project      = var.project_id
  account_id   = "${local.sa_prefix}-mig-sa"
  display_name = "${local.name_prefix} DB Migration Service Account"

  depends_on = [google_project_service.apis["iam.googleapis.com"]]
}

# ---- Strict Per-Secret Accessor Bindings (Least Privilege) ----

locals {
  gateway_secrets = {
    jwt_secret               = google_secret_manager_secret.jwt_secret.secret_id
    agent_client_id          = google_secret_manager_secret.agent_client_id.secret_id
    agent_client_secret      = google_secret_manager_secret.agent_client_secret.secret_id
    metrics_auth_token       = google_secret_manager_secret.metrics_auth_token.secret_id
    oidc_client_secret       = google_secret_manager_secret.oidc_client_secret.secret_id
    pagerduty_webhook_secret = google_secret_manager_secret.pagerduty_webhook_secret.secret_id
    gateway_database_url     = google_secret_manager_secret.gateway_database_url.secret_id
    logs_service_token       = google_secret_manager_secret.logs_service_token.secret_id
    github_service_token     = google_secret_manager_secret.github_service_token.secret_id
    runbooks_service_token   = google_secret_manager_secret.runbooks_service_token.secret_id
  }

  logs_server_secrets = {
    logs_service_token  = google_secret_manager_secret.logs_service_token.secret_id
    datadog_api_key     = google_secret_manager_secret.datadog_api_key.secret_id
    datadog_app_key     = google_secret_manager_secret.datadog_app_key.secret_id
    opensearch_username = google_secret_manager_secret.opensearch_username.secret_id
    opensearch_password = google_secret_manager_secret.opensearch_password.secret_id
  }

  github_server_secrets = {
    github_service_token = google_secret_manager_secret.github_service_token.secret_id
    github_token         = google_secret_manager_secret.github_token.secret_id
  }

  runbooks_server_secrets = {
    runbooks_service_token = google_secret_manager_secret.runbooks_service_token.secret_id
    runbooks_database_url  = google_secret_manager_secret.runbooks_database_url.secret_id
  }

  migrate_secrets = {
    migrate_database_url = google_secret_manager_secret.migrate_database_url.secret_id
  }

  agent_worker_secrets = {
    agent_client_id          = google_secret_manager_secret.agent_client_id.secret_id
    agent_client_secret      = google_secret_manager_secret.agent_client_secret.secret_id
    checkpoint_database_url  = google_secret_manager_secret.checkpoint_database_url.secret_id
    anthropic_api_key        = google_secret_manager_secret.anthropic_api_key.secret_id
    gemini_api_key           = google_secret_manager_secret.gemini_api_key.secret_id
    servicenow_client_secret = google_secret_manager_secret.servicenow_client_secret.secret_id
    graph_client_secret      = google_secret_manager_secret.graph_client_secret.secret_id
  }
}

resource "google_secret_manager_secret_iam_member" "gateway_secrets" {
  for_each  = local.gateway_secrets
  project   = var.project_id
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.gateway.email}"
}

resource "google_secret_manager_secret_iam_member" "gateway_redis_secret" {
  count     = var.enable_redis ? 1 : 0
  project   = var.project_id
  secret_id = google_secret_manager_secret.redis_url[0].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.gateway.email}"
}

resource "google_secret_manager_secret_iam_member" "logs_server_secrets" {
  for_each  = local.logs_server_secrets
  project   = var.project_id
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.logs_server.email}"
}

resource "google_secret_manager_secret_iam_member" "github_server_secrets" {
  for_each  = local.github_server_secrets
  project   = var.project_id
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.github_server.email}"
}

resource "google_secret_manager_secret_iam_member" "runbooks_server_secrets" {
  for_each  = local.runbooks_server_secrets
  project   = var.project_id
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.runbooks_server.email}"
}

resource "google_secret_manager_secret_iam_member" "agent_worker_secrets" {
  for_each  = local.agent_worker_secrets
  project   = var.project_id
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.agent_worker.email}"
}

resource "google_secret_manager_secret_iam_member" "migrate_secrets" {
  for_each  = local.migrate_secrets
  project   = var.project_id
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.migrate.email}"
}

# ---- Project IAM Roles (Cloud SQL Client + Vertex AI User) ----

resource "google_project_iam_member" "cloudsql_client" {
  for_each = toset([
    google_service_account.gateway.email,
    google_service_account.runbooks_server.email,
    google_service_account.agent_worker.email,
    google_service_account.migrate.email,
  ])

  project = var.project_id
  role    = "roles/cloudsql.client"
  member  = "serviceAccount:${each.value}"
}

resource "google_project_iam_member" "agent_worker_aiplatform" {
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_service_account.agent_worker.email}"
}

# ---- Cloud Run IAM Invoker Bindings ----

resource "google_cloud_run_v2_service_iam_member" "gateway_invokes_logs" {
  count    = var.enable_cloud_run_services ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.logs_server[0].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.gateway.email}"
}

resource "google_cloud_run_v2_service_iam_member" "gateway_invokes_github" {
  count    = var.enable_cloud_run_services ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.github_server[0].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.gateway.email}"
}

resource "google_cloud_run_v2_service_iam_member" "gateway_invokes_runbooks" {
  count    = var.enable_cloud_run_services ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.runbooks_server[0].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.gateway.email}"
}

resource "google_cloud_run_v2_service_iam_member" "gateway_public_invoker" {
  count    = var.enable_cloud_run_services && var.gateway_allow_unauthenticated ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.gateway[0].name
  role     = "roles/run.invoker"
  member   = "allUsers"
}
