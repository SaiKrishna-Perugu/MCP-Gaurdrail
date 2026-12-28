# Secret Manager containers only — secret versions MUST be populated out-of-band
# via scripts/gcp_bootstrap_secrets.py or `gcloud secrets versions add`.
# Never place plaintext secrets or google_secret_manager_secret_version in HCL.

resource "google_secret_manager_secret" "jwt_secret" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-jwt-secret"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "agent_client_id" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-agent-client-id"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "agent_client_secret" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-agent-client-secret"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "metrics_auth_token" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-metrics-auth-token"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

# Always created, so the value can be stored before PagerDuty alerts are switched on.
resource "google_secret_manager_secret" "pagerduty_webhook_secret" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-pagerduty-webhook-secret"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

# Always created, so the values can be stored before ServiceNow or email is switched on.
resource "google_secret_manager_secret" "servicenow_client_secret" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-servicenow-client-secret"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "graph_client_secret" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-graph-client-secret"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

# Always created, so the value can be stored before sign-in is switched on.
resource "google_secret_manager_secret" "oidc_client_secret" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-oidc-client-secret"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "logs_service_token" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-logs-service-token"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "github_service_token" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-github-service-token"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "runbooks_service_token" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-runbooks-service-token"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "gateway_database_url" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-gateway-database-url"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "migrate_database_url" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-migrate-database-url"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "runbooks_database_url" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-runbooks-database-url"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "checkpoint_database_url" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-checkpoint-database-url"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "anthropic_api_key" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-anthropic-api-key"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "gemini_api_key" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-gemini-api-key"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "github_token" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-github-token"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "datadog_api_key" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-datadog-api-key"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "datadog_app_key" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-datadog-app-key"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "opensearch_username" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-opensearch-username"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "opensearch_password" {
  project   = var.project_id
  secret_id = "${local.name_prefix}-opensearch-password"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}

resource "google_secret_manager_secret" "redis_url" {
  count     = var.enable_redis ? 1 : 0
  project   = var.project_id
  secret_id = "${local.name_prefix}-redis-url"
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.apis["secretmanager.googleapis.com"]]
}
