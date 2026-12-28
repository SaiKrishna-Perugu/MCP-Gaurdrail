# ==============================================================================
# Alembic Database Migration Job (Gateway / Runbooks Schema)
# ==============================================================================

resource "google_cloud_run_v2_job" "migrate" {
  count               = var.enable_migrate_job ? 1 : 0
  project             = var.project_id
  name                = "${local.name_prefix}-migrate"
  location            = var.region
  deletion_protection = false
  labels              = local.common_labels

  template {
    template {
      service_account = google_service_account.migrate.email
      max_retries     = 1
      timeout         = "600s"

      vpc_access {
        egress = "ALL_TRAFFIC"
        network_interfaces {
          network    = google_compute_network.main.id
          subnetwork = google_compute_subnetwork.north.id
          tags       = ["mcp-db-client", "mcp-https-egress"]
        }
      }

      containers {
        image = var.container_image
        args  = ["sh", "-c", "alembic upgrade head && python -m apps.shared.db.roles --apply"]

        resources {
          limits = {
            cpu    = "1"
            memory = "512Mi"
          }
        }

        env {
          name  = "ENVIRONMENT"
          value = "production"
        }

        env {
          name = "MIGRATE_DATABASE_URL"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.migrate_database_url.secret_id
              version = "latest"
            }
          }
        }
      }
    }
  }

  depends_on = [
    google_project_service.apis["run.googleapis.com"],
    google_secret_manager_secret_iam_member.migrate_secrets,
    google_sql_database.gateway,
  ]
}

# ==============================================================================
# South-Plane Internal MCP Tool Servers (INGRESS_TRAFFIC_INTERNAL_ONLY)
# ==============================================================================

resource "google_cloud_run_v2_service" "logs_server" {
  count               = var.enable_cloud_run_services ? 1 : 0
  project             = var.project_id
  name                = local.logs_service_name
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_INTERNAL_ONLY"
  deletion_protection = var.cloud_run_deletion_protection
  labels              = local.common_labels

  template {
    service_account = google_service_account.logs_server.email

    scaling {
      min_instance_count = var.mcp_server_min_instances
      max_instance_count = var.mcp_server_max_instances
    }

    containers {
      image = var.container_image
      args = [
        "uvicorn",
        "apps.mcp_servers.logs_server.server:create_app",
        "--factory",
        "--host",
        "0.0.0.0",
        "--port",
        "8001",
      ]

      ports {
        container_port = 8001
      }

      resources {
        cpu_idle = true
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
      }

      startup_probe {
        initial_delay_seconds = 5
        period_seconds        = 10
        timeout_seconds       = 5
        failure_threshold     = 18
        http_get {
          path = "/healthz"
          port = 8001
        }
      }

      liveness_probe {
        http_get {
          path = "/healthz"
          port = 8001
        }
      }

      env {
        name  = "ENVIRONMENT"
        value = "production"
      }
      env {
        name  = "LOG_LEVEL"
        value = "INFO"
      }
      env {
        name  = "MCP_SERVER_HOST"
        value = "0.0.0.0"
      }
      env {
        name  = "MCP_ALLOWED_HOSTS"
        value = "${local.logs_host},${local.logs_host}:*"
      }
      env {
        name  = "LOGS_BACKEND"
        value = var.logs_backend
      }
      env {
        name  = "ALLOW_MOCK_BACKENDS"
        value = tostring(var.allow_mock_backends)
      }

      env {
        name = "MCP_LOGS_SERVICE_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.logs_service_token.secret_id
            version = "latest"
          }
        }
      }

      dynamic "env" {
        for_each = var.logs_backend == "datadog" ? [1] : []
        content {
          name  = "DATADOG_SITE"
          value = var.datadog_site
        }
      }
      dynamic "env" {
        for_each = var.logs_backend == "datadog" ? [1] : []
        content {
          name = "DATADOG_API_KEY"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.datadog_api_key.secret_id
              version = "latest"
            }
          }
        }
      }
      dynamic "env" {
        for_each = var.logs_backend == "datadog" ? [1] : []
        content {
          name = "DATADOG_APP_KEY"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.datadog_app_key.secret_id
              version = "latest"
            }
          }
        }
      }

      dynamic "env" {
        for_each = var.logs_backend == "opensearch" ? [1] : []
        content {
          name  = "OPENSEARCH_URL"
          value = var.opensearch_url
        }
      }
      dynamic "env" {
        for_each = var.logs_backend == "opensearch" ? [1] : []
        content {
          name  = "OPENSEARCH_INDEX"
          value = var.opensearch_index
        }
      }
      dynamic "env" {
        for_each = var.logs_backend == "opensearch" ? [1] : []
        content {
          name = "OPENSEARCH_USERNAME"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.opensearch_username.secret_id
              version = "latest"
            }
          }
        }
      }
      dynamic "env" {
        for_each = var.logs_backend == "opensearch" ? [1] : []
        content {
          name = "OPENSEARCH_PASSWORD"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.opensearch_password.secret_id
              version = "latest"
            }
          }
        }
      }
    }
  }

  depends_on = [
    google_project_service.apis["run.googleapis.com"],
    google_secret_manager_secret_iam_member.logs_server_secrets,
  ]
}

resource "google_cloud_run_v2_service" "github_server" {
  count               = var.enable_cloud_run_services ? 1 : 0
  project             = var.project_id
  name                = local.github_service_name
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_INTERNAL_ONLY"
  deletion_protection = var.cloud_run_deletion_protection
  labels              = local.common_labels

  template {
    service_account = google_service_account.github_server.email

    scaling {
      min_instance_count = var.mcp_server_min_instances
      max_instance_count = var.mcp_server_max_instances
    }

    containers {
      image = var.container_image
      args = [
        "uvicorn",
        "apps.mcp_servers.github_server.server:create_app",
        "--factory",
        "--host",
        "0.0.0.0",
        "--port",
        "8002",
      ]

      ports {
        container_port = 8002
      }

      resources {
        cpu_idle = true
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
      }

      startup_probe {
        initial_delay_seconds = 5
        period_seconds        = 10
        timeout_seconds       = 5
        failure_threshold     = 18
        http_get {
          path = "/healthz"
          port = 8002
        }
      }

      liveness_probe {
        http_get {
          path = "/healthz"
          port = 8002
        }
      }

      env {
        name  = "ENVIRONMENT"
        value = "production"
      }
      env {
        name  = "LOG_LEVEL"
        value = "INFO"
      }
      env {
        name  = "MCP_SERVER_HOST"
        value = "0.0.0.0"
      }
      env {
        name  = "MCP_ALLOWED_HOSTS"
        value = "${local.github_host},${local.github_host}:*"
      }
      env {
        name  = "GITHUB_BACKEND"
        value = var.github_backend
      }
      env {
        name  = "ALLOW_MOCK_BACKENDS"
        value = tostring(var.allow_mock_backends)
      }
      env {
        name  = "GITHUB_API_BASE_URL"
        value = var.github_api_base_url
      }

      env {
        name = "MCP_GITHUB_SERVICE_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.github_service_token.secret_id
            version = "latest"
          }
        }
      }

      dynamic "env" {
        for_each = var.github_backend == "live" ? [1] : []
        content {
          name = "GITHUB_TOKEN"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.github_token.secret_id
              version = "latest"
            }
          }
        }
      }
    }
  }

  depends_on = [
    google_project_service.apis["run.googleapis.com"],
    google_secret_manager_secret_iam_member.github_server_secrets,
  ]
}

resource "google_cloud_run_v2_service" "runbooks_server" {
  count               = var.enable_cloud_run_services ? 1 : 0
  project             = var.project_id
  name                = local.runbooks_service_name
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_INTERNAL_ONLY"
  deletion_protection = var.cloud_run_deletion_protection
  labels              = local.common_labels

  template {
    service_account = google_service_account.runbooks_server.email

    scaling {
      min_instance_count = var.mcp_server_min_instances
      max_instance_count = var.mcp_server_max_instances
    }

    vpc_access {
      egress = "ALL_TRAFFIC"
      network_interfaces {
        network    = google_compute_network.main.id
        subnetwork = google_compute_subnetwork.south.id
        tags       = ["mcp-db-client", "mcp-https-egress"]
      }
    }

    containers {
      image = var.container_image
      args = [
        "uvicorn",
        "apps.mcp_servers.runbooks_server.server:create_app",
        "--factory",
        "--host",
        "0.0.0.0",
        "--port",
        "8003",
      ]

      ports {
        container_port = 8003
      }

      resources {
        cpu_idle = true
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
      }

      startup_probe {
        initial_delay_seconds = 5
        period_seconds        = 10
        timeout_seconds       = 5
        failure_threshold     = 18
        http_get {
          path = "/healthz"
          port = 8003
        }
      }

      liveness_probe {
        http_get {
          path = "/healthz"
          port = 8003
        }
      }

      env {
        name  = "ENVIRONMENT"
        value = "production"
      }
      env {
        name  = "LOG_LEVEL"
        value = "INFO"
      }
      env {
        name  = "MCP_SERVER_HOST"
        value = "0.0.0.0"
      }
      env {
        name  = "MCP_ALLOWED_HOSTS"
        value = "${local.runbooks_host},${local.runbooks_host}:*"
      }

      env {
        name = "MCP_RUNBOOKS_SERVICE_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.runbooks_service_token.secret_id
            version = "latest"
          }
        }
      }

      env {
        name = "RUNBOOKS_DATABASE_URL"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.runbooks_database_url.secret_id
            version = "latest"
          }
        }
      }
    }
  }

  depends_on = [
    google_project_service.apis["run.googleapis.com"],
    google_secret_manager_secret_iam_member.runbooks_server_secrets,
    google_sql_database.gateway,
  ]
}

# ==============================================================================
# North-Facing MCP Policy Gateway (Bridge)
# ==============================================================================

resource "google_cloud_run_v2_service" "gateway" {
  count               = var.enable_cloud_run_services ? 1 : 0
  project             = var.project_id
  name                = local.gateway_service_name
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = var.cloud_run_deletion_protection
  labels              = local.common_labels

  template {
    service_account = google_service_account.gateway.email

    scaling {
      min_instance_count = var.gateway_min_instances
      max_instance_count = var.gateway_max_instances
    }

    vpc_access {
      egress = "ALL_TRAFFIC"
      network_interfaces {
        network    = google_compute_network.main.id
        subnetwork = google_compute_subnetwork.north.id
        tags       = var.enable_redis ? ["mcp-db-client", "mcp-https-egress", "mcp-redis-client"] : ["mcp-db-client", "mcp-https-egress"]
      }
    }

    containers {
      image = var.container_image
      args = [
        "uvicorn",
        "apps.gateway.app:create_gateway_app",
        "--factory",
        "--host",
        "0.0.0.0",
        "--port",
        "8000",
      ]

      ports {
        container_port = 8000
      }

      resources {
        cpu_idle = !var.gateway_cpu_always_allocated
        limits = {
          cpu    = "1"
          memory = "1Gi"
        }
      }

      startup_probe {
        initial_delay_seconds = 5
        period_seconds        = 10
        timeout_seconds       = 5
        failure_threshold     = 18
        http_get {
          path = "/readyz"
          port = 8000
        }
      }

      liveness_probe {
        http_get {
          path = "/healthz"
          port = 8000
        }
      }

      env {
        name  = "ENVIRONMENT"
        value = "production"
      }
      env {
        name  = "LOG_LEVEL"
        value = "INFO"
      }
      env {
        name  = "OTEL_SERVICE_NAME"
        value = "mcp-guardrail-gateway"
      }
      env {
        name  = "GATEWAY_HOST"
        value = "0.0.0.0"
      }
      env {
        name  = "POLICY_PATH"
        value = "policies/rbac.yaml"
      }
      env {
        name  = "POLICY_READ_ONLY_MODE"
        value = tostring(var.policy_read_only_mode)
      }
      dynamic "env" {
        for_each = var.policy_allowed_repos != "" ? [1] : []
        content {
          name  = "POLICY_ALLOWED_REPOS"
          value = var.policy_allowed_repos
        }
      }
      env {
        name  = "JWT_ALGORITHM"
        value = "HS256"
      }
      env {
        name  = "JWT_ISSUER"
        value = var.jwt_issuer
      }
      env {
        name  = "JWT_AUDIENCE"
        value = var.jwt_audience
      }
      env {
        name  = "MAX_TOKEN_TTL_SECONDS"
        value = tostring(var.max_token_ttl_seconds)
      }
      env {
        name  = "READY_REQUIRE_ALL_DOWNSTREAM"
        value = tostring(var.ready_require_all_downstream)
      }
      dynamic "env" {
        for_each = var.enable_redis ? [1] : []
        content {
          name  = "RATE_LIMIT_BACKEND"
          value = "redis"
        }
      }
      dynamic "env" {
        for_each = var.enable_redis ? [1] : []
        content {
          name  = "CIRCUIT_BREAKER_BACKEND"
          value = "redis"
        }
      }
      dynamic "env" {
        for_each = var.enable_redis ? [1] : []
        content {
          name = "REDIS_URL"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.redis_url[0].secret_id
              version = "latest"
            }
          }
        }
      }
      env {
        name  = "MCP_USE_GCP_ID_TOKEN"
        value = "true"
      }
      env {
        name  = "MCP_LOGS_URL"
        value = "https://${local.logs_host}/mcp"
      }
      env {
        name  = "MCP_GITHUB_URL"
        value = "https://${local.github_host}/mcp"
      }
      env {
        name  = "MCP_RUNBOOKS_URL"
        value = "https://${local.runbooks_host}/mcp"
      }
      dynamic "env" {
        for_each = local.sign_in_enabled ? [1] : []
        content {
          name  = "OIDC_ISSUER_URL"
          value = var.oidc_issuer_url
        }
      }
      dynamic "env" {
        for_each = local.sign_in_enabled ? [1] : []
        content {
          name  = "OIDC_CLIENT_ID"
          value = var.oidc_client_id
        }
      }
      dynamic "env" {
        for_each = local.sign_in_enabled ? [1] : []
        content {
          name  = "OIDC_REDIRECT_URI"
          value = "${local.gateway_public_url}/v1/auth/oidc/callback"
        }
      }
      dynamic "env" {
        for_each = local.sign_in_enabled ? [1] : []
        content {
          name  = "OIDC_DEFAULT_TENANT_ID"
          value = "default"
        }
      }
      dynamic "env" {
        for_each = local.sign_in_enabled ? [1] : []
        content {
          name  = "OIDC_EMAIL_ROLES_JSON"
          value = jsonencode(var.oidc_email_roles)
        }
      }
      dynamic "env" {
        for_each = local.sign_in_enabled ? [1] : []
        content {
          name = "OIDC_CLIENT_SECRET"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.oidc_client_secret.secret_id
              version = "latest"
            }
          }
        }
      }
      dynamic "env" {
        for_each = var.pagerduty_enabled ? [1] : []
        content {
          name = "PAGERDUTY_WEBHOOK_SECRET"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.pagerduty_webhook_secret.secret_id
              version = "latest"
            }
          }
        }
      }
      dynamic "env" {
        for_each = var.pagerduty_enabled ? [1] : []
        content {
          name  = "PAGERDUTY_SERVICES_JSON"
          value = jsonencode(var.pagerduty_services)
        }
      }
      env {
        name  = "CONNECTORS"
        value = local.connectors
      }
      env {
        name  = "AUDIT_ANCHOR_BACKEND"
        value = "gcs_worm"
      }
      env {
        name  = "AUDIT_ANCHOR_BUCKET"
        value = google_storage_bucket.audit_worm.name
      }
      env {
        name  = "AUDIT_RETENTION_DAYS"
        value = tostring(var.audit_retention_days)
      }

      env {
        name = "JWT_SECRET"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.jwt_secret.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "AGENT_CLIENT_ID"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.agent_client_id.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "AGENT_CLIENT_SECRET"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.agent_client_secret.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "METRICS_AUTH_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.metrics_auth_token.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "DATABASE_URL"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.gateway_database_url.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "MCP_LOGS_SERVICE_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.logs_service_token.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "MCP_GITHUB_SERVICE_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.github_service_token.secret_id
            version = "latest"
          }
        }
      }
      env {
        name = "MCP_RUNBOOKS_SERVICE_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.runbooks_service_token.secret_id
            version = "latest"
          }
        }
      }
    }
  }

  depends_on = [
    google_project_service.apis["run.googleapis.com"],
    google_secret_manager_secret_iam_member.gateway_secrets,
    google_secret_manager_secret_iam_member.gateway_redis_secret,
    google_sql_database.gateway,
    google_cloud_run_v2_service.logs_server,
    google_cloud_run_v2_service.github_server,
    google_cloud_run_v2_service.runbooks_server,
    google_cloud_run_v2_service_iam_member.gateway_invokes_logs,
    google_cloud_run_v2_service_iam_member.gateway_invokes_github,
    google_cloud_run_v2_service_iam_member.gateway_invokes_runbooks,
  ]
}

# ==============================================================================
# LangGraph Agent Worker Job (North-Plane; Vertex AI ADC + Checkpointer)
# ==============================================================================

resource "google_cloud_run_v2_job" "agent_worker" {
  count               = var.enable_cloud_run_services ? 1 : 0
  project             = var.project_id
  name                = "${local.name_prefix}-agent-worker"
  location            = var.region
  deletion_protection = false
  labels              = local.common_labels

  template {
    template {
      service_account = google_service_account.agent_worker.email
      max_retries     = 0
      timeout         = "900s"

      vpc_access {
        egress = "PRIVATE_RANGES_ONLY"
        network_interfaces {
          network    = google_compute_network.main.id
          subnetwork = google_compute_subnetwork.north.id
          tags       = ["mcp-db-client", "mcp-https-egress"]
        }
      }

      containers {
        image = var.container_image
        args  = ["python", "-m", "apps.agent_worker.worker", "serve", "--max-idle-seconds", "60"]

        resources {
          limits = {
            cpu    = "1"
            memory = "1Gi"
          }
        }

        env {
          name  = "ENVIRONMENT"
          value = "production"
        }
        env {
          name  = "LOG_LEVEL"
          value = "INFO"
        }
        env {
          name  = "CHECKPOINT_BACKEND"
          value = "postgres"
        }
        env {
          name  = "GEMINI_USE_VERTEXAI"
          value = "true"
        }
        env {
          name  = "GEMINI_USE_ADC"
          value = "true"
        }
        env {
          name  = "VERTEX_PROJECT"
          value = var.project_id
        }
        env {
          name  = "VERTEX_LOCATION"
          value = var.region
        }
        env {
          name  = "LLM_PRIMARY_PROVIDER"
          value = var.llm_primary_provider
        }
        env {
          name  = "LLM_FALLBACK_PROVIDER"
          value = var.llm_fallback_provider
        }
        env {
          name  = "ANTHROPIC_MODEL"
          value = var.anthropic_model
        }
        env {
          name  = "JWT_ALGORITHM"
          value = "HS256"
        }
        env {
          name  = "JWT_ISSUER"
          value = var.jwt_issuer
        }
        env {
          name  = "JWT_AUDIENCE"
          value = var.jwt_audience
        }
        env {
          name  = "GATEWAY_URL"
          value = google_cloud_run_v2_service.gateway[0].uri
        }
        env {
          name  = "AGENT_TOKEN_URL"
          value = "${google_cloud_run_v2_service.gateway[0].uri}/v1/auth/token"
        }

        env {
          name = "AGENT_CLIENT_ID"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.agent_client_id.secret_id
              version = "latest"
            }
          }
        }
        env {
          name = "AGENT_CLIENT_SECRET"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.agent_client_secret.secret_id
              version = "latest"
            }
          }
        }
        env {
          name = "CHECKPOINT_DATABASE_URL"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.checkpoint_database_url.secret_id
              version = "latest"
            }
          }
        }
        dynamic "env" {
          for_each = local.connector_env
          content {
            name  = env.key
            value = env.value
          }
        }
        dynamic "env" {
          for_each = var.servicenow_enabled ? [1] : []
          content {
            name = "SERVICENOW_CLIENT_SECRET"
            value_source {
              secret_key_ref {
                secret  = google_secret_manager_secret.servicenow_client_secret.secret_id
                version = "latest"
              }
            }
          }
        }
        dynamic "env" {
          for_each = var.email_enabled ? [1] : []
          content {
            name = "GRAPH_CLIENT_SECRET"
            value_source {
              secret_key_ref {
                secret  = google_secret_manager_secret.graph_client_secret.secret_id
                version = "latest"
              }
            }
          }
        }
        dynamic "env" {
          for_each = contains([var.llm_primary_provider, var.llm_fallback_provider], "anthropic") ? [1] : []
          content {
            name = "ANTHROPIC_API_KEY"
            value_source {
              secret_key_ref {
                secret  = google_secret_manager_secret.anthropic_api_key.secret_id
                version = "latest"
              }
            }
          }
        }
      }
    }
  }

  depends_on = [
    google_project_service.apis["run.googleapis.com"],
    google_secret_manager_secret_iam_member.agent_worker_secrets,
    google_cloud_run_v2_service.gateway,
  ]
}
