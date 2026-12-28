terraform {
  required_version = ">= 1.8"

  backend "gcs" {}

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

data "google_project" "current" {}

locals {
  name_prefix = "${var.project_name}-${var.environment}"

  common_labels = {
    project     = var.project_name
    environment = var.environment
    managed_by  = "terraform"
  }

  gateway_service_name  = "${local.name_prefix}-gateway"
  logs_service_name     = "${local.name_prefix}-logs-server"
  github_service_name   = "${local.name_prefix}-github-server"
  runbooks_service_name = "${local.name_prefix}-runbooks-server"

  logs_host     = "${local.logs_service_name}-${data.google_project.current.number}.${var.region}.run.app"
  github_host   = "${local.github_service_name}-${data.google_project.current.number}.${var.region}.run.app"
  runbooks_host = "${local.runbooks_service_name}-${data.google_project.current.number}.${var.region}.run.app"

  sign_in_enabled    = var.oidc_client_id != ""
  gateway_public_url = var.gateway_public_url != "" ? trimsuffix(var.gateway_public_url, "/") : "https://${local.gateway_service_name}-${data.google_project.current.number}.${var.region}.run.app"

  connectors = join(",", compact([
    var.servicenow_enabled ? "servicenow" : "",
    var.email_enabled ? "email" : "",
  ]))

  connector_env = merge(
    { CONNECTORS = local.connectors },
    var.servicenow_enabled ? {
      SERVICENOW_INSTANCE_URL  = var.servicenow_instance_url
      SERVICENOW_CLIENT_ID     = var.servicenow_client_id
      SERVICENOW_QUERY         = var.servicenow_query
      SERVICENOW_SERVICES_JSON = jsonencode(var.servicenow_services)
    } : {},
    var.email_enabled ? {
      GRAPH_TENANT_ID  = var.graph_tenant_id
      GRAPH_CLIENT_ID  = var.graph_client_id
      GRAPH_SENDER     = var.email_sender
      EMAIL_RECIPIENTS = join(",", var.email_recipients)
      REVIEW_PAGE_URL  = "${local.gateway_public_url}/ui"
    } : {},
  )

  required_apis = toset([
    "run.googleapis.com",
    "sqladmin.googleapis.com",
    "secretmanager.googleapis.com",
    "artifactregistry.googleapis.com",
    "compute.googleapis.com",
    "servicenetworking.googleapis.com",
    "iam.googleapis.com",
    "aiplatform.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "logging.googleapis.com",
    "storage.googleapis.com",
    "cloudscheduler.googleapis.com",
    "monitoring.googleapis.com",
  ])
}

check "cloud_run_dns_label_length" {
  assert {
    condition = (
      length("${local.logs_service_name}-${data.google_project.current.number}") <= 63 &&
      length("${local.github_service_name}-${data.google_project.current.number}") <= 63 &&
      length("${local.runbooks_service_name}-${data.google_project.current.number}") <= 63 &&
      length("${local.gateway_service_name}-${data.google_project.current.number}") <= 63
    )
    error_message = "Deterministic Cloud Run DNS label (<service>-<project_number>) must be <= 63 characters; shorten project_name or environment."
  }
}

check "cloud_run_scaling_bounds" {
  assert {
    condition = (
      var.gateway_max_instances >= var.gateway_min_instances &&
      var.mcp_server_max_instances >= var.mcp_server_min_instances
    )
    error_message = "Cloud Run max_instances must be >= min_instances for both gateway and south MCP servers."
  }
}

check "sign_in_has_people" {
  assert {
    condition     = !local.sign_in_enabled || length(var.oidc_email_roles) > 0
    error_message = "oidc_client_id is set but oidc_email_roles is empty: nobody will be able to sign in."
  }
}

check "shared_rate_limits" {
  assert {
    condition     = var.enable_redis || var.gateway_max_instances <= 1
    error_message = "enable_redis is false with more than one Gateway instance: every instance enforces its own rate limit, so the effective limit is multiplied by the instance count."
  }
}

resource "google_project_service" "apis" {
  for_each = local.required_apis

  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_project_service" "redis" {
  count              = var.enable_redis ? 1 : 0
  project            = var.project_id
  service            = "redis.googleapis.com"
  disable_on_destroy = false
}
