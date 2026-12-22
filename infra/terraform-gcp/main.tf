terraform {
  required_version = ">= 1.8"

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

resource "google_project_service" "apis" {
  for_each = local.required_apis

  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}
