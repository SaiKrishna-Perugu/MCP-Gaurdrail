# GCS WORM bucket with retention policy for audit chain-hash anchoring.

# Records who read or wrote the WORM anchors.
# The log bucket is the end of the chain: logging it to itself would generate logs forever.
# nosemgrep: terraform.gcp.security.gcp-cloud-storage-logging.gcp-cloud-storage-logging
resource "google_storage_bucket" "audit_access_logs" {
  project                     = var.project_id
  name                        = "${local.name_prefix}-audit-logs-${data.google_project.current.number}"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  labels                      = local.common_labels

  versioning {
    enabled = true
  }

  lifecycle_rule {
    condition {
      age = var.audit_retention_days
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_project_service.apis["storage.googleapis.com"]]
}

# Google's log delivery group writes the access logs.
resource "google_storage_bucket_iam_member" "audit_access_logs_writer" {
  bucket = google_storage_bucket.audit_access_logs.name
  role   = "roles/storage.objectCreator"
  member = "group:cloud-storage-analytics@google.com"
}

resource "google_storage_bucket" "audit_worm" {
  project                     = var.project_id
  name                        = "${local.name_prefix}-audit-worm-${data.google_project.current.number}"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  labels                      = local.common_labels

  versioning {
    enabled = true
  }

  retention_policy {
    retention_period = var.audit_retention_days * 86400
    is_locked        = var.audit_worm_lock_retention_policy
  }

  logging {
    log_bucket        = google_storage_bucket.audit_access_logs.name
    log_object_prefix = "audit-worm"
  }

  depends_on = [google_project_service.apis["storage.googleapis.com"]]
}

# Only the Gateway service account may create and read WORM anchor objects (no delete/admin role).
resource "google_storage_bucket_iam_member" "gateway_audit_worm_creator" {
  bucket = google_storage_bucket.audit_worm.name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.gateway.email}"
}

resource "google_storage_bucket_iam_member" "gateway_audit_worm_viewer" {
  bucket = google_storage_bucket.audit_worm.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.gateway.email}"
}
