# GCS WORM bucket with retention policy for audit chain-hash anchoring.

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
    log_bucket        = var.audit_worm_log_bucket != "" ? var.audit_worm_log_bucket : "${local.name_prefix}-audit-worm-${data.google_project.current.number}"
    log_object_prefix = "access-logs/"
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
