# Optional Memorystore for Redis (TLS SERVER_AUTHENTICATION + AUTH).
# Disabled by default (enable_redis = false); when enabled, populate the
# Secret Manager container `${local.name_prefix}-redis-url` out-of-band.
# Never output auth_string from Terraform or pass it in plaintext env vars.

resource "google_redis_instance" "main" {
  count                   = var.enable_redis ? 1 : 0
  project                 = var.project_id
  name                    = "${local.name_prefix}-redis"
  tier                    = var.redis_tier
  memory_size_gb          = var.redis_memory_size_gb
  region                  = var.region
  redis_version           = "REDIS_7_0"
  authorized_network      = google_compute_network.main.id
  connect_mode            = "PRIVATE_SERVICE_ACCESS"
  auth_enabled            = var.redis_auth_enabled
  transit_encryption_mode = "SERVER_AUTHENTICATION"
  labels                  = local.common_labels

  depends_on = [
    google_service_networking_connection.private_vpc_connection,
    google_project_service.redis,
  ]
}
