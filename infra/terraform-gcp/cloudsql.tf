# Private-IP Cloud SQL PostgreSQL 16 (pgvector) instance.
# Database users and passwords are created out-of-band so zero plaintext
# database credentials ever exist in Terraform HCL or state.

resource "google_sql_database_instance" "postgres" {
  project             = var.project_id
  name                = "${local.name_prefix}-pg16"
  database_version    = "POSTGRES_16"
  region              = var.region
  deletion_protection = var.cloudsql_deletion_protection

  settings {
    tier              = var.cloudsql_tier
    edition           = "ENTERPRISE"
    availability_type = var.cloudsql_availability_type
    disk_size         = var.cloudsql_disk_gb
    disk_type         = "PD_SSD"
    disk_autoresize   = true
    user_labels       = local.common_labels

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.main.id
      # Private-IP VPC peering only; ENCRYPTED_ONLY enforces TLS (?ssl=require / ?sslmode=require) without client-cert distribution.
      # nosemgrep: terraform.gcp.security.gcp-sql-database-ssl-insecure-value-postgres-mysql.gcp-sql-database-ssl-insecure-value-postgres-mysql
      ssl_mode                                      = "ENCRYPTED_ONLY"
      enable_private_path_for_google_cloud_services = true
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      start_time                     = "03:00"
      transaction_log_retention_days = 7

      backup_retention_settings {
        retained_backups = var.cloudsql_retained_backups
        retention_unit   = "COUNT"
      }
    }

    database_flags {
      name  = "log_connections"
      value = "on"
    }
  }

  depends_on = [
    google_service_networking_connection.private_vpc_connection,
    google_project_service.apis["sqladmin.googleapis.com"],
  ]
}

resource "google_sql_database" "gateway" {
  project  = var.project_id
  name     = "mcp_guardrail"
  instance = google_sql_database_instance.postgres.name
}

resource "google_sql_database" "checkpoint_shared" {
  count    = var.separate_checkpoint_instance ? 0 : 1
  project  = var.project_id
  name     = "mcp_checkpoint"
  instance = google_sql_database_instance.postgres.name
}

# Optional physically isolated Cloud SQL instance for LangGraph checkpoints.
resource "google_sql_database_instance" "checkpoint_postgres" {
  count               = var.separate_checkpoint_instance ? 1 : 0
  project             = var.project_id
  name                = "${local.name_prefix}-checkpoint-pg16"
  database_version    = "POSTGRES_16"
  region              = var.region
  deletion_protection = var.cloudsql_deletion_protection

  settings {
    tier              = var.cloudsql_tier
    edition           = "ENTERPRISE"
    availability_type = var.cloudsql_availability_type
    disk_size         = var.cloudsql_disk_gb
    disk_type         = "PD_SSD"
    disk_autoresize   = true
    user_labels       = local.common_labels

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.main.id
      # Private-IP VPC peering only; ENCRYPTED_ONLY enforces TLS (?ssl=require / ?sslmode=require) without client-cert distribution.
      # nosemgrep: terraform.gcp.security.gcp-sql-database-ssl-insecure-value-postgres-mysql.gcp-sql-database-ssl-insecure-value-postgres-mysql
      ssl_mode                                      = "ENCRYPTED_ONLY"
      enable_private_path_for_google_cloud_services = true
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      start_time                     = "03:30"
      transaction_log_retention_days = 7

      backup_retention_settings {
        retained_backups = var.cloudsql_retained_backups
        retention_unit   = "COUNT"
      }
    }

    database_flags {
      name  = "log_connections"
      value = "on"
    }
  }

  depends_on = [
    google_service_networking_connection.private_vpc_connection,
    google_project_service.apis["sqladmin.googleapis.com"],
  ]
}

resource "google_sql_database" "checkpoint_dedicated" {
  count    = var.separate_checkpoint_instance ? 1 : 0
  project  = var.project_id
  name     = "mcp_checkpoint"
  instance = google_sql_database_instance.checkpoint_postgres[0].name
}
