resource "google_compute_network" "main" {
  project                 = var.project_id
  name                    = "${local.name_prefix}-vpc"
  auto_create_subnetworks = false

  depends_on = [google_project_service.apis["compute.googleapis.com"]]
}

resource "google_compute_subnetwork" "north" {
  project                  = var.project_id
  name                     = "${local.name_prefix}-north-subnet"
  ip_cidr_range            = "10.40.10.0/24"
  region                   = var.region
  network                  = google_compute_network.main.id
  private_ip_google_access = true
}

resource "google_compute_subnetwork" "south" {
  project                  = var.project_id
  name                     = "${local.name_prefix}-south-subnet"
  ip_cidr_range            = "10.40.20.0/24"
  region                   = var.region
  network                  = google_compute_network.main.id
  private_ip_google_access = true
}

resource "google_compute_global_address" "private_service_range" {
  project       = var.project_id
  name          = "${local.name_prefix}-psa-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  address       = "10.41.0.0"
  prefix_length = 20
  network       = google_compute_network.main.id
}

resource "google_service_networking_connection" "private_vpc_connection" {
  network                 = google_compute_network.main.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.private_service_range.name]

  depends_on = [google_project_service.apis["servicenetworking.googleapis.com"]]
}

# Tag-scoped egress firewall rules for Direct VPC Egress workloads.
resource "google_compute_firewall" "allow_postgres_egress" {
  project     = var.project_id
  name        = "${local.name_prefix}-allow-postgres-egress"
  network     = google_compute_network.main.name
  direction   = "EGRESS"
  priority    = 1000
  description = "Allow PostgreSQL (5432) egress from tagged Cloud Run workloads to Cloud SQL PSA range"

  target_tags        = ["mcp-db-client"]
  destination_ranges = ["10.41.0.0/20"]

  allow {
    protocol = "tcp"
    ports    = ["5432"]
  }
}

resource "google_compute_firewall" "allow_redis_egress" {
  count       = var.enable_redis ? 1 : 0
  project     = var.project_id
  name        = "${local.name_prefix}-allow-redis-egress"
  network     = google_compute_network.main.name
  direction   = "EGRESS"
  priority    = 1005
  description = "Allow Memorystore Redis/TLS (6378, 6379) egress from tagged Gateway workloads to PSA range"

  target_tags        = ["mcp-redis-client"]
  destination_ranges = ["10.41.0.0/20"]

  allow {
    protocol = "tcp"
    ports    = ["6378", "6379"]
  }
}

resource "google_compute_firewall" "allow_https_egress" {
  project     = var.project_id
  name        = "${local.name_prefix}-allow-https-egress"
  network     = google_compute_network.main.name
  direction   = "EGRESS"
  priority    = 1010
  description = "Allow HTTPS (443) egress for Private Google Access, internal Cloud Run invocation, and Vertex AI"

  target_tags        = ["mcp-https-egress"]
  destination_ranges = ["0.0.0.0/0"]

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

# Optional Cloud Router & Cloud NAT (disabled by default to minimize idle costs).
resource "google_compute_router" "nat_router" {
  count   = var.enable_cloud_nat ? 1 : 0
  project = var.project_id
  name    = "${local.name_prefix}-router"
  region  = var.region
  network = google_compute_network.main.id
}

resource "google_compute_router_nat" "nat" {
  count                              = var.enable_cloud_nat ? 1 : 0
  project                            = var.project_id
  name                               = "${local.name_prefix}-nat"
  router                             = google_compute_router.nat_router[0].name
  region                             = var.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"
}
