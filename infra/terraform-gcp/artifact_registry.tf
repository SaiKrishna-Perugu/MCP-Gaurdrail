resource "google_artifact_registry_repository" "docker" {
  project       = var.project_id
  location      = var.region
  repository_id = var.project_name
  description   = "Docker repository for ${local.name_prefix} container images"
  format        = "DOCKER"
  labels        = local.common_labels

  depends_on = [google_project_service.apis["artifactregistry.googleapis.com"]]
}
