# Starts the agent-worker job. A Cloud Run job never runs on its own: without this trigger,
# queued incidents and approved resumes would wait forever. Each execution drains the queue and
# exits after 60 idle seconds; overlapping executions are safe because jobs are leased.

resource "google_service_account" "worker_scheduler" {
  count        = var.enable_cloud_run_services ? 1 : 0
  project      = var.project_id
  account_id   = "${local.sa_prefix}-sch-sa"
  display_name = "${local.name_prefix} Agent Worker Scheduler Service Account"

  depends_on = [google_project_service.apis["iam.googleapis.com"]]
}

resource "google_cloud_run_v2_job_iam_member" "scheduler_runs_worker" {
  count    = var.enable_cloud_run_services ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_job.agent_worker[0].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.worker_scheduler[0].email}"
}

resource "google_cloud_scheduler_job" "agent_worker" {
  count            = var.enable_cloud_run_services ? 1 : 0
  project          = var.project_id
  region           = var.region
  name             = "${local.name_prefix}-agent-worker"
  description      = "Runs the agent-worker job so queued triage and resume jobs are processed."
  schedule         = var.worker_schedule
  time_zone        = "Etc/UTC"
  attempt_deadline = "60s"

  http_target {
    http_method = "POST"
    uri         = "https://run.googleapis.com/v2/${google_cloud_run_v2_job.agent_worker[0].id}:run"

    oauth_token {
      service_account_email = google_service_account.worker_scheduler[0].email
    }
  }

  depends_on = [
    google_project_service.apis["cloudscheduler.googleapis.com"],
    google_cloud_run_v2_job_iam_member.scheduler_runs_worker,
  ]
}
