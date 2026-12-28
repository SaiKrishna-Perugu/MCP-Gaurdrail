# Google Cloud Run + Cloud SQL + Secret Manager Deployment (`infra/terraform-gcp/`)

`mcp-guardrail` supports a cloud-native, scale-to-zero Google Cloud deployment in [`infra/terraform-gcp/`](../infra/terraform-gcp/main.tf) alongside the existing AWS ECS Fargate + Dual-RDS blueprint in [`infra/terraform/`](../infra/terraform/main.tf).

---

## 1. Architecture & Zero-Trust Controls

```mermaid
flowchart LR
    Operator["Operator / Approver / CLI"] -- "HTTPS /mcp & /v1/* (Bearer JWT)" --> GW
    Worker["Cloud Run Job: agent-worker (Vertex AI ADC)"] -- "HTTPS + Bearer JWT" --> GW
    Worker -- "Direct VPC Egress (PRIVATE_RANGES_ONLY) + ?sslmode=require" --> CSQL

    subgraph North["North Plane"]
        GW["Cloud Run Service: gateway (:8000, INGRESS_TRAFFIC_ALL)"]
    end

    subgraph South["South Plane (INGRESS_TRAFFIC_INTERNAL_ONLY)"]
        Logs["logs-server (:8001)"]
        GitHub["github-server (:8002)"]
        Runbooks["runbooks-server (:8003)"]
        Migrate["Cloud Run Job: migrate (alembic upgrade head)"]
        CSQL["Private Cloud SQL PostgreSQL 16 + pgvector (10.41.0.0/20 PSA, ENCRYPTED_ONLY)"]
    end

    GW -- "X-Serverless-Authorization (GCP OIDC ID Token) + X-Gateway-Service-Token" --> Logs
    GW -- "X-Serverless-Authorization (GCP OIDC ID Token) + X-Gateway-Service-Token" --> GitHub
    GW -- "X-Serverless-Authorization (GCP OIDC ID Token) + X-Gateway-Service-Token" --> Runbooks
    GW -- "Direct VPC Egress (ALL_TRAFFIC) + ?ssl=require" --> CSQL
    Runbooks -- "Direct VPC Egress (ALL_TRAFFIC) + ?ssl=require" --> CSQL
    Migrate -- "Direct VPC Egress (ALL_TRAFFIC)" --> CSQL
```

### Dual-Layer South Service Authentication (OIDC + Service Token)

1. **Cloud Run IAM Layer (`X-Serverless-Authorization`):** The three south MCP servers (`logs-server`, `github-server`, `runbooks-server`) are deployed with `ingress = "INGRESS_TRAFFIC_INTERNAL_ONLY"` and grant `roles/run.invoker` strictly to `gateway-sa`. When `MCP_USE_GCP_ID_TOKEN=true`, `DownstreamClientManager` uses `GcpIdTokenCache` to fetch a per-audience OIDC ID token from the GCP metadata server (`audience = "https://<service>-<project_number>.<region>.run.app"`, origin only without `/mcp`) and sends it in `X-Serverless-Authorization: Bearer <oidc_token>`.
2. **Application Service-Token Layer (`X-Gateway-Service-Token`):** Each south server's `ServiceTokenAuthMiddleware` validates `X-Gateway-Service-Token` via `hmac.compare_digest` before dispatching `/mcp`.
3. **DNS Rebinding Protection (`MCP_ALLOWED_HOSTS`):** `default_transport_security_settings()` appends `MCP_ALLOWED_HOSTS` (populated deterministically in Terraform as `<service>-<project_number>.<region>.run.app` and `<host>:*`) while preserving `DEFAULT_ALLOWED_HOSTS`.

---

## 2. AWS vs. GCP Feature Parity

| Capability | AWS (`infra/terraform/`) | Google Cloud (`infra/terraform-gcp/`) |
| :--- | :--- | :--- |
| **Compute** | ECS Fargate (5 always-on services) | Cloud Run v2 Services (HA defaults: Gateway `min=2, max=6`; south servers `min=1, max=4`) + Cloud Run v2 Jobs (`migrate`, `agent-worker`) |
| **Container Registry** | Amazon ECR + PrivateLink VPC Endpoints | Artifact Registry (`DOCKER`) |
| **Network Isolation** | `public`, `north_private`, `south_isolated` (no NAT) | Custom VPC (`north` `10.40.10.0/24`, `south` `10.40.20.0/24`) + Direct VPC Egress + tag-scoped firewall (`5432`, `6378-6379` when Redis enabled, `443`) + optional Cloud NAT (`enable_cloud_nat = false`) |
| **South Service Auth** | Cloud Map private DNS + SG + `X-Gateway-Service-Token` | `INGRESS_TRAFFIC_INTERNAL_ONLY` + `roles/run.invoker` (`X-Serverless-Authorization`) + `X-Gateway-Service-Token` |
| **Database** | Dual KMS-encrypted RDS PostgreSQL 16.4 (`rds.force_ssl=1`) | Private-IP Cloud SQL PostgreSQL 16 (`pgvector`, `ENCRYPTED_ONLY`, `REGIONAL` HA, 14 retained backups + PITR, `separate_checkpoint_instance` toggle) |
| **Distributed State (Optional)** | ElastiCache Redis | Opt-in Memorystore for Redis (`enable_redis = true`, `STANDARD_HA`, `REDIS_7_0`, `SERVER_AUTHENTICATION` TLS + AUTH) |
| **Secrets** | 15 KMS-encrypted Secrets Manager containers | 14 Secret Manager containers populated out-of-band via `scripts/gcp_bootstrap_secrets.py` |
| **LLM Inference** | `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` | Vertex AI via ADC (`GEMINI_USE_VERTEXAI=true`, `GEMINI_USE_ADC=true`, `roles/aiplatform.user`) + optional Anthropic fallback |

---

## 3. Production HA Sizing vs. Low-Cost Dev/Sandbox Overrides

The Terraform blueprint defaults to **production HA** sizing (`cloudsql_tier = "db-custom-2-4096"`, `cloudsql_availability_type = "REGIONAL"`, `cloudsql_disk_gb = 20`, `cloudsql_retained_backups = 14`, `gateway_min_instances = 2` / `max = 6`, `mcp_server_min_instances = 1` / `max = 4`, `ready_require_all_downstream = true`).

### Low-Cost Staging (~$15–$20/month)

[`staging.tfvars`](../infra/terraform-gcp/staging.tfvars) holds a small configuration for tests and demos, not for production or load tests:

```powershell
.\scripts\deploy_gcp.ps1 -ProjectId "my-gcp-project-id" -Environment staging -VarFile staging.tfvars
```

| Resource | Staging configuration | Estimated monthly cost |
| :--- | :--- | ---: |
| **Cloud SQL PostgreSQL 16** | `db-f1-micro`, zonal, 10 GB SSD | ~$9.50 |
| **Cloud Run** | Scale to zero, billed per request, worker every 15 minutes | ~$5, mostly the worker (about 3 minutes per run) |
| **Artifact Registry, Secret Manager, storage** | One image, small buckets | ~$1–$5 |

Model usage is extra. Two settings matter most for cost:

- `worker_schedule`: each worker run idles for 60 seconds, so the default of every minute keeps one instance running around the clock (~$50/month).
- `gateway_cpu_always_allocated`: `true` (default) also bills the Gateway between requests (~$50/month per running instance).

> Enabling `separate_checkpoint_instance = true` adds a second Cloud SQL instance, and enabling `enable_cloud_nat = true` (needed only if the gateway must call an outside service, such as a sign-in provider other than Google) adds Cloud NAT hourly + per-GB charges.

### Agent worker schedule and alerts

- Cloud Scheduler starts the `agent-worker` job on `worker_schedule` (default: every minute). Each run drains the queue and exits after 60 idle seconds. A slower schedule costs less but makes new incidents and approved writes wait longer.
- Set `alert_email` to create Cloud Monitoring alerts for Gateway 5xx responses and failed worker runs.
- Live GitHub and Datadog backends do not need Cloud NAT: the GitHub and logs servers are not attached to the VPC, so they use Cloud Run's own internet access.

### Sign-in for people

Set `oidc_client_id` and `oidc_email_roles` to let people sign in to `/ui` with Google. Store the client secret first: see [Using the gateway](using-the-gateway.md#let-people-sign-in-with-google).

### Alerts from PagerDuty

Set `pagerduty_enabled` and `pagerduty_services` to let PagerDuty start the agent. Store the signing secret first: see [Using the gateway](using-the-gateway.md#start-the-agent-from-pagerduty).

### ServiceNow and email

Set `servicenow_enabled` or `email_enabled`, with their settings, to bring in ServiceNow incidents and to email approvals and reports. The agent worker makes these calls because it has internet access, so no Cloud NAT is needed. Store the secrets first: see [Using the gateway](using-the-gateway.md#check-servicenow-and-email).

### Optional Memorystore for Redis (`enable_redis = true`)

To enable distributed Redis rate limiting and circuit breaking across Gateway replicas (`RATE_LIMIT_BACKEND=redis`, `CIRCUIT_BREAKER_BACKEND=redis`):

1. Set `enable_redis = true` (defaults: `redis_tier = "STANDARD_HA"`, `redis_memory_size_gb = 1`, `redis_auth_enabled = true`, `transit_encryption_mode = "SERVER_AUTHENTICATION"`).
2. Memorystore provisions in Private Service Access (`10.41.0.0/20`) and Terraform attaches the `mcp-redis-client` egress firewall tag (`TCP 6378, 6379`) and `roles/secretmanager.secretAccessor` on `<prefix>-redis-url` **only** to `gateway-sa`.
3. Populate `<prefix>-redis-url` out-of-band in Secret Manager (Terraform never outputs `auth_string`). Because `transit_encryption_mode = "SERVER_AUTHENTICATION"` uses a Memorystore-managed TLS CA, use `rediss://:<AUTH_STRING>@<REDIS_HOST>:<REDIS_PORT>/0?ssl_cert_reqs=required` with the Memorystore Server CA certificate mounted/configured in `ssl_ca_certs` (or verify the CA bundle in your container image).

### `/readyz` Probe Behavior

Cloud Run's startup probe on `gateway` targets `/readyz` (`port 8000`). With `READY_REQUIRE_ALL_DOWNSTREAM = true`, `/readyz` returns HTTP `200` only when PostgreSQL, Redis (if `RATE_LIMIT_BACKEND=redis` and fail-closed), and all three south MCP servers (`logs`, `github`, `runbooks`) have completed tool discovery and passed `/healthz`. Set `ready_require_all_downstream = false` only during degraded-mode maintenance if partial south availability is acceptable.

---

## 4. Database Isolation Hardening (`cloudsqlsuperuser` vs. Dedicated Instance)

Cloud SQL gives every user created through its API the `cloudsqlsuperuser` admin role, and by default (`separate_checkpoint_instance = false`) `mcp_guardrail` and `mcp_checkpoint` share one instance.

1. **Runtime logins (automated by `deploy_gcp.ps1`):** migrations grant `mcp_gateway`, `mcp_runbooks` and `mcp_checkpoint` only the access they need, then the admin role is removed from all three. For a manual deployment, run this after the migration job:
   ```bash
   uv run python scripts/gcp_bootstrap_secrets.py --restrict-db-users \
     --project-id my-gcp-project-id --cloudsql-instance mcp-guardrail-prod-pg16
   ```
   `mcp_migrate` keeps the role because it creates extensions and tables; only the migration job uses it.
2. **Physical Instance Isolation Upgrade Path:**
   Set `separate_checkpoint_instance = true` in `terraform.tfvars` to provision a dedicated second Cloud SQL instance (`mcp-guardrail-prod-checkpoint-pg16`) exclusively for `agent-worker`. Re-run `scripts/gcp_bootstrap_secrets.py` with `--checkpoint-db-host <checkpoint_cloudsql_private_ip>` so `checkpoint-database-url` points to the isolated instance.

---

## 5. Staged Deployment Commands

Because Cloud Run services validate Secret Manager secret versions (`latest`) at deploy time and `gateway` references the internal `.uri` of the three south servers, deploy in three stages (automated by [`scripts/deploy_gcp.ps1`](../scripts/deploy_gcp.ps1)):

### Automated PowerShell Deployment (Windows PowerShell 5.1+)

```powershell
.\scripts\deploy_gcp.ps1 -ProjectId "my-gcp-project-id" -Region "us-central1" -ImageTag "v0.1.0"
```

### Manual Staged Deployment

```bash
# 1. Authenticate & enable APIs
gcloud auth login
gcloud config set project my-gcp-project-id

# 2. Stage 1: VPC, Artifact Registry, Cloud SQL, Secret Manager containers, IAM
cd infra/terraform-gcp
terraform init -backend-config=backend.hcl   # copy backend.hcl.example first
terraform apply \
  -var="project_id=my-gcp-project-id" \
  -var="container_image=us-central1-docker.pkg.dev/my-gcp-project-id/mcp-guardrail/mcp-guardrail:v0.1.0" \
  -var="enable_migrate_job=false" \
  -var="enable_cloud_run_services=false"

# 3. Build & push container image to Artifact Registry
gcloud auth configure-docker us-central1-docker.pkg.dev
docker build -t us-central1-docker.pkg.dev/my-gcp-project-id/mcp-guardrail/mcp-guardrail:v0.1.0 ../..
docker push us-central1-docker.pkg.dev/my-gcp-project-id/mcp-guardrail/mcp-guardrail:v0.1.0

# 4. Create Cloud SQL users (mcp_gateway, mcp_checkpoint) & populate Secret Manager out-of-band
GW_IP=$(terraform output -raw cloudsql_private_ip)
CP_IP=$(terraform output -raw checkpoint_cloudsql_private_ip)
uv run python ../../scripts/gcp_bootstrap_secrets.py \
  --project-id my-gcp-project-id \
  --cloudsql-instance mcp-guardrail-prod-pg16 \
  --gateway-db-host "$GW_IP" \
  --checkpoint-db-host "$CP_IP"

# 5. Stage 2: Create & run Alembic migration job
terraform apply \
  -var="project_id=my-gcp-project-id" \
  -var="container_image=us-central1-docker.pkg.dev/my-gcp-project-id/mcp-guardrail/mcp-guardrail:v0.1.0" \
  -var="enable_migrate_job=true" \
  -var="enable_cloud_run_services=false"

gcloud run jobs execute mcp-guardrail-prod-migrate --region us-central1 --wait
uv run python ../../scripts/gcp_bootstrap_secrets.py --restrict-db-users \
  --project-id my-gcp-project-id --cloudsql-instance mcp-guardrail-prod-pg16

# 6. Stage 3: Deploy south MCP servers, north Gateway, and agent-worker job
terraform apply \
  -var="project_id=my-gcp-project-id" \
  -var="container_image=us-central1-docker.pkg.dev/my-gcp-project-id/mcp-guardrail/mcp-guardrail:v0.1.0" \
  -var="enable_migrate_job=true" \
  -var="enable_cloud_run_services=true"
```

---

## 6. Smoke Tests, Pause & Teardown

### Live HTTPS Smoke Tests

```bash
GATEWAY_URL=$(terraform -chdir=infra/terraform-gcp output -raw gateway_url)
curl -sf "$GATEWAY_URL/health"   # Cloud Run reserves some paths ending in "z"
curl -sf -o /dev/null -w "%{http_code}\n" "$GATEWAY_URL/ui"
```

### Pause & Teardown

- **Pause compute costs:** Cloud Run services automatically scale to `0` when idle (`$0/month`). To pause Cloud SQL billing between demos, stop the instance:
  ```bash
  gcloud sql instances patch mcp-guardrail-prod-pg16 --activation-policy=NEVER
  ```
  Re-enable with `--activation-policy=ALWAYS`.
- **Full teardown:** Disable deletion protection first, then destroy:
  ```bash
  cd infra/terraform-gcp
  terraform apply \
    -var="project_id=my-gcp-project-id" \
    -var="container_image=us-central1-docker.pkg.dev/my-gcp-project-id/mcp-guardrail/mcp-guardrail:v0.1.0" \
    -var="cloudsql_deletion_protection=false" \
    -var="cloud_run_deletion_protection=false"
  terraform destroy \
    -var="project_id=my-gcp-project-id" \
    -var="container_image=us-central1-docker.pkg.dev/my-gcp-project-id/mcp-guardrail/mcp-guardrail:v0.1.0" \
    -var="cloudsql_deletion_protection=false" \
    -var="cloud_run_deletion_protection=false"
  ```
