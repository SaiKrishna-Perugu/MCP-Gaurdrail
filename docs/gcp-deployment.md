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
| **Compute** | ECS Fargate (5 always-on services) | Cloud Run v2 Services (`min=0, max=2`) + Cloud Run v2 Jobs (`migrate`, `agent-worker`) |
| **Container Registry** | Amazon ECR + PrivateLink VPC Endpoints | Artifact Registry (`DOCKER`) |
| **Network Isolation** | `public`, `north_private`, `south_isolated` (no NAT) | Custom VPC (`north` `10.40.10.0/24`, `south` `10.40.20.0/24`) + Direct VPC Egress + tag-scoped firewall (`5432`, `443`) + optional Cloud NAT (`enable_cloud_nat = false`) |
| **South Service Auth** | Cloud Map private DNS + SG + `X-Gateway-Service-Token` | `INGRESS_TRAFFIC_INTERNAL_ONLY` + `roles/run.invoker` (`X-Serverless-Authorization`) + `X-Gateway-Service-Token` |
| **Database** | Dual KMS-encrypted RDS PostgreSQL 16.4 (`rds.force_ssl=1`) | Private-IP Cloud SQL PostgreSQL 16 (`pgvector`, `ENCRYPTED_ONLY`, PITR, `separate_checkpoint_instance` toggle) |
| **Secrets** | 15 KMS-encrypted Secrets Manager containers | 14 Secret Manager containers populated out-of-band via `scripts/gcp_bootstrap_secrets.py` |
| **LLM Inference** | `ANTHROPIC_API_KEY` / `GEMINI_API_KEY` | Vertex AI via ADC (`GEMINI_USE_VERTEXAI=true`, `GEMINI_USE_ADC=true`, `roles/aiplatform.user`) + optional Anthropic fallback |

---

## 3. Estimated Idle Cost (~$9–$12/month)

| Resource | Configuration | Estimated Idle Monthly Cost |
| :--- | :--- | ---: |
| **Cloud Run v2 (`gateway`, 3 MCP servers, 2 jobs)** | `min_instance_count = 0` (scale-to-zero) | $0.00 |
| **Cloud SQL PostgreSQL 16 (`postgres`)** | `db-f1-micro`, Zonal, 10 GB PD-SSD, private IP | ~$9.00 – $11.00 |
| **Cloud NAT (`enable_cloud_nat = false`)** | Disabled by default (`mock` mode uses Private Google Access) | $0.00 |
| **Artifact Registry & Secret Manager** | Single image + 14 secret containers | ~$0.20 – $1.00 |
| **Total Idle Baseline** | | **~$9 – $12 / month** |

> Enabling `separate_checkpoint_instance = true` adds a second Cloud SQL instance (~$9–$11/mo at `db-f1-micro`), and enabling `enable_cloud_nat = true` (needed only when running live SaaS connectors such as GitHub/Datadog/OpenSearch from VPC-egress services) adds Cloud NAT hourly + per-GB charges.

---

## 4. Database Isolation Hardening (`cloudsqlsuperuser` vs. Dedicated Instance)

Cloud SQL PostgreSQL grants newly created roles `cloudsqlsuperuser` membership by default when created via the Cloud SQL Admin API, and in the default cost-optimized topology (`separate_checkpoint_instance = false`), `mcp_guardrail` and `mcp_checkpoint` share one Cloud SQL instance.

To harden role isolation between the LangGraph checkpointer (`mcp_checkpoint`) and the Gateway security ledger (`mcp_guardrail`):

1. **Logical Database Hardening (Single-Instance Mode):**
   Print and execute the non-secret SQL statements as an admin role (`postgres`):
   ```bash
   uv run python scripts/gcp_bootstrap_secrets.py --emit-sql-hardening
   ```
   Output:
   ```sql
   REVOKE ALL ON DATABASE mcp_guardrail FROM PUBLIC, mcp_checkpoint;
   GRANT ALL PRIVILEGES ON DATABASE mcp_checkpoint TO mcp_checkpoint;
   ```
   Additionally, in Cloud SQL `postgres` superuser sessions, consider revoking `cloudsqlsuperuser` from `mcp_checkpoint` if your operational policy requires strict least-privilege at the SQL role level.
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
terraform init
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
  --gateway-db-host "$GW_IP" \
  --checkpoint-db-host "$CP_IP"

# 5. Stage 2: Create & run Alembic migration job
terraform apply \
  -var="project_id=my-gcp-project-id" \
  -var="container_image=us-central1-docker.pkg.dev/my-gcp-project-id/mcp-guardrail/mcp-guardrail:v0.1.0" \
  -var="enable_migrate_job=true" \
  -var="enable_cloud_run_services=false"

gcloud run jobs execute mcp-guardrail-prod-migrate --region us-central1 --wait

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
curl -sf "$GATEWAY_URL/healthz"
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
