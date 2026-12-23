# Delivery Security & Release Hardening

This guide documents the CI supply-chain controls, `main` branch protection automation, and remote Terraform state backend setup for **MCP-Guardrail**.

---

## 1. GitHub `main` Branch Protection

All pull requests targeting `main` must pass every CI status check and at least one human code review before merge.

### Automated Setup (`scripts/configure_branch_protection.py`)

Preview the exact GitHub REST API payload safely without making network calls (default `--dry-run` mode):

```bash
uv run python scripts/configure_branch_protection.py --owner <ORG_OR_USER> --repo MCP-Guardrail
```

Apply branch protection to `main` (requires a `GITHUB_TOKEN` with `repo` / `Administration: write` scope):

```bash
export GITHUB_TOKEN="<your-github-token>"
uv run python scripts/configure_branch_protection.py --owner <ORG_OR_USER> --repo MCP-Guardrail --apply
```

The script enforces:
- **Required status checks (strict up-to-date branch required):**
  1. `Lint & Typecheck`
  2. `Tests & Adversarial Eval Harness`
  3. `Semgrep SAST & Secret Scan`
  4. `Terraform Validate`
  5. `Terraform GCP Validate`
  6. `Dependency & Container Scan`
- **Enforce admins (`enforce_admins: true`):** Repository administrators cannot bypass checks.
- **Pull request reviews:** `required_approving_review_count: 1`, `dismiss_stale_reviews: true`.
- **History & branch safety:** `required_linear_history: true`, `allow_force_pushes: false`, `allow_deletions: false`, `required_conversation_resolution: true`.

### GitHub UI Checklist (Manual Verification)

Under **Settings -> Branches -> Branch protection rules -> `main`**, verify:
- [x] Require a pull request before merging (minimum 1 approval)
- [x] Dismiss stale pull request approvals when new commits are pushed
- [x] Require status checks to pass before merging + Require branches to be up to date before merging
- [x] All 6 CI job names listed above are selected
- [x] Require conversation resolution before merging
- [x] Require linear history
- [x] Do not allow bypassing the above settings (`Include administrators`)
- [x] Block force pushes and deletions

---

## 2. CI Dependency & Container Image Scanning (Trivy)

The `Dependency & Container Scan` job (`dependency-and-image-scan` in `.github/workflows/ci.yml`) runs two Trivy vulnerability scans on every push and pull request to `main`:

1. **Filesystem & Lockfile Scan (`scan-type: fs`):**
   - Scans `uv.lock` and repository dependencies with `scanners: vuln`.
2. **Built Container Image Scan (`scan-type: image`):**
   - Builds `mcp-guardrail:ci` from `Dockerfile` and scans OS packages + bundled Python `.venv` dependencies.

### Vulnerability Gate Policy
- **Severities blocked:** `CRITICAL,HIGH`
- **Unfixed CVEs:** `ignore-unfixed: true` (prevents false-positive CI outages when upstream Debian/Python maintainers have not yet published a patch, while still surfacing them in advisory reviews).
- **Failure behavior:** `exit-code: "1"` fails the CI check and blocks merges to `main` whenever a fixable `HIGH` or `CRITICAL` CVE is detected.
- **Action pinning:** `aquasecurity/trivy-action` is pinned to its immutable 40-character commit SHA (`ed142fd0673e97e23eac54620cfb913e5ce36c25`) to prevent third-party GitHub Action tag hijacking.

---

## 3. Remote Terraform State Backends

Both `infra/terraform/main.tf` (AWS) and `infra/terraform-gcp/main.tf` (GCP) declare empty partial `backend` blocks (`backend "s3" {}` and `backend "gcs" {}`). This preserves CI compatibility with `terraform init -backend=false` while keeping environment-specific bucket names out of Git.

> **Never commit `backend.hcl`, `*.tfstate`, or `terraform.tfvars` to Git.**

### AWS S3 Backend Setup (`infra/terraform`)

Create a private, versioned, KMS/AES-256 encrypted S3 bucket with public access blocked:

```bash
export TF_STATE_BUCKET="my-org-mcp-guardrail-tfstate"
export AWS_REGION="us-east-1"

aws s3api create-bucket \
  --bucket "${TF_STATE_BUCKET}" \
  --region "${AWS_REGION}"

aws s3api put-bucket-versioning \
  --bucket "${TF_STATE_BUCKET}" \
  --versioning-configuration Status=Enabled

aws s3api put-bucket-encryption \
  --bucket "${TF_STATE_BUCKET}" \
  --server-side-encryption-configuration '{
    "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
  }'

aws s3api put-public-access-block \
  --bucket "${TF_STATE_BUCKET}" \
  --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

Configure and initialize (using Terraform `>= 1.10.5` for native S3 `use_lockfile = true`):

```bash
cd infra/terraform
cp backend.hcl.example backend.hcl
# Edit backend.hcl with your real bucket name
terraform init -backend-config=backend.hcl
```

### GCP GCS Backend Setup (`infra/terraform-gcp`)

Create a private, versioned GCS bucket with uniform bucket-level access and public access prevention:

```bash
export PROJECT_ID="my-gcp-project-id"
export TF_STATE_BUCKET="my-org-mcp-guardrail-tfstate"
export REGION="us-central1"

gcloud storage buckets create "gs://${TF_STATE_BUCKET}" \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --uniform-bucket-level-access \
  --public-access-prevention

gcloud storage buckets update "gs://${TF_STATE_BUCKET}" \
  --versioning
```

Configure and initialize:

```bash
cd infra/terraform-gcp
cp backend.hcl.example backend.hcl
# Edit backend.hcl with your real bucket name
terraform init -backend-config=backend.hcl
```

### Migrating Existing Local State to Remote Backend

If an environment previously ran with local `terraform.tfstate`, migrate it into the configured remote backend and then remove the local state files from disk:

```bash
terraform init -backend-config=backend.hcl -migrate-state
```
