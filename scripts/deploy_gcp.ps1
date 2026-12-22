<#
.SYNOPSIS
    Staged deployment script for MCP-Guardrail on Google Cloud Run + Cloud SQL + Secret Manager.
.DESCRIPTION
    Windows PowerShell 5.1 compatible staged deployer:
      1. Enables required GCP APIs
      2. Builds & pushes container image to Artifact Registry (unless -SkipBuild)
      3. Terraform Stage 1: VPC, Artifact Registry, Cloud SQL, Secret Manager containers, IAM
      4. Bootstraps Secret Manager versions via scripts/gcp_bootstrap_secrets.py
      5. Terraform Stage 2: Alembic Cloud Run v2 migrate job
      6. Executes Alembic migration job (`gcloud run jobs execute ... --wait`)
      7. Terraform Stage 3: Full apply (Cloud Run services + agent-worker job)
      8. Runs live HTTPS smoke tests against /healthz and /ui
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ProjectId,

    [string]$Region = "us-central1",

    [string]$ImageTag = "v0.1.0",

    [switch]$AutoApprove,

    [switch]$SkipBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$TfDir = Join-Path $RepoRoot "infra\terraform-gcp"
$ProjectName = "mcp-guardrail"
$Environment = "prod"
$NamePrefix = "$ProjectName-$Environment"
$ImageUri = "$Region-docker.pkg.dev/$ProjectId/$ProjectName/${ProjectName}:$ImageTag"

function Assert-LastExitCode {
    param([string]$StepName)
    if ($LASTEXITCODE -ne 0) {
        throw "Step '$StepName' failed with exit code $LASTEXITCODE."
    }
}

function Invoke-Terraform {
    param([string[]]$TfArgs)
    $tfCmd = Get-Command terraform -ErrorAction SilentlyContinue
    if ($null -ne $tfCmd) {
        Push-Location $TfDir
        try {
            & terraform @TfArgs
            Assert-LastExitCode "terraform $($TfArgs -join ' ')"
        }
        finally {
            Pop-Location
        }
        return
    }

    $gcloudConfigDir = Join-Path $env:APPDATA "gcloud"
    $dockerArgs = @(
        "run", "--rm",
        "-v", "${TfDir}:/work",
        "-w", "/work"
    )
    if (Test-Path $gcloudConfigDir) {
        $dockerArgs += @("-v", "${gcloudConfigDir}:/root/.config/gcloud:ro")
    }
    $dockerArgs += @("hashicorp/terraform:1.9.8")
    $dockerArgs += $TfArgs
    & docker @dockerArgs
    Assert-LastExitCode "docker terraform $($TfArgs -join ' ')"
}

Write-Host "==> [1/8] Enabling required GCP APIs on project $ProjectId..." -ForegroundColor Cyan
$apis = @(
    "run.googleapis.com",
    "sqladmin.googleapis.com",
    "secretmanager.googleapis.com",
    "artifactregistry.googleapis.com",
    "compute.googleapis.com",
    "servicenetworking.googleapis.com",
    "iam.googleapis.com",
    "aiplatform.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "logging.googleapis.com"
)
& gcloud services enable @apis --project $ProjectId
Assert-LastExitCode "gcloud services enable"

if (-not $SkipBuild) {
    Write-Host "==> [2/8] Ensuring Artifact Registry repository & pushing $ImageUri..." -ForegroundColor Cyan
    & gcloud artifacts repositories describe $ProjectName --location $Region --project $ProjectId 2>$null
    if ($LASTEXITCODE -ne 0) {
        & gcloud artifacts repositories create $ProjectName `
            --repository-format=docker `
            --location=$Region `
            --project=$ProjectId `
            --description="Docker repository for mcp-guardrail"
        Assert-LastExitCode "gcloud artifacts repositories create"
    }

    & gcloud auth configure-docker "$Region-docker.pkg.dev" --quiet
    Assert-LastExitCode "gcloud auth configure-docker"

    & docker build -t $ImageUri $RepoRoot
    Assert-LastExitCode "docker build"

    & docker push $ImageUri
    Assert-LastExitCode "docker push"
}
else {
    Write-Host "==> [2/8] Skipping Docker build/push (-SkipBuild)." -ForegroundColor Yellow
}

$CommonVars = @(
    "-var=project_id=$ProjectId",
    "-var=region=$Region",
    "-var=project_name=$ProjectName",
    "-var=environment=$Environment",
    "-var=container_image=$ImageUri"
)
$ApproveFlag = @()
if ($AutoApprove) {
    $ApproveFlag = @("-auto-approve")
}

Write-Host "==> [3/8] Terraform init & Stage 1 apply (VPC, Cloud SQL, Secret containers, IAM)..." -ForegroundColor Cyan
Invoke-Terraform -TfArgs @("init")
Invoke-Terraform -TfArgs (@("apply") + $CommonVars + @("-var=enable_migrate_job=false", "-var=enable_cloud_run_services=false") + $ApproveFlag)

$GatewayDbIp = ""
$CheckpointDbIp = ""
Push-Location $TfDir
try {
    $tfCmd = Get-Command terraform -ErrorAction SilentlyContinue
    if ($null -ne $tfCmd) {
        $GatewayDbIp = (& terraform output -raw cloudsql_private_ip).Trim()
        Assert-LastExitCode "terraform output cloudsql_private_ip"
        $CheckpointDbIp = (& terraform output -raw checkpoint_cloudsql_private_ip).Trim()
        Assert-LastExitCode "terraform output checkpoint_cloudsql_private_ip"
    }
    else {
        $GatewayDbIp = (& docker run --rm -v "${TfDir}:/work" -w /work hashicorp/terraform:1.9.8 output -raw cloudsql_private_ip).Trim()
        Assert-LastExitCode "terraform output cloudsql_private_ip"
        $CheckpointDbIp = (& docker run --rm -v "${TfDir}:/work" -w /work hashicorp/terraform:1.9.8 output -raw checkpoint_cloudsql_private_ip).Trim()
        Assert-LastExitCode "terraform output checkpoint_cloudsql_private_ip"
    }
}
finally {
    Pop-Location
}

Write-Host "==> [4/8] Bootstrapping Secret Manager versions (never written to disk)..." -ForegroundColor Cyan
& uv run python (Join-Path $RepoRoot "scripts\gcp_bootstrap_secrets.py") `
    --project-id $ProjectId `
    --prefix $NamePrefix `
    --gateway-db-host $GatewayDbIp `
    --checkpoint-db-host $CheckpointDbIp `
    --skip-existing
Assert-LastExitCode "gcp_bootstrap_secrets.py"

Write-Host "==> Note: Ensure Cloud SQL roles (mcp_gateway, mcp_checkpoint) exist and run SQL hardening:" -ForegroundColor Yellow
& uv run python (Join-Path $RepoRoot "scripts\gcp_bootstrap_secrets.py") --emit-sql-hardening
Assert-LastExitCode "gcp_bootstrap_secrets.py --emit-sql-hardening"

Write-Host "==> [5/8] Terraform Stage 2 apply (Alembic migrate Cloud Run Job)..." -ForegroundColor Cyan
Invoke-Terraform -TfArgs (@("apply") + $CommonVars + @("-var=enable_migrate_job=true", "-var=enable_cloud_run_services=false") + $ApproveFlag)

Write-Host "==> [6/8] Executing Alembic database migration job..." -ForegroundColor Cyan
& gcloud run jobs execute "$NamePrefix-migrate" --region $Region --project $ProjectId --wait
Assert-LastExitCode "gcloud run jobs execute migrate"

Write-Host "==> [7/8] Terraform Stage 3 full apply (Cloud Run services + agent-worker job)..." -ForegroundColor Cyan
Invoke-Terraform -TfArgs (@("apply") + $CommonVars + @("-var=enable_migrate_job=true", "-var=enable_cloud_run_services=true") + $ApproveFlag)

$GatewayUrl = ""
$tfCmd = Get-Command terraform -ErrorAction SilentlyContinue
if ($null -ne $tfCmd) {
    Push-Location $TfDir
    try {
        $GatewayUrl = (& terraform output -raw gateway_url).Trim()
        Assert-LastExitCode "terraform output gateway_url"
    }
    finally {
        Pop-Location
    }
}
else {
    $GatewayUrl = (& docker run --rm -v "${TfDir}:/work" -w /work hashicorp/terraform:1.9.8 output -raw gateway_url).Trim()
    Assert-LastExitCode "terraform output gateway_url"
}

Write-Host "==> [8/8] Running live HTTPS smoke tests against $GatewayUrl..." -ForegroundColor Cyan
$healthResp = Invoke-RestMethod -Uri "$GatewayUrl/healthz" -Method Get -TimeoutSec 30
if ($healthResp.status -ne "ok") {
    throw "Gateway /healthz smoke test failed: $($healthResp | ConvertTo-Json -Compress)"
}
$uiResp = Invoke-WebRequest -Uri "$GatewayUrl/ui" -Method Get -TimeoutSec 30 -UseBasicParsing
if ($uiResp.StatusCode -ne 200) {
    throw "Gateway /ui smoke test returned status $($uiResp.StatusCode)."
}

Write-Host "Deployment & smoke tests succeeded! Gateway URL: $GatewayUrl" -ForegroundColor Green
