# Disaster Recovery Runbook: Backup, Restore & Rollback

This runbook documents recovery objectives, managed PostgreSQL snapshot/PITR restore procedures, logical backup/restore verification via [`scripts/dr_drill.py`](../../scripts/dr_drill.py), Alembic schema rollback, and Cloud Run / ECS application traffic rollback for `mcp-guardrail`.

---

## 1. Recovery Objectives (RTO / RPO)

| Metric | Production Target | Mechanism |
| :--- | :--- | :--- |
| **RPO (Recovery Point Objective)** | **<= 5 minutes** | Cloud SQL PostgreSQL 16 PITR (`transaction_log_retention_days = 7`, `retained_backups = 14`) or AWS RDS automated backups + WAL archiving |
| **RTO (Recovery Time Objective)** | **<= 30 minutes** | Managed PITR clone / snapshot restore + Cloud Run traffic shift / ECS task rollback + automated post-restore verification |

> **Note:** Both `mcp_guardrail` (Gateway security ledger, approvals, audit chain, runbooks, job queue) and `mcp_checkpoint` (LangGraph worker state) are backed by PostgreSQL 16. Always prioritize restoring `mcp_guardrail` first and verifying `audit_events` hash-chain integrity before resuming `agent-worker`.

---

## 2. Managed PostgreSQL Restore Procedures

### A. Google Cloud SQL (PITR & Automated Backup Restore)

1. **List available backups:**
   ```bash
   gcloud sql backups list --instance=mcp-guardrail-prod-pg16
   ```
2. **Point-in-Time Recovery (PITR) to a new clone instance (non-destructive, recommended):**
   ```bash
   gcloud sql instances clone mcp-guardrail-prod-pg16 mcp-guardrail-prod-pg16-restored \
     --point-in-time="2026-12-23T12:00:00Z"
   ```
3. **Or restore an automated backup in-place (after draining gateway traffic):**
   ```bash
   gcloud sql backups restore <BACKUP_ID> \
     --restore-instance=mcp-guardrail-prod-pg16
   ```
4. If restoring to a new clone instance, update Secret Manager `gateway-database-url` out-of-band (never store credentials in Terraform HCL or stdout) and roll Gateway / Runbooks Cloud Run revisions to pick up the `latest` secret version.

### B. AWS RDS PostgreSQL (Snapshot & PITR Restore)

1. **Point-in-Time Recovery to a new RDS instance:**
   ```bash
   aws rds restore-db-instance-to-point-in-time \
     --source-db-instance-identifier mcp-guardrail-prod-pg \
     --target-db-instance-identifier mcp-guardrail-prod-pg-restored \
     --restore-time 2026-12-23T12:00:00Z
   ```
2. **Or restore from a manual/automated DB snapshot:**
   ```bash
   aws rds restore-db-instance-from-db-snapshot \
     --db-instance-identifier mcp-guardrail-prod-pg-restored \
     --db-snapshot-identifier <SNAPSHOT_ID>
   ```

### C. Logical Backup / Restore (`pg_dump` / `pg_restore`)

For portable cross-environment snapshots (excluding plaintext secrets):

```bash
# Custom-format compressed dump (preserves pgvector + tsvector + triggers)
pg_dump --format=custom --no-owner --no-acl --file=mcp_guardrail.dump "$PG_ADMIN_URL"

# Restore into a fresh database with pgvector enabled
pg_restore --clean --if-exists --no-owner --no-acl --dbname="$PG_TARGET_URL" mcp_guardrail.dump
```

---

## 3. Application-Level DR Drill & Verification (`scripts/dr_drill.py`)

[`scripts/dr_drill.py`](../../scripts/dr_drill.py) provides deterministic, checksummed JSON export/restore across all ORM tables in FK-safe order (`Base.metadata.sorted_tables`) and verifies per-tenant `audit_events` cryptographic hash chains without logging database credentials.

```bash
# 1. Export checksummed backup (preserves microsecond UTC timestamps for audit hash verification)
uv run python scripts/dr_drill.py export \
  --database-url "$SOURCE_DATABASE_URL" \
  --output /tmp/mcp_guardrail_backup.json

# 2. Dry-run restore validation against a fresh migrated target DB
uv run python scripts/dr_drill.py restore \
  --database-url "$TARGET_DATABASE_URL" \
  --input /tmp/mcp_guardrail_backup.json \
  --dry-run

# 3. Execute verified restore (fails closed on checksum mismatch or non-empty target DB)
uv run python scripts/dr_drill.py restore \
  --database-url "$TARGET_DATABASE_URL" \
  --input /tmp/mcp_guardrail_backup.json

# 4. Verify all tenant audit hash chains
uv run python scripts/dr_drill.py verify-audit \
  --database-url "$TARGET_DATABASE_URL"

# 5. Read-only rollback readiness check
uv run python scripts/dr_drill.py rollback-check \
  --database-url "$TARGET_DATABASE_URL"
```

---

## 4. Schema & Application Rollback Procedures

### A. Cloud Run Revision Traffic Rollback (GCP)

1. List revisions for the gateway (or south MCP servers):
   ```bash
   gcloud run revisions list --service=mcp-guardrail-prod-gateway --region=us-central1
   ```
2. Route 100% of traffic back to the last known-good revision:
   ```bash
   gcloud run services update-traffic mcp-guardrail-prod-gateway \
     --region=us-central1 \
     --to-revisions=<PREVIOUS_REVISION>=100
   ```

### B. ECS Service Task-Definition Rollback (AWS)

```bash
aws ecs update-service \
  --cluster mcp-guardrail-prod \
  --service mcp-guardrail-prod-gateway \
  --task-definition mcp-guardrail-prod-gateway:<PREVIOUS_REVISION> \
  --force-new-deployment
```

### C. Alembic Schema Rollback Drill

Only roll back Alembic migrations after draining writes and confirming application code compatibility with the prior schema revision:

```bash
# 1. Inspect current revision and expected tables (read-only)
uv run python scripts/dr_drill.py rollback-check --database-url "$DATABASE_URL"

# 2. Downgrade one migration step
DATABASE_URL="$DATABASE_URL" uv run alembic downgrade -1

# 3. Verify existing audit chains remain intact
uv run python scripts/dr_drill.py verify-audit --database-url "$DATABASE_URL"

# 4. Re-apply head when ready
DATABASE_URL="$DATABASE_URL" uv run alembic upgrade head
```

---

## 5. Post-Restore Verification Checklist

Before reopening production traffic after a restore or rollback:

1. **Readiness Probe (`/readyz`):** Confirm HTTP `200` (`status: "ready"`, `database: "ok"`, `redis: "ok"` or `"skipped"`, and all `downstream_servers` reporting `"ok"`).
2. **Audit Chain Integrity:** Run `uv run python scripts/dr_drill.py verify-audit` and confirm `"verified": true` for every tenant.
3. **Hybrid Runbook Search:** Verify `runbooks__search_runbooks` returns expected results (confirms `pgvector` embeddings and Postgres `content_tsv` GIN index are populated).
4. **Prometheus Alerts:** Confirm `McpGatewayDown`, `McpDownstreamCircuitBreakerOpen`, `McpGatewayUnknownIdempotencyOutcome`, `McpGatewayDeadLetterJobs`, and `McpGatewayCircuitBreakerRedisErrors` are all inactive/resolved.
5. **Reconcile In-Flight Writes:** Check `idempotency_ledger` rows in `unknown` status and `agent_jobs` in `running` / `dead_letter` status before resuming automated `agent-worker` dispatches.
