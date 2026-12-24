output "vpc_id" {
  description = "VPC ID hosting mcp-guardrail."
  value       = aws_vpc.main.id
}

output "gateway_alb_dns_name" {
  description = "DNS name of the Gateway Application Load Balancer."
  value       = aws_lb.gateway.dns_name
}

output "ecs_cluster_name" {
  description = "ECS Fargate cluster name."
  value       = aws_ecs_cluster.main.name
}

output "cloud_map_namespace" {
  description = "Private DNS namespace for internal Cloud Map service discovery."
  value       = aws_service_discovery_private_dns_namespace.internal.name
}

output "rds_endpoint" {
  description = "RDS PostgreSQL 16 endpoint (south isolated subnets only)."
  value       = aws_db_instance.postgres.endpoint
}

output "checkpoint_rds_endpoint" {
  description = "Checkpoint RDS PostgreSQL 16 endpoint (north private subnets, agent_worker only)."
  value       = aws_db_instance.checkpoint_postgres.endpoint
}

output "audit_worm_bucket_name" {
  description = "S3 Object Lock COMPLIANCE bucket name for WORM audit chain-hash anchoring."
  value       = var.enable_audit_worm_bucket ? aws_s3_bucket.audit_worm[0].bucket : null
}

output "secret_arns" {
  description = "Secrets Manager ARNs to populate out-of-band after provisioning."
  value = {
    jwt_secret              = aws_secretsmanager_secret.jwt_secret.arn
    agent_jwt_token         = aws_secretsmanager_secret.agent_jwt_token.arn
    agent_client_id         = aws_secretsmanager_secret.agent_client_id.arn
    agent_client_secret     = aws_secretsmanager_secret.agent_client_secret.arn
    metrics_auth_token      = aws_secretsmanager_secret.metrics_auth_token.arn
    db_password             = aws_secretsmanager_secret.db_password.arn
    database_url            = aws_secretsmanager_secret.database_url.arn
    migrate_database_url    = aws_secretsmanager_secret.migrate_database_url.arn
    runbooks_database_url   = aws_secretsmanager_secret.runbooks_database_url.arn
    checkpoint_database_url = aws_secretsmanager_secret.checkpoint_database_url.arn
    logs_service_token      = aws_secretsmanager_secret.logs_service_token.arn
    github_service_token    = aws_secretsmanager_secret.github_service_token.arn
    runbooks_service_token  = aws_secretsmanager_secret.runbooks_service_token.arn
    anthropic_api_key       = aws_secretsmanager_secret.anthropic_api_key.arn
    gemini_api_key          = aws_secretsmanager_secret.gemini_api_key.arn
    github_token            = aws_secretsmanager_secret.github_token.arn
    datadog_api_key         = aws_secretsmanager_secret.datadog_api_key.arn
    datadog_app_key         = aws_secretsmanager_secret.datadog_app_key.arn
    opensearch_username     = aws_secretsmanager_secret.opensearch_username.arn
    opensearch_password     = aws_secretsmanager_secret.opensearch_password.arn
  }
}

output "redis_primary_endpoint" {
  description = "ElastiCache Redis primary endpoint (null when enable_redis=false)."
  value       = var.enable_redis ? aws_elasticache_replication_group.redis[0].primary_endpoint_address : null
}

output "redis_url_secret_arn" {
  description = "Secrets Manager ARN for REDIS_URL (null when enable_redis=false)."
  value       = var.enable_redis ? aws_secretsmanager_secret.redis_url[0].arn : null
}
