# Optional ElastiCache for Redis (TLS + AUTH) sharing rate limits and circuit breakers across
# Gateway tasks. After apply, set the AUTH token and the redis-url secret out-of-band, so that
# neither is stored in Terraform state:
#   aws elasticache modify-replication-group --replication-group-id <id> \
#     --auth-token <token> --auth-token-update-strategy SET --apply-immediately
#   redis-url = rediss://:<token>@<redis_primary_endpoint>:6379/0

check "shared_rate_limits" {
  assert {
    condition     = var.enable_redis || var.gateway_desired_count <= 1
    error_message = "enable_redis is false with more than one Gateway task: every task enforces its own rate limit, so the effective limit is multiplied by gateway_desired_count."
  }
}

resource "aws_security_group" "redis" {
  count       = var.enable_redis ? 1 : 0
  name        = "${local.name_prefix}-redis-sg"
  description = "ElastiCache Redis (gateway only)"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-redis-sg"
  }
}

resource "aws_vpc_security_group_ingress_rule" "redis_from_gateway" {
  count                        = var.enable_redis ? 1 : 0
  security_group_id            = aws_security_group.redis[0].id
  referenced_security_group_id = aws_security_group.gateway.id
  from_port                    = 6379
  to_port                      = 6379
  ip_protocol                  = "tcp"
  description                  = "Gateway -> Redis:6379"
}

resource "aws_vpc_security_group_egress_rule" "gateway_to_redis" {
  count                        = var.enable_redis ? 1 : 0
  security_group_id            = aws_security_group.gateway.id
  referenced_security_group_id = aws_security_group.redis[0].id
  from_port                    = 6379
  to_port                      = 6379
  ip_protocol                  = "tcp"
  description                  = "Gateway -> Redis:6379"
}

resource "aws_elasticache_subnet_group" "redis" {
  count      = var.enable_redis ? 1 : 0
  name       = "${local.name_prefix}-redis"
  subnet_ids = aws_subnet.south_isolated[*].id
}

resource "aws_elasticache_replication_group" "redis" {
  count                      = var.enable_redis ? 1 : 0
  replication_group_id       = "${local.name_prefix}-redis"
  description                = "Shared rate limits and circuit breakers for ${local.name_prefix}"
  engine                     = "redis"
  engine_version             = "7.1"
  node_type                  = var.redis_node_type
  num_cache_clusters         = 2
  automatic_failover_enabled = true
  multi_az_enabled           = true
  port                       = 6379
  subnet_group_name          = aws_elasticache_subnet_group.redis[0].name
  security_group_ids         = [aws_security_group.redis[0].id]
  at_rest_encryption_enabled = true
  kms_key_id                 = aws_kms_key.data.arn
  transit_encryption_enabled = true

  lifecycle {
    ignore_changes = [auth_token, auth_token_update_strategy]
  }
}

resource "aws_secretsmanager_secret" "redis_url" {
  count                   = var.enable_redis ? 1 : 0
  name                    = "${local.name_prefix}/redis-url"
  description             = "REDIS_URL (rediss://...) for gateway ONLY"
  kms_key_id              = aws_kms_key.data.arn
  recovery_window_in_days = 7
}

data "aws_iam_policy_document" "gateway_redis_secret" {
  count = var.enable_redis ? 1 : 0

  statement {
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
    resources = [aws_secretsmanager_secret.redis_url[0].arn]
  }
}

resource "aws_iam_role_policy" "gateway_exec_redis_secret" {
  count  = var.enable_redis ? 1 : 0
  name   = "${local.name_prefix}-gateway-redis-secret"
  role   = aws_iam_role.gateway_execution.id
  policy = data.aws_iam_policy_document.gateway_redis_secret[0].json
}
