# ---- ECS Cluster & CloudWatch Log Groups ----
resource "aws_ecs_cluster" "main" {
  name = "${local.name_prefix}-cluster"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_cloudwatch_log_group" "services" {
  for_each = toset(["gateway", "agent-worker", "logs-server", "github-server", "runbooks-server", "migrate"])

  name              = "/ecs/${local.name_prefix}/${each.key}"
  retention_in_days = var.log_retention_days
}

# ---- Cloud Map Private DNS Service Discovery ----
resource "aws_service_discovery_private_dns_namespace" "internal" {
  name        = "${var.project_name}.local"
  description = "Private DNS namespace for mcp-guardrail internal services"
  vpc         = aws_vpc.main.id
}

resource "aws_service_discovery_service" "discovery" {
  for_each = toset(["gateway", "logs-server", "github-server", "runbooks-server"])

  name = each.key

  dns_config {
    namespace_id = aws_service_discovery_private_dns_namespace.internal.id

    dns_records {
      ttl  = 10
      type = "A"
    }

    routing_policy = "MULTIVALUE"
  }

  health_check_custom_config {
    failure_threshold = 1
  }
}

# ---- Application Load Balancer (Gateway North Entrypoint) ----
resource "aws_lb" "gateway" {
  name               = "${local.name_prefix}-alb"
  internal           = var.alb_internal
  load_balancer_type = "application"
  security_groups    = [aws_security_group.alb.id]
  subnets            = var.alb_internal ? aws_subnet.north_private[*].id : aws_subnet.public[*].id
}

resource "aws_lb_target_group" "gateway" {
  name        = "${local.name_prefix}-gw-tg"
  port        = 8000
  protocol    = "HTTP"
  vpc_id      = aws_vpc.main.id
  target_type = "ip"

  health_check {
    enabled             = true
    path                = "/readyz"
    port                = "traffic-port"
    protocol            = "HTTP"
    healthy_threshold   = 2
    unhealthy_threshold = 3
    timeout             = 5
    interval            = 15
    matcher             = "200"
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.gateway.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_lb_listener" "https" {
  count             = var.acm_certificate_arn != "" ? 1 : 0
  load_balancer_arn = aws_lb.gateway.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.acm_certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.gateway.arn
  }
}

# ==============================================================================
# South-Network MCP Tool Servers (logs_server, github_server, runbooks_server)
# ==============================================================================

resource "aws_ecs_task_definition" "logs_server" {
  family                   = "${local.name_prefix}-logs-server"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.mcp_server_cpu
  memory                   = var.mcp_server_memory
  execution_role_arn       = aws_iam_role.logs_server_execution.arn
  task_role_arn            = aws_iam_role.logs_server_task.arn

  container_definitions = jsonencode([
    {
      name      = "logs-server"
      image     = var.container_image
      essential = true
      command = [
        "uvicorn",
        "apps.mcp_servers.logs_server.server:create_app",
        "--factory",
        "--host",
        "0.0.0.0",
        "--port",
        "8001",
      ]
      portMappings = [{ containerPort = 8001, protocol = "tcp" }]
      environment = concat(
        [
          { name = "ENVIRONMENT", value = "production" },
          { name = "LOG_LEVEL", value = "INFO" },
          { name = "MCP_SERVER_HOST", value = "0.0.0.0" },
          { name = "PORT", value = "8001" },
          { name = "LOGS_BACKEND", value = var.logs_backend },
          { name = "ALLOW_MOCK_BACKENDS", value = tostring(var.allow_mock_backends) },
          { name = "LOGS_TIMEOUT_SECONDS", value = tostring(var.logs_timeout_seconds) },
          { name = "LOGS_MAX_RESPONSE_BYTES", value = tostring(var.logs_max_response_bytes) },
        ],
        var.logs_backend == "datadog" ? concat(
          [
            { name = "DATADOG_SITE", value = var.datadog_site },
            { name = "DATADOG_LOOKBACK_HOURS", value = tostring(var.datadog_lookback_hours) },
          ],
          var.datadog_api_base_url != "" ? [{ name = "DATADOG_API_BASE_URL", value = var.datadog_api_base_url }] : [],
        ) : [],
        var.logs_backend == "opensearch" ? [
          { name = "OPENSEARCH_URL", value = var.opensearch_url },
          { name = "OPENSEARCH_INDEX", value = var.opensearch_index },
        ] : [],
      )
      secrets = concat(
        [
          { name = "MCP_LOGS_SERVICE_TOKEN", valueFrom = aws_secretsmanager_secret.logs_service_token.arn },
        ],
        var.logs_backend == "datadog" ? [
          { name = "DATADOG_API_KEY", valueFrom = aws_secretsmanager_secret.datadog_api_key.arn },
          { name = "DATADOG_APP_KEY", valueFrom = aws_secretsmanager_secret.datadog_app_key.arn },
        ] : [],
        var.logs_backend == "opensearch" ? [
          { name = "OPENSEARCH_USERNAME", valueFrom = aws_secretsmanager_secret.opensearch_username.arn },
          { name = "OPENSEARCH_PASSWORD", valueFrom = aws_secretsmanager_secret.opensearch_password.arn },
        ] : [],
      )
      healthCheck = {
        command     = ["CMD-SHELL", "python -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/healthz', timeout=3)\""]
        interval    = 15
        timeout     = 5
        retries     = 3
        startPeriod = 10
      }
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.services["logs-server"].name
          awslogs-region        = var.aws_region
          awslogs-stream-prefix = "ecs"
        }
      }
    }
  ])
}

resource "aws_ecs_service" "logs_server" {
  name            = "${local.name_prefix}-logs-server"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.logs_server.arn
  desired_count   = 1
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = local.logs_needs_egress ? aws_subnet.north_private[*].id : aws_subnet.south_isolated[*].id
    security_groups  = concat([aws_security_group.mcp_servers.id], local.logs_needs_egress ? aws_security_group.mcp_saas_egress[*].id : [])
    assign_public_ip = false
  }

  service_registries {
    registry_arn = aws_service_discovery_service.discovery["logs-server"].arn
  }
}

resource "aws_ecs_task_definition" "github_server" {
  family                   = "${local.name_prefix}-github-server"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.mcp_server_cpu
  memory                   = var.mcp_server_memory
  execution_role_arn       = aws_iam_role.github_server_execution.arn
  task_role_arn            = aws_iam_role.github_server_task.arn

  container_definitions = jsonencode([
    {
      name      = "github-server"
      image     = var.container_image
      essential = true
      command = [
        "uvicorn",
        "apps.mcp_servers.github_server.server:create_app",
        "--factory",
        "--host",
        "0.0.0.0",
        "--port",
        "8002",
      ]
      portMappings = [{ containerPort = 8002, protocol = "tcp" }]
      environment = [
        { name = "ENVIRONMENT", value = "production" },
        { name = "LOG_LEVEL", value = "INFO" },
        { name = "MCP_SERVER_HOST", value = "0.0.0.0" },
        { name = "PORT", value = "8002" },
        { name = "GITHUB_BACKEND", value = var.github_backend },
        { name = "ALLOW_MOCK_BACKENDS", value = tostring(var.allow_mock_backends) },
        { name = "GITHUB_API_BASE_URL", value = var.github_api_base_url },
        { name = "GITHUB_TIMEOUT_SECONDS", value = tostring(var.github_timeout_seconds) },
        { name = "GITHUB_MAX_DIFF_BYTES", value = tostring(var.github_max_diff_bytes) },
        { name = "GITHUB_MAX_RESPONSE_BYTES", value = tostring(var.github_max_response_bytes) },
      ]
      secrets = concat(
        [
          { name = "MCP_GITHUB_SERVICE_TOKEN", valueFrom = aws_secretsmanager_secret.github_service_token.arn },
        ],
        var.github_backend == "live" ? [
          { name = "GITHUB_TOKEN", valueFrom = aws_secretsmanager_secret.github_token.arn },
        ] : [],
      )
      healthCheck = {
        command     = ["CMD-SHELL", "python -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:8002/healthz', timeout=3)\""]
        interval    = 15
        timeout     = 5
        retries     = 3
        startPeriod = 10
      }
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.services["github-server"].name
          awslogs-region        = var.aws_region
          awslogs-stream-prefix = "ecs"
        }
      }
    }
  ])
}

resource "aws_ecs_service" "github_server" {
  name            = "${local.name_prefix}-github-server"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.github_server.arn
  desired_count   = 1
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = local.github_needs_egress ? aws_subnet.north_private[*].id : aws_subnet.south_isolated[*].id
    security_groups  = concat([aws_security_group.mcp_servers.id], local.github_needs_egress ? aws_security_group.mcp_saas_egress[*].id : [])
    assign_public_ip = false
  }

  service_registries {
    registry_arn = aws_service_discovery_service.discovery["github-server"].arn
  }
}

resource "aws_ecs_task_definition" "runbooks_server" {
  family                   = "${local.name_prefix}-runbooks-server"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.mcp_server_cpu
  memory                   = var.mcp_server_memory
  execution_role_arn       = aws_iam_role.runbooks_server_execution.arn
  task_role_arn            = aws_iam_role.runbooks_server_task.arn

  container_definitions = jsonencode([
    {
      name      = "runbooks-server"
      image     = var.container_image
      essential = true
      command = [
        "uvicorn",
        "apps.mcp_servers.runbooks_server.server:create_app",
        "--factory",
        "--host",
        "0.0.0.0",
        "--port",
        "8003",
      ]
      portMappings = [{ containerPort = 8003, protocol = "tcp" }]
      environment = [
        { name = "ENVIRONMENT", value = "production" },
        { name = "LOG_LEVEL", value = "INFO" },
        { name = "MCP_SERVER_HOST", value = "0.0.0.0" },
        { name = "PORT", value = "8003" },
      ]
      secrets = [
        { name = "MCP_RUNBOOKS_SERVICE_TOKEN", valueFrom = aws_secretsmanager_secret.runbooks_service_token.arn },
        { name = "RUNBOOKS_DATABASE_URL", valueFrom = aws_secretsmanager_secret.runbooks_database_url.arn },
      ]
      healthCheck = {
        command     = ["CMD-SHELL", "python -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:8003/healthz', timeout=3)\""]
        interval    = 15
        timeout     = 5
        retries     = 3
        startPeriod = 10
      }
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.services["runbooks-server"].name
          awslogs-region        = var.aws_region
          awslogs-stream-prefix = "ecs"
        }
      }
    }
  ])
}

resource "aws_ecs_service" "runbooks_server" {
  name            = "${local.name_prefix}-runbooks-server"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.runbooks_server.arn
  desired_count   = 1
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = aws_subnet.south_isolated[*].id
    security_groups  = [aws_security_group.mcp_servers.id]
    assign_public_ip = false
  }

  service_registries {
    registry_arn = aws_service_discovery_service.discovery["runbooks-server"].arn
  }
}

resource "aws_ecs_task_definition" "migrate" {
  family                   = "${local.name_prefix}-migrate"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.mcp_server_cpu
  memory                   = var.mcp_server_memory
  execution_role_arn       = aws_iam_role.migrate_execution.arn
  task_role_arn            = aws_iam_role.migrate_task.arn

  container_definitions = jsonencode([
    {
      name      = "migrate"
      image     = var.container_image
      essential = true
      command = [
        "sh",
        "-c",
        "alembic upgrade head && python -m apps.shared.db.roles --apply",
      ]
      environment = [
        { name = "ENVIRONMENT", value = "production" },
        { name = "LOG_LEVEL", value = "INFO" },
      ]
      secrets = [
        { name = "MIGRATE_DATABASE_URL", valueFrom = aws_secretsmanager_secret.migrate_database_url.arn },
      ]
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.services["migrate"].name
          awslogs-region        = var.aws_region
          awslogs-stream-prefix = "ecs"
        }
      }
    }
  ])
}

# ==============================================================================
# Gateway Service (North <-> South Bridge)
# ==============================================================================

resource "aws_ecs_task_definition" "gateway" {
  family                   = "${local.name_prefix}-gateway"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.gateway_cpu
  memory                   = var.gateway_memory
  execution_role_arn       = aws_iam_role.gateway_execution.arn
  task_role_arn            = aws_iam_role.gateway_task.arn

  container_definitions = jsonencode([
    {
      name      = "gateway"
      image     = var.container_image
      essential = true
      command = [
        "uvicorn",
        "apps.gateway.app:create_gateway_app",
        "--factory",
        "--host",
        "0.0.0.0",
        "--port",
        "8000",
      ]
      portMappings = [{ containerPort = 8000, protocol = "tcp" }]
      environment = concat(
        [
          { name = "ENVIRONMENT", value = "production" },
          { name = "LOG_LEVEL", value = "INFO" },
          { name = "OTEL_SERVICE_NAME", value = "mcp-guardrail-gateway" },
          { name = "GATEWAY_HOST", value = "0.0.0.0" },
          { name = "PORT", value = "8000" },
          { name = "POLICY_PATH", value = "policies/rbac.yaml" },
          { name = "POLICY_READ_ONLY_MODE", value = tostring(var.policy_read_only_mode) },
          { name = "JWT_ALGORITHM", value = "HS256" },
          { name = "JWT_ISSUER", value = var.jwt_issuer },
          { name = "JWT_AUDIENCE", value = var.jwt_audience },
          { name = "MAX_TOKEN_TTL_SECONDS", value = tostring(var.max_token_ttl_seconds) },
          { name = "MCP_LOGS_URL", value = "http://logs-server.${var.project_name}.local:8001/mcp" },
          { name = "MCP_GITHUB_URL", value = "http://github-server.${var.project_name}.local:8002/mcp" },
          { name = "MCP_RUNBOOKS_URL", value = "http://runbooks-server.${var.project_name}.local:8003/mcp" },
          { name = "AUDIT_ANCHOR_BACKEND", value = var.enable_audit_worm_bucket ? "s3_worm" : "none" },
          { name = "AUDIT_ANCHOR_REGION", value = var.aws_region },
          { name = "AUDIT_RETENTION_DAYS", value = tostring(var.audit_retention_days) },
        ],
        var.enable_audit_worm_bucket ? [
          { name = "AUDIT_ANCHOR_BUCKET", value = aws_s3_bucket.audit_worm[0].bucket },
        ] : [],
        var.policy_allowed_repos != "" ? [
          { name = "POLICY_ALLOWED_REPOS", value = var.policy_allowed_repos },
        ] : [],
        var.enable_redis ? [
          { name = "RATE_LIMIT_BACKEND", value = "redis" },
          { name = "CIRCUIT_BREAKER_BACKEND", value = "redis" },
        ] : [],
      )
      secrets = concat([
        { name = "JWT_SECRET", valueFrom = aws_secretsmanager_secret.jwt_secret.arn },
        { name = "AGENT_CLIENT_ID", valueFrom = aws_secretsmanager_secret.agent_client_id.arn },
        { name = "AGENT_CLIENT_SECRET", valueFrom = aws_secretsmanager_secret.agent_client_secret.arn },
        { name = "METRICS_AUTH_TOKEN", valueFrom = aws_secretsmanager_secret.metrics_auth_token.arn },
        { name = "DATABASE_URL", valueFrom = aws_secretsmanager_secret.database_url.arn },
        { name = "MCP_LOGS_SERVICE_TOKEN", valueFrom = aws_secretsmanager_secret.logs_service_token.arn },
        { name = "MCP_GITHUB_SERVICE_TOKEN", valueFrom = aws_secretsmanager_secret.github_service_token.arn },
        { name = "MCP_RUNBOOKS_SERVICE_TOKEN", valueFrom = aws_secretsmanager_secret.runbooks_service_token.arn },
        ], var.enable_redis ? [
        { name = "REDIS_URL", valueFrom = aws_secretsmanager_secret.redis_url[0].arn },
      ] : [])
      healthCheck = {
        command     = ["CMD-SHELL", "python -c \"import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)\""]
        interval    = 15
        timeout     = 5
        retries     = 3
        startPeriod = 15
      }
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.services["gateway"].name
          awslogs-region        = var.aws_region
          awslogs-stream-prefix = "ecs"
        }
      }
    }
  ])
}

resource "aws_ecs_service" "gateway" {
  name            = "${local.name_prefix}-gateway"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.gateway.arn
  desired_count   = var.gateway_desired_count
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = aws_subnet.north_private[*].id
    security_groups  = [aws_security_group.gateway.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.gateway.arn
    container_name   = "gateway"
    container_port   = 8000
  }

  service_registries {
    registry_arn = aws_service_discovery_service.discovery["gateway"].arn
  }

  depends_on = [aws_lb_listener.http, aws_lb_listener.https]

  lifecycle {
    precondition {
      condition     = var.acm_certificate_arn != ""
      error_message = "acm_certificate_arn is required: the HTTP listener only redirects to HTTPS, so without a certificate no traffic can reach the Gateway."
    }
  }
}

# ==============================================================================
# Agent Worker Service (North-Only; Strictly Scoped Credentials)
# ==============================================================================

resource "aws_ecs_task_definition" "agent_worker" {
  family                   = "${local.name_prefix}-agent-worker"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.worker_cpu
  memory                   = var.worker_memory
  execution_role_arn       = aws_iam_role.worker_execution.arn
  task_role_arn            = aws_iam_role.agent_worker_task.arn

  container_definitions = jsonencode([
    {
      name      = "agent-worker"
      image     = var.container_image
      essential = true
      command = [
        "python",
        "-m",
        "apps.agent_worker.worker",
        "serve",
      ]
      environment = [
        { name = "ENVIRONMENT", value = "production" },
        { name = "LOG_LEVEL", value = "INFO" },
        { name = "GATEWAY_URL", value = "http://gateway.${var.project_name}.local:8000" },
        { name = "AGENT_TOKEN_URL", value = "http://gateway.${var.project_name}.local:8000/v1/auth/token" },
        { name = "CHECKPOINT_BACKEND", value = "postgres" },
        { name = "JWT_ALGORITHM", value = "HS256" },
        { name = "JWT_ISSUER", value = var.jwt_issuer },
        { name = "JWT_AUDIENCE", value = var.jwt_audience },
        { name = "LLM_PRIMARY_PROVIDER", value = var.llm_primary_provider },
        { name = "LLM_FALLBACK_PROVIDER", value = var.llm_fallback_provider },
        { name = "ANTHROPIC_MODEL", value = var.anthropic_model },
      ]
      secrets = [
        { name = "AGENT_CLIENT_ID", valueFrom = aws_secretsmanager_secret.agent_client_id.arn },
        { name = "AGENT_CLIENT_SECRET", valueFrom = aws_secretsmanager_secret.agent_client_secret.arn },
        { name = "CHECKPOINT_DATABASE_URL", valueFrom = aws_secretsmanager_secret.checkpoint_database_url.arn },
        { name = "ANTHROPIC_API_KEY", valueFrom = aws_secretsmanager_secret.anthropic_api_key.arn },
        { name = "GEMINI_API_KEY", valueFrom = aws_secretsmanager_secret.gemini_api_key.arn },
      ]
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          awslogs-group         = aws_cloudwatch_log_group.services["agent-worker"].name
          awslogs-region        = var.aws_region
          awslogs-stream-prefix = "ecs"
        }
      }
    }
  ])
}

resource "aws_ecs_service" "agent_worker" {
  name            = "${local.name_prefix}-agent-worker"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.agent_worker.arn
  desired_count   = var.worker_desired_count
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = aws_subnet.north_private[*].id
    security_groups  = [aws_security_group.agent_worker.id]
    assign_public_ip = false
  }
}
