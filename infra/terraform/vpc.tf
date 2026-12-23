locals {
  name_prefix = "${var.project_name}-${var.environment}"
  azs         = slice(data.aws_availability_zones.available.names, 0, var.az_count)
}

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "${local.name_prefix}-vpc"
  }
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-igw"
  }
}

# ---- Public Subnets (ALB + NAT Gateway) ----
resource "aws_subnet" "public" {
  count                   = var.az_count
  vpc_id                  = aws_vpc.main.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, count.index)
  availability_zone       = local.azs[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${local.name_prefix}-public-${local.azs[count.index]}"
    Tier = "public"
  }
}

# ---- North Private Subnets (Gateway + Agent Worker) ----
resource "aws_subnet" "north_private" {
  count             = var.az_count
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, 10 + count.index)
  availability_zone = local.azs[count.index]

  tags = {
    Name = "${local.name_prefix}-north-private-${local.azs[count.index]}"
    Tier = "north-private"
  }
}

# ---- South Isolated Subnets (MCP Tool Servers + RDS PostgreSQL; NO Internet/NAT route) ----
resource "aws_subnet" "south_isolated" {
  count             = var.az_count
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, 20 + count.index)
  availability_zone = local.azs[count.index]

  tags = {
    Name = "${local.name_prefix}-south-isolated-${local.azs[count.index]}"
    Tier = "south-isolated"
  }
}

resource "aws_eip" "nat" {
  domain = "vpc"

  tags = {
    Name = "${local.name_prefix}-nat-eip"
  }
}

resource "aws_nat_gateway" "main" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public[0].id
  depends_on    = [aws_internet_gateway.main]

  tags = {
    Name = "${local.name_prefix}-nat"
  }
}

# ---- Route Tables ----
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }

  tags = {
    Name = "${local.name_prefix}-public-rt"
  }
}

resource "aws_route_table_association" "public" {
  count          = var.az_count
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "north_private" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.main.id
  }

  tags = {
    Name = "${local.name_prefix}-north-private-rt"
  }
}

resource "aws_route_table_association" "north_private" {
  count          = var.az_count
  subnet_id      = aws_subnet.north_private[count.index].id
  route_table_id = aws_route_table.north_private.id
}

resource "aws_route_table" "south_isolated" {
  vpc_id = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-south-isolated-rt"
  }
}

resource "aws_route_table_association" "south_isolated" {
  count          = var.az_count
  subnet_id      = aws_subnet.south_isolated[count.index].id
  route_table_id = aws_route_table.south_isolated.id
}

# ---- VPC Interface Endpoints for South Isolated ECS Pulls & Secrets ----
resource "aws_security_group" "vpc_endpoints" {
  name        = "${local.name_prefix}-vpce-sg"
  description = "Allow HTTPS from VPC private and isolated subnets to AWS VPC endpoints"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-vpce-sg"
  }
}

resource "aws_vpc_security_group_ingress_rule" "vpce_https_from_vpc" {
  security_group_id = aws_security_group.vpc_endpoints.id
  cidr_ipv4         = var.vpc_cidr
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  description       = "Allow HTTPS from internal VPC subnets"
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.aws_region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids = [
    aws_route_table.north_private.id,
    aws_route_table.south_isolated.id,
  ]

  tags = {
    Name = "${local.name_prefix}-s3-vpce"
  }
}

resource "aws_vpc_endpoint" "ecr_api" {
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.aws_region}.ecr.api"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = aws_subnet.south_isolated[*].id
  security_group_ids  = [aws_security_group.vpc_endpoints.id]
}

resource "aws_vpc_endpoint" "ecr_dkr" {
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.aws_region}.ecr.dkr"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = aws_subnet.south_isolated[*].id
  security_group_ids  = [aws_security_group.vpc_endpoints.id]
}

resource "aws_vpc_endpoint" "secretsmanager" {
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.aws_region}.secretsmanager"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = aws_subnet.south_isolated[*].id
  security_group_ids  = [aws_security_group.vpc_endpoints.id]
}

resource "aws_vpc_endpoint" "logs" {
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.aws_region}.logs"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = aws_subnet.south_isolated[*].id
  security_group_ids  = [aws_security_group.vpc_endpoints.id]
}

# ==============================================================================
# Strict North / South Isolation Security Groups
# ==============================================================================

resource "aws_security_group" "alb" {
  name        = "${local.name_prefix}-alb-sg"
  description = "Gateway ALB security group"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-alb-sg"
  }
}

resource "aws_security_group" "gateway" {
  name        = "${local.name_prefix}-gateway-sg"
  description = "MCP Policy Gateway (north <-> south bridge)"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-gateway-sg"
  }
}

resource "aws_security_group" "agent_worker" {
  name        = "${local.name_prefix}-agent-worker-sg"
  description = "LangGraph agent worker (north-only; isolated checkpoint RDS only; zero access to south MCP servers or Gateway RDS)"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-agent-worker-sg"
  }
}

resource "aws_security_group" "checkpoint_rds" {
  name        = "${local.name_prefix}-checkpoint-rds-sg"
  description = "RDS PostgreSQL 16 for LangGraph checkpoints (agent_worker only)"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-checkpoint-rds-sg"
  }
}

resource "aws_security_group" "mcp_servers" {
  name        = "${local.name_prefix}-mcp-servers-sg"
  description = "South-network MCP servers (logs, github, runbooks)"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-mcp-servers-sg"
  }
}

resource "aws_security_group" "rds" {
  name        = "${local.name_prefix}-rds-sg"
  description = "RDS PostgreSQL 16 + pgvector (gateway and runbooks-server only)"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-rds-sg"
  }
}

# ---- ALB Rules ----
resource "aws_vpc_security_group_ingress_rule" "alb_http_in" {
  security_group_id = aws_security_group.alb.id
  cidr_ipv4         = var.alb_internal ? var.vpc_cidr : "0.0.0.0/0"
  from_port         = 80
  to_port           = 80
  ip_protocol       = "tcp"
  description       = "HTTP ingress to Gateway ALB"
}

resource "aws_vpc_security_group_ingress_rule" "alb_https_in" {
  count             = var.acm_certificate_arn != "" ? 1 : 0
  security_group_id = aws_security_group.alb.id
  cidr_ipv4         = var.alb_internal ? var.vpc_cidr : "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  description       = "HTTPS ingress to Gateway ALB"
}

resource "aws_vpc_security_group_egress_rule" "alb_to_gateway" {
  security_group_id            = aws_security_group.alb.id
  referenced_security_group_id = aws_security_group.gateway.id
  from_port                    = 8000
  to_port                      = 8000
  ip_protocol                  = "tcp"
  description                  = "ALB -> Gateway:8000"
}

# ---- Agent Worker Rules (Gateway:8000, Checkpoint RDS:5432, + outbound HTTPS to LLM APIs ONLY) ----
resource "aws_vpc_security_group_egress_rule" "worker_to_gateway" {
  security_group_id            = aws_security_group.agent_worker.id
  referenced_security_group_id = aws_security_group.gateway.id
  from_port                    = 8000
  to_port                      = 8000
  ip_protocol                  = "tcp"
  description                  = "Agent Worker -> Gateway:8000 ONLY"
}

resource "aws_vpc_security_group_egress_rule" "worker_to_checkpoint_rds" {
  security_group_id            = aws_security_group.agent_worker.id
  referenced_security_group_id = aws_security_group.checkpoint_rds.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
  description                  = "Agent Worker -> Checkpoint RDS PostgreSQL:5432"
}

resource "aws_vpc_security_group_ingress_rule" "checkpoint_rds_from_worker" {
  security_group_id            = aws_security_group.checkpoint_rds.id
  referenced_security_group_id = aws_security_group.agent_worker.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
  description                  = "Agent Worker -> Checkpoint RDS:5432"
}

resource "aws_vpc_security_group_egress_rule" "worker_https_out" {
  security_group_id = aws_security_group.agent_worker.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  description       = "Agent Worker outbound HTTPS for LLM APIs, ECR, and Secrets Manager"
}

# ---- Gateway Rules ----
resource "aws_vpc_security_group_ingress_rule" "gateway_from_alb" {
  security_group_id            = aws_security_group.gateway.id
  referenced_security_group_id = aws_security_group.alb.id
  from_port                    = 8000
  to_port                      = 8000
  ip_protocol                  = "tcp"
  description                  = "ALB -> Gateway:8000"
}

resource "aws_vpc_security_group_ingress_rule" "gateway_from_worker" {
  security_group_id            = aws_security_group.gateway.id
  referenced_security_group_id = aws_security_group.agent_worker.id
  from_port                    = 8000
  to_port                      = 8000
  ip_protocol                  = "tcp"
  description                  = "Agent Worker -> Gateway:8000"
}

resource "aws_vpc_security_group_egress_rule" "gateway_to_mcp_servers" {
  security_group_id            = aws_security_group.gateway.id
  referenced_security_group_id = aws_security_group.mcp_servers.id
  from_port                    = 8001
  to_port                      = 8003
  ip_protocol                  = "tcp"
  description                  = "Gateway -> MCP Servers:8001-8003"
}

resource "aws_vpc_security_group_egress_rule" "gateway_to_rds" {
  security_group_id            = aws_security_group.gateway.id
  referenced_security_group_id = aws_security_group.rds.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
  description                  = "Gateway -> RDS PostgreSQL:5432"
}

resource "aws_vpc_security_group_egress_rule" "gateway_https_aws" {
  security_group_id = aws_security_group.gateway.id
  cidr_ipv4         = var.vpc_cidr
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  description       = "Gateway -> VPC Endpoints (ECR, Secrets Manager, CloudWatch)"
}

resource "aws_vpc_security_group_egress_rule" "gateway_to_s3_vpce" {
  security_group_id = aws_security_group.gateway.id
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  description       = "Gateway -> S3 Gateway VPC Endpoint for WORM audit anchoring"
}

# ---- MCP Servers Rules (South Isolated) ----
resource "aws_vpc_security_group_ingress_rule" "mcp_from_gateway" {
  security_group_id            = aws_security_group.mcp_servers.id
  referenced_security_group_id = aws_security_group.gateway.id
  from_port                    = 8001
  to_port                      = 8003
  ip_protocol                  = "tcp"
  description                  = "Gateway -> MCP Servers:8001-8003"
}

resource "aws_vpc_security_group_egress_rule" "mcp_to_rds" {
  security_group_id            = aws_security_group.mcp_servers.id
  referenced_security_group_id = aws_security_group.rds.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
  description                  = "Runbooks Server -> RDS PostgreSQL:5432"
}

resource "aws_vpc_security_group_egress_rule" "mcp_https_vpce" {
  security_group_id = aws_security_group.mcp_servers.id
  cidr_ipv4         = var.vpc_cidr
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  description       = "MCP Servers -> VPC Endpoints (ECR, Secrets Manager, CloudWatch)"
}

# ---- RDS PostgreSQL Rules ----
resource "aws_vpc_security_group_ingress_rule" "rds_from_gateway" {
  security_group_id            = aws_security_group.rds.id
  referenced_security_group_id = aws_security_group.gateway.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
  description                  = "Gateway -> RDS:5432"
}

resource "aws_vpc_security_group_ingress_rule" "rds_from_runbooks" {
  security_group_id            = aws_security_group.rds.id
  referenced_security_group_id = aws_security_group.mcp_servers.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
  description                  = "Runbooks Server -> RDS:5432"
}
