# South MCP servers have no internet route. Only the servers whose live backend is a SaaS API
# (GitHub, Datadog) move to the NAT-routed north subnets, with outbound HTTPS allowed. Inbound
# access is unchanged: only the Gateway can reach them.

locals {
  github_needs_egress = var.github_backend == "live"
  logs_needs_egress   = var.logs_backend == "datadog"
}

resource "aws_security_group" "mcp_saas_egress" {
  count       = local.github_needs_egress || local.logs_needs_egress ? 1 : 0
  name        = "${local.name_prefix}-mcp-saas-egress-sg"
  description = "Outbound HTTPS for MCP servers using live SaaS backends"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${local.name_prefix}-mcp-saas-egress-sg"
  }
}

resource "aws_vpc_security_group_egress_rule" "mcp_saas_https_out" {
  count             = local.github_needs_egress || local.logs_needs_egress ? 1 : 0
  security_group_id = aws_security_group.mcp_saas_egress[0].id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  description       = "Outbound HTTPS to GitHub / Datadog APIs"
}
