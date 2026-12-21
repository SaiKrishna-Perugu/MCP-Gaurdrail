resource "aws_db_subnet_group" "south" {
  name        = "${local.name_prefix}-south-db-subnets"
  description = "Private isolated subnets for RDS PostgreSQL 16 + pgvector"
  subnet_ids  = aws_subnet.south_isolated[*].id

  tags = {
    Name = "${local.name_prefix}-south-db-subnets"
  }
}

resource "aws_db_parameter_group" "pg16" {
  name   = "${local.name_prefix}-pg16"
  family = "postgres16"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }

  parameter {
    name  = "log_connections"
    value = "1"
  }
}

resource "aws_db_instance" "postgres" {
  identifier     = "${local.name_prefix}-pg16"
  engine         = "postgres"
  engine_version = "16.4"

  instance_class        = var.db_instance_class
  allocated_storage     = var.db_allocated_storage
  max_allocated_storage = var.db_max_allocated_storage
  storage_type          = "gp3"
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.data.arn

  db_name                       = var.db_name
  username                      = var.db_username
  manage_master_user_password   = true
  master_user_secret_kms_key_id = aws_kms_key.data.arn

  db_subnet_group_name   = aws_db_subnet_group.south.name
  vpc_security_group_ids = [aws_security_group.rds.id]
  parameter_group_name   = aws_db_parameter_group.pg16.name
  publicly_accessible    = false
  multi_az               = var.db_multi_az

  backup_retention_period   = var.db_backup_retention_days
  backup_window             = "03:00-04:00"
  maintenance_window        = "sun:05:00-sun:06:00"
  deletion_protection       = var.db_deletion_protection
  skip_final_snapshot       = !var.db_deletion_protection
  final_snapshot_identifier = var.db_deletion_protection ? "${local.name_prefix}-final-snapshot" : null

  enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"]

  tags = {
    Name = "${local.name_prefix}-postgres"
  }
}

# ---- Isolated North Checkpoint RDS PostgreSQL 16 (agent_worker ONLY) ----

resource "aws_db_subnet_group" "north_checkpoint" {
  name        = "${local.name_prefix}-north-checkpoint-db-subnets"
  description = "Private north subnets for LangGraph checkpoint RDS PostgreSQL 16"
  subnet_ids  = aws_subnet.north_private[*].id

  tags = {
    Name = "${local.name_prefix}-north-checkpoint-db-subnets"
  }
}

resource "aws_db_instance" "checkpoint_postgres" {
  identifier     = "${local.name_prefix}-checkpoint-pg16"
  engine         = "postgres"
  engine_version = "16.4"

  instance_class        = var.checkpoint_db_instance_class
  allocated_storage     = var.checkpoint_db_allocated_storage
  max_allocated_storage = var.checkpoint_db_max_allocated_storage
  storage_type          = "gp3"
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.data.arn

  db_name                       = var.checkpoint_db_name
  username                      = var.checkpoint_db_username
  manage_master_user_password   = true
  master_user_secret_kms_key_id = aws_kms_key.data.arn

  db_subnet_group_name   = aws_db_subnet_group.north_checkpoint.name
  vpc_security_group_ids = [aws_security_group.checkpoint_rds.id]
  parameter_group_name   = aws_db_parameter_group.pg16.name
  publicly_accessible    = false
  multi_az               = var.checkpoint_db_multi_az

  backup_retention_period   = var.checkpoint_db_backup_retention_days
  backup_window             = "03:30-04:30"
  maintenance_window        = "sun:06:00-sun:07:00"
  deletion_protection       = var.checkpoint_db_deletion_protection
  skip_final_snapshot       = !var.checkpoint_db_deletion_protection
  final_snapshot_identifier = var.checkpoint_db_deletion_protection ? "${local.name_prefix}-checkpoint-final-snapshot" : null

  enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"]

  tags = {
    Name = "${local.name_prefix}-checkpoint-postgres"
  }
}
