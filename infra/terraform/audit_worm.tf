# S3 Object Lock COMPLIANCE bucket for WORM audit chain-hash anchoring.

resource "aws_s3_bucket" "audit_worm" {
  count               = var.enable_audit_worm_bucket ? 1 : 0
  bucket              = "${local.name_prefix}-audit-worm-${data.aws_caller_identity.current.account_id}"
  object_lock_enabled = true
  force_destroy       = false

  tags = {
    Name = "${local.name_prefix}-audit-worm"
  }
}

resource "aws_s3_bucket_versioning" "audit_worm" {
  count  = var.enable_audit_worm_bucket ? 1 : 0
  bucket = aws_s3_bucket.audit_worm[0].id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "audit_worm" {
  count                   = var.enable_audit_worm_bucket ? 1 : 0
  bucket                  = aws_s3_bucket.audit_worm[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_worm" {
  count  = var.enable_audit_worm_bucket ? 1 : 0
  bucket = aws_s3_bucket.audit_worm[0].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.data.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_object_lock_configuration" "audit_worm" {
  count      = var.enable_audit_worm_bucket ? 1 : 0
  bucket     = aws_s3_bucket.audit_worm[0].id
  depends_on = [aws_s3_bucket_versioning.audit_worm]

  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.audit_retention_days
    }
  }
}

data "aws_iam_policy_document" "audit_worm_bucket_policy" {
  count = var.enable_audit_worm_bucket ? 1 : 0

  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    resources = [
      aws_s3_bucket.audit_worm[0].arn,
      "${aws_s3_bucket.audit_worm[0].arn}/*",
    ]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "audit_worm" {
  count  = var.enable_audit_worm_bucket ? 1 : 0
  bucket = aws_s3_bucket.audit_worm[0].id
  policy = data.aws_iam_policy_document.audit_worm_bucket_policy[0].json
}

data "aws_iam_policy_document" "gateway_audit_worm" {
  count = var.enable_audit_worm_bucket ? 1 : 0

  statement {
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:GetObject",
    ]
    resources = ["${aws_s3_bucket.audit_worm[0].arn}/*"]
  }

  statement {
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.audit_worm[0].arn]
  }

  statement {
    effect = "Allow"
    actions = [
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:GenerateDataKey*",
      "kms:DescribeKey",
    ]
    resources = [aws_kms_key.data.arn]
  }
}

resource "aws_iam_policy" "gateway_audit_worm" {
  count  = var.enable_audit_worm_bucket ? 1 : 0
  name   = "${local.name_prefix}-gateway-audit-worm"
  policy = data.aws_iam_policy_document.gateway_audit_worm[0].json
}

resource "aws_iam_role_policy_attachment" "gateway_task_audit_worm" {
  count      = var.enable_audit_worm_bucket ? 1 : 0
  role       = aws_iam_role.gateway_task.name
  policy_arn = aws_iam_policy.gateway_audit_worm[0].arn
}
