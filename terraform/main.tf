###############################################################################
# proAgent staging platform - core infrastructure
###############################################################################

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  # FIX: Remote backend so state is not on a single laptop and concurrent
  # applies don't corrupt it. Bucket + table must be bootstrapped once manually
  # (or via a separate bootstrap workspace).
  backend "s3" {
    bucket         = "proagent-tf-state"
    key            = "staging/terraform.tfstate"
    region         = "ap-south-1"
    encrypt        = true
    dynamodb_table = "proagent-tf-locks"
  }
}

provider "aws" {
  region = "ap-south-1"
  # FIX: No long-lived access_key / secret_key here. CI uses OIDC (see iam.tf).
  # For local runs, use aws-vault or IAM Identity Center; credentials come from
  # the environment, not from variables or tfvars files.
}

###############################################################################
# Networking
###############################################################################

resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  tags = { Name = "proagent-staging" }
}

# FIX: Added private subnets. RDS and app nodes belong here, not in the
# public subnet where they get public IPs.
resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.0.1.0/24"
  map_public_ip_on_launch = true
  availability_zone       = "ap-south-1a"
  tags = { Name = "proagent-staging-public" }
}

resource "aws_subnet" "private_a" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.0.10.0/24"
  availability_zone = "ap-south-1a"
  tags              = { Name = "proagent-staging-private-a" }
}

resource "aws_subnet" "private_b" {
  vpc_id            = aws_vpc.main.id
  cidr_block        = "10.0.11.0/24"
  availability_zone = "ap-south-1b"
  tags              = { Name = "proagent-staging-private-b" }
}

# Public-facing ALB for the borrower-facing voice gateway.
# Handles TLS termination for inbound calls from the telephony provider.
resource "aws_security_group" "alb" {
  name   = "proagent-alb"
  vpc_id = aws_vpc.main.id

  ingress {
    description = "Public HTTPS to the voice gateway ALB"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "ALB to app nodes"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = [aws_subnet.private_a.cidr_block, aws_subnet.private_b.cidr_block]
  }

  tags = { Name = "proagent-alb" }
}

# Security group for the application nodes.
# FIX: Removed 0.0.0.0/0 SSH and all-ports ingress — these allowed the entire
# internet in. SSH access should use AWS SSM Session Manager instead.
# FIX: Removed `lifecycle { ignore_changes = [ingress] }` — that permanently
# broke IaC control of the SG. Changes during incidents must go through change
# management, not be silently hidden from Terraform.
resource "aws_security_group" "app_nodes" {
  name   = "proagent-app-nodes"
  vpc_id = aws_vpc.main.id

  ingress {
    description     = "Traffic from ALB only"
    from_port       = 8080
    to_port         = 8080
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }

  egress {
    description = "Allow all outbound (HTTPS to AWS APIs, ECR, etc.)"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "proagent-app-nodes" }
}

###############################################################################
# Call-recording storage
#
# Stores raw borrower call recordings + transcripts consumed by the
# intent-intelligence pipeline. Contains PII — must be private and encrypted.
###############################################################################

# FIX: KMS key for call recordings (bucket had no encryption at all).
resource "aws_kms_key" "call_recordings" {
  description         = "Encrypts the call-recordings bucket"
  enable_key_rotation = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "Root"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::111122223333:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowAppNodes"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.app_node.arn }
        Action    = ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"]
        Resource  = "*"
      }
    ]
  })
}

resource "aws_s3_bucket" "call_recordings" {
  bucket = "proagent-staging-call-recordings"
  tags   = { Name = "call-recordings", DataClassification = "PII" }
}

# FIX: Was "public-read" — raw borrower call recordings were publicly
# downloadable by anyone on the internet.
resource "aws_s3_bucket_acl" "call_recordings" {
  bucket = aws_s3_bucket.call_recordings.id
  acl    = "private"
}

# FIX: Block all public access at the bucket level (belt-and-suspenders).
resource "aws_s3_bucket_public_access_block" "call_recordings" {
  bucket                  = aws_s3_bucket.call_recordings.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# FIX: Add KMS encryption (was missing entirely on this bucket).
resource "aws_s3_bucket_server_side_encryption_configuration" "call_recordings" {
  bucket = aws_s3_bucket.call_recordings.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.call_recordings.arn
    }
  }
}

# FIX: Versioning so accidental deletes are recoverable.
resource "aws_s3_bucket_versioning" "call_recordings" {
  bucket = aws_s3_bucket.call_recordings.id
  versioning_configuration {
    status = "Enabled"
  }
}

###############################################################################
# Primary datastore
###############################################################################

resource "aws_db_subnet_group" "primary" {
  name       = "proagent-staging-db"
  subnet_ids = [aws_subnet.private_a.id, aws_subnet.private_b.id]
  tags       = { Name = "proagent-staging-db" }
}

resource "aws_db_instance" "primary" {
  identifier        = "proagent-staging-db"
  engine            = "postgres"
  engine_version    = "15.4"
  instance_class    = "db.t3.medium"
  allocated_storage = 50
  db_name           = "proagent"
  username          = "proagent_admin"
  password          = var.db_password

  db_subnet_group_name = aws_db_subnet_group.primary.name

  # FIX: Was true — DB was directly reachable from the internet. Combined with
  # the leaked password in tfvars, this was an open door.
  publicly_accessible = false

  # FIX: Was 0 — zero backups means any data loss event is permanent.
  backup_retention_period = 7

  # FIX: Was false — a botched pipeline or `terraform destroy` could
  # permanently delete the database with no recovery path.
  deletion_protection = true

  vpc_security_group_ids    = [aws_security_group.app_nodes.id]
  skip_final_snapshot       = false
  final_snapshot_identifier = "proagent-staging-db-final"
}

###############################################################################
# Transcripts storage (redacted transcripts + derived intent metadata)
#
# Hardened per the last security review: private ACL + KMS encryption.
###############################################################################

resource "aws_kms_key" "transcripts" {
  description         = "Encrypts the transcripts bucket"
  enable_key_rotation = true

  # FIX: The original policy had `Principal = { AWS = "*" }` on the Decrypt
  # action — any AWS principal in the world could decrypt these transcripts.
  # Scoped to the app_node role only.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "Root"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::111122223333:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowAppNodes"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.app_node.arn }
        Action    = ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"]
        Resource  = "*"
      }
    ]
  })
}

resource "aws_s3_bucket" "transcripts" {
  bucket = "proagent-staging-transcripts"
  tags   = { Name = "transcripts", DataClassification = "PII" }
}

resource "aws_s3_bucket_acl" "transcripts" {
  bucket = aws_s3_bucket.transcripts.id
  acl    = "private"
}

# FIX: Belt-and-suspenders public access block.
resource "aws_s3_bucket_public_access_block" "transcripts" {
  bucket                  = aws_s3_bucket.transcripts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "transcripts" {
  bucket = aws_s3_bucket.transcripts.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.transcripts.arn
    }
  }
}

# FIX: Versioning.
resource "aws_s3_bucket_versioning" "transcripts" {
  bucket = aws_s3_bucket.transcripts.id
  versioning_configuration {
    status = "Enabled"
  }
}

# FIX: The original bucket policy had `Principal = "*"` on s3:GetObject —
# transcripts were publicly readable despite the private ACL, because bucket
# policies take precedence over ACLs. Scoped to the app_node role only.
resource "aws_s3_bucket_policy" "transcripts" {
  bucket = aws_s3_bucket.transcripts.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowAppNodeReads"
      Effect    = "Allow"
      Principal = { AWS = aws_iam_role.app_node.arn }
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.transcripts.arn}/*"
    }]
  })
}
