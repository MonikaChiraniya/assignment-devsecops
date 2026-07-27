###############################################################################
# IAM
###############################################################################

# Role attached to the application nodes.
resource "aws_iam_role" "app_node" {
  name = "proagent-app-node"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# FIX: Was Action:"*" Resource:"*" — effectively AdministratorAccess on every
# EC2 node. A compromised pod could own the entire AWS account. Now scoped to
# exactly what the application needs: pull images from ECR, read/write its S3
# buckets, use its KMS keys.
resource "aws_iam_role_policy" "app_node" {
  name = "proagent-app-node-policy"
  role = aws_iam_role.app_node.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ECR"
        Effect = "Allow"
        Action = [
          "ecr:GetDownloadUrlForLayer",
          "ecr:BatchGetImage",
          "ecr:GetAuthorizationToken"
        ]
        Resource = "*"
      },
      {
        Sid    = "CallRecordingsReadWrite"
        Effect = "Allow"
        Action = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
        Resource = "arn:aws:s3:::proagent-staging-call-recordings/*"
      },
      {
        Sid      = "CallRecordingsList"
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = "arn:aws:s3:::proagent-staging-call-recordings"
      },
      {
        Sid      = "TranscriptsRead"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "arn:aws:s3:::proagent-staging-transcripts/*"
      },
      {
        Sid    = "KMSUse"
        Effect = "Allow"
        Action = ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"]
        Resource = "*"
        Condition = {
          StringEquals = {
            "kms:ViaService" = "s3.ap-south-1.amazonaws.com"
          }
        }
      }
    ]
  })
}

# Cross-account role used by Nucleus Analytics to pull aggregated call metadata.
resource "aws_iam_role" "vendor_analytics" {
  name = "proagent-vendor-analytics"

  # FIX: Was `arn:aws:iam::908212334455:root` — any identity in the vendor's
  # account could assume this role. Scoped to a specific role + ExternalId
  # condition. Vendor must provide their exact role ARN.
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::908212334455:role/nucleus-proagent-reader" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = {
          "sts:ExternalId" = var.vendor_analytics_external_id
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "vendor_analytics" {
  name = "proagent-vendor-analytics-policy"
  role = aws_iam_role.vendor_analytics.id

  # FIX: Vendor was reading the raw call-recordings bucket (PII). Scoped to
  # a metadata/ prefix only. Full PII access for an analytics vendor violates
  # least-privilege and is unnecessary for aggregated dashboards.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = [
        "arn:aws:s3:::proagent-staging-call-recordings",
        "arn:aws:s3:::proagent-staging-call-recordings/metadata/*"
      ]
    }]
  })
}

###############################################################################
# CI deploy identity
###############################################################################

resource "aws_iam_role" "ci_deployer" {
  name = "proagent-ci-deployer"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        # FIX: Was StringLike "repo:prodigal/*:*" — every repo in the org could
        # assume the deploy role. Locked to the specific repo on main only.
        StringEquals = {
          "token.actions.githubusercontent.com:sub" = "repo:prodigal/proagent:ref:refs/heads/main"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "ci_deployer" {
  name = "proagent-ci-deployer-policy"
  role = aws_iam_role.ci_deployer.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        # FIX: Removed ec2:RunInstances — CI has no reason to spin up EC2.
        # FIX: Removed iam:PassRole — not needed for EKS manifest deploys.
        "ecr:GetDownloadUrlForLayer",
        "ecr:BatchGetImage",
        "ecr:GetAuthorizationToken",
        "ecr:BatchCheckLayerAvailability",
        "ecr:PutImage",
        "ecr:InitiateLayerUpload",
        "ecr:UploadLayerPart",
        "ecr:CompleteLayerUpload",
        "eks:DescribeCluster"
      ]
      Resource = "*"
    }]
  })
}

resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}
