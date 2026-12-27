# Synthetic CloudReaper fixture for local previews only. Never deploy.
terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "primary_region" {
  description = "Primary AWS region for core workloads"
  type        = string
  default     = "us-east-1"
}

variable "secondary_region" {
  description = "Secondary AWS region for multi-region workloads"
  type        = string
  default     = "us-west-2"
}

variable "base_ami_id" {
  description = "Base Amazon Linux AMI ID passed at apply time"
  type        = string
  default     = "ami-00000000000000000"
}

variable "db_password" {
  description = "Master password injected via TF_VAR_db_password (never hardcoded)"
  type        = string
  sensitive   = true
  default     = "placeholder-inject-via-env"
}

provider "aws" {
  region = var.primary_region
}

provider "aws" {
  alias  = "secondary"
  region = var.secondary_region
}

# --- 1. Two Truly Idle Zombie EC2 Instances (~$560.64/mo combined) ---

resource "aws_instance" "zombie_etl_1" {
  ami           = var.base_ami_id
  instance_type = "m5.2xlarge"

  tags = {
    Name        = "legacy-etl-worker-01"
    Service     = "etl"
    Environment = "staging"
  }
}

resource "aws_instance" "zombie_etl_2" {
  provider      = aws.secondary
  ami           = var.base_ami_id
  instance_type = "m5.2xlarge"

  tags = {
    Name        = "legacy-etl-worker-02"
    Service     = "etl"
    Environment = "staging"
  }
}

# --- 2. Weekly Sunday 02:00 UTC Batch Worker (~$124.10/mo - MUST NOT TERMINATE) ---

resource "aws_instance" "sunday_billing_batch" {
  ami           = var.base_ami_id
  instance_type = "c5.xlarge"

  tags = {
    Name        = "sunday-billing-aggregator"
    Service     = "billing"
    Workload    = "batch"
    Environment = "production"
  }
}

# --- 3. Three Unattached gp3 EBS Volumes (~$120.00/mo combined, 500 GB each) ---

resource "aws_ebs_volume" "orphaned_kafka_1" {
  availability_zone = "${var.primary_region}a"
  size              = 500
  type              = "gp3"

  tags = {
    Name        = "orphaned-kafka-vol-01"
    Service     = "streaming"
    Environment = "staging"
  }
}

resource "aws_ebs_volume" "orphaned_kafka_2" {
  availability_zone = "${var.primary_region}b"
  size              = 500
  type              = "gp3"

  tags = {
    Name        = "orphaned-kafka-vol-02"
    Service     = "streaming"
    Environment = "staging"
  }
}

resource "aws_ebs_volume" "orphaned_kafka_3" {
  provider          = aws.secondary
  availability_zone = "${var.secondary_region}a"
  size              = 500
  type              = "gp3"

  tags = {
    Name        = "orphaned-kafka-vol-03"
    Service     = "streaming"
    Environment = "staging"
  }
}

# --- 4. Idle NAT Gateway with 0 Bytes Processed (~$32.85/mo base cost) ---

resource "aws_nat_gateway" "unused_sandbox_nat" {
  allocation_id = "eipalloc-00000000"
  subnet_id     = "subnet-00000000"

  tags = {
    Name        = "sandbox-unused-nat"
    Service     = "networking"
    Environment = "sandbox"
  }
}

# --- 5. Over-Provisioned Idle RDS PostgreSQL Instance (~$345.60/mo) ---

resource "aws_db_instance" "idle_reporting_db" {
  identifier          = "legacy-reporting-postgres"
  engine              = "postgres"
  instance_class      = "db.r5.xlarge"
  allocated_storage   = 200
  username            = "admin_user"
  password            = var.db_password
  skip_final_snapshot = true

  tags = {
    Name        = "legacy-reporting-postgres"
    Service     = "analytics"
    Environment = "staging"
  }
}
