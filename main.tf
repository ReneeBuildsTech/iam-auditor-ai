# okta_siem_db is owned and created by okta-aws-siem-stage2's own
# Terraform (main.tf in that repo). The AWS provider has no data
# source for aws_glue_catalog_database (confirmed via terraform init
# error, 2026-08-08) — referenced here as a literal string instead,
# deliberately not as a resource, to avoid two Terraform states both
# claiming ownership of the same database.

data "aws_caller_identity" "current" {}

resource "aws_glue_catalog_table" "iam_audit_logs" {
  name          = "iam_audit_logs"
  database_name = "okta_siem_db"
  table_type    = "EXTERNAL_TABLE"

  parameters = {
    "classification"            = "json"
    "projection.enabled"        = "true"
    "projection.year.type"      = "integer"
    "projection.year.range"     = "2024,2030"
    "projection.month.type"     = "integer"
    "projection.month.range"    = "1,12"
    "projection.month.digits"   = "2"
    "projection.day.type"       = "integer"
    "projection.day.range"      = "1,31"
    "projection.day.digits"     = "2"
    "storage.location.template" = "s3://org-siem-logs-${data.aws_caller_identity.current.account_id}/source=iam-auditor/year=$${year}/month=$${month}/day=$${day}/"
  }

  storage_descriptor {
    location      = "s3://org-siem-logs-${data.aws_caller_identity.current.account_id}/source=iam-auditor/"
    input_format  = "org.apache.hadoop.mapred.TextInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"

    ser_de_info {
      serialization_library = "org.openx.data.jsonserde.JsonSerDe"
    }

    columns {
      name = "job_id"
      type = "string"
    }
    columns {
      name = "scan_time"
      type = "string"
    }
    columns {
      name = "source"
      type = "string"
    }
    columns {
      name = "findings"
      type = "array<struct<PolicyName:string,PolicyArn:string,RiskScore:int,ai_summary:string,ai_attack:string,ai_remediation:array<string>,ai_compliance:array<string>>>"
    }
  }

  partition_keys {
    name = "year"
    type = "int"
  }
  partition_keys {
    name = "month"
    type = "int"
  }
  partition_keys {
    name = "day"
    type = "int"
  }
}

# ── Terraform state bucket lifecycle (cost audit, 2026-09-04) ─────────────────
# iam-auditor-terraform-state-* is this project's own backend.tf/backend.hcl
# bucket — a bootstrap resource that predates this state (chicken-and-egg:
# can't be created by the same Terraform run that needs it to exist first),
# so it's referenced via a data source rather than an aws_s3_bucket resource.
# Versioning is confirmed Enabled on it (live-checked), so this only expires
# OLD noncurrent versions after 90 days — the current/live state object is
# never touched by this rule.
data "aws_s3_bucket" "tfstate" {
  bucket = "iam-auditor-terraform-state-${data.aws_caller_identity.current.account_id}"
}

resource "aws_s3_bucket_lifecycle_configuration" "tfstate" {
  bucket = data.aws_s3_bucket.tfstate.id

  rule {
    id     = "expire-old-state-versions"
    status = "Enabled"

    filter { prefix = "" }

    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }
}
