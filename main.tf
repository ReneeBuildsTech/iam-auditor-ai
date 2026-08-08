# okta_siem_db is owned and created by P3's own Terraform
# (project-3-okta-siem-stage2/main.tf). The AWS provider has no data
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
