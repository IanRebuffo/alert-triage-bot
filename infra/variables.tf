variable "aws_region" {
  description = "AWS region where GuardDuty runs and the stack is deployed."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Prefix for resource names."
  type        = string
  default     = "alert-triage-bot"
}

variable "lambda_zip_path" {
  description = "Path to the deployment package built by scripts/build_lambda.py."
  type        = string
  default     = "../build/lambda.zip"
}

variable "min_severity" {
  description = "Only GuardDuty findings with severity >= this value trigger triage (4 = MEDIUM)."
  type        = number
  default     = 4

  validation {
    condition     = var.min_severity >= 1 && var.min_severity <= 10
    error_message = "min_severity must be between 1 and 10."
  }
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for the Lambda function."
  type        = number
  default     = 30
}

variable "alarm_actions" {
  description = "ARNs (e.g. an SNS topic) notified when the CloudWatch alarms fire."
  type        = list(string)
  default     = []
}
