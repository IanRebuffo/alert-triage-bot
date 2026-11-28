output "lambda_function_name" {
  value = aws_lambda_function.triage.function_name
}

output "secret_arn" {
  description = "Set its value with: aws secretsmanager put-secret-value --secret-id <arn> --secret-string file://secrets.json"
  value       = aws_secretsmanager_secret.app.arn
}

output "dlq_url" {
  value = aws_sqs_queue.dlq.url
}

output "eventbridge_rule_name" {
  value = aws_cloudwatch_event_rule.guardduty.name
}
