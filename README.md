# alert-triage-bot

**English** | [Español](README.es.md)

[![CI](https://github.com/IanRebuffo/alert-triage-bot/actions/workflows/ci.yml/badge.svg)](https://github.com/IanRebuffo/alert-triage-bot/actions/workflows/ci.yml)

Automated first-pass triage for AWS GuardDuty findings. When a finding fires, the bot enriches it with threat intelligence, decides how serious it is and what to do about it, and posts a ready-to-act summary to Slack. The repetitive work an analyst would otherwise repeat for every alert (look up the IP, check who did what, judge severity, notify the team) takes seconds instead of minutes.

## How it works

```mermaid
flowchart LR
    GD[GuardDuty finding] --> EB[EventBridge rule<br/>severity >= 4]
    EB --> L[Lambda: triage]
    SM[(Secrets Manager)] -. API keys .-> L
    L --> P[Parse finding]
    P --> E[Enrich source IP<br/>AbuseIPDB]
    E --> A[Analyst<br/>severity + action]
    A --> S[Slack message<br/>Disable key / Ignore]
    L -- failed after retries --> DLQ[(SQS DLQ)]
    L -. errors / DLQ depth .-> CW[CloudWatch alarms]
```

1. **Parse.** The raw EventBridge payload is mapped to a small `Alert` model, so the rest of the code doesn't depend on GuardDuty's schema.
2. **Enrich.** The source IP is checked against [AbuseIPDB](https://www.abuseipdb.com/) to get an abuse confidence score, the report count, the ISP and whether it's a Tor exit node.
3. **Analyze.** An `Analyst` turns the alert and the reputation into a `TriageVerdict`: final severity, a recommended action (`DISABLE_ACCESS_KEY`, `INVESTIGATE` or `IGNORE`), a summary and the reasons behind it.
4. **Notify.** The verdict is posted to Slack as a Block Kit message with action buttons.

Example run on the bundled sample finding, against the live AbuseIPDB API:

```
--- AbuseIPDB ---
Puntaje:   100/100 -> MALICIOSA
Reportes:  311
Pais/ISP:  DE / Network for Tor-Exit traffic.
Tor:       si

--- Veredicto (rule-based) ---
Gravedad:  HIGH
Accion:    DISABLE_ACCESS_KEY
Resumen:   juan.perez ejecuto ListBuckets 3 veces desde 185.220.101.45 (DE, Tor), con puntaje de abuso 100/100 en AbuseIPDB.
```

GuardDuty rated the finding MEDIUM. The bot escalated it to HIGH because the caller is a known-malicious Tor exit, and it recommends disabling the access key involved.

## Project layout

```
triage/
  alert.py       GuardDuty event -> Alert model
  abuseipdb.py   IP reputation client (timeouts, retries, error handling)
  analyst.py     Analyst protocol + rule-based implementation
  pipeline.py    parse -> enrich -> analyze (shared by CLI and Lambda)
  slack.py       Block Kit message + webhook notifier
  handler.py     AWS Lambda entry point (secrets from Secrets Manager)
  cli.py         run the pipeline locally
infra/           Terraform: EventBridge, Lambda, IAM, Secrets Manager, SQS DLQ, alarms
scripts/         build_lambda.py packages the deployment zip
samples/         sample GuardDuty finding (EventBridge envelope)
tests/           pytest suite; HTTP calls mocked with `responses`
```

## Run locally

Requires Python 3.12.

```bash
python -m venv .venv
.venv/Scripts/activate        # Windows; on macOS/Linux: source .venv/bin/activate
pip install -r requirements-dev.txt

cp .env.example .env          # then fill in your keys
python -m triage.cli samples/guardduty_finding.json           # print the verdict
python -m triage.cli samples/guardduty_finding.json --slack   # also post it to Slack

python -m pytest
```

| Variable | Used for |
|---|---|
| `ABUSEIPDB_API_KEY` | IP enrichment (free tier: 1,000 checks/day). Optional: without it, triage runs with no reputation data. |
| `SLACK_WEBHOOK_URL` | [Incoming webhook](https://api.slack.com/messaging/webhooks) for the alerts channel. Only needed with `--slack`. |
| `ANTHROPIC_API_KEY` | Reserved for the planned LLM analyst; not used yet. |

## Deploy to AWS

Requires Terraform >= 1.6, AWS credentials, and GuardDuty enabled in the target region.

```bash
python scripts/build_lambda.py          # -> build/lambda.zip (Linux x86_64 wheels)

cd infra
terraform init
terraform apply

# Store the keys in Secrets Manager. They never go through Terraform code or state.
# Write secrets.json outside the repo:
# {"ABUSEIPDB_API_KEY": "...", "SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/..."}
aws secretsmanager put-secret-value \
  --secret-id "$(terraform output -raw secret_arn)" \
  --secret-string file://../../secrets.json

# Fire a test finding end to end
aws guardduty create-sample-findings \
  --detector-id "$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)" \
  --finding-types "UnauthorizedAccess:IAMUser/MaliciousIPCaller"
```

## Design decisions

**Pluggable analyst.** The decision step sits behind an `Analyst` protocol. Today `RuleBasedAnalyst` makes the call: it's deterministic, free, unit-testable and easy to audit. An LLM-backed analyst can implement the same interface and drop in without touching the pipeline, Slack or Lambda code. The rules then remain as a fallback for when the model is unavailable.

**Graceful degradation.** Enrichment is best effort. If AbuseIPDB is down, rate limited or the key is missing, triage continues without reputation data and the rules fall back to `INVESTIGATE`, so an enrichment outage never drops an alert.

**Retry policy chosen per call.**
- AbuseIPDB `GET`s retry on 5xx and connection errors with exponential backoff (0.5s, 1s, 2s). They don't retry `429`, because the free-tier quota is daily.
- The Slack `POST` is not retried in code, since a retry could post a duplicate message.
- At the Lambda level, a Slack failure propagates on purpose: Lambda's async retries kick in (2 attempts) and exhausted events land in an SQS dead-letter queue, with a CloudWatch alarm on its depth.

**Security.**
- **Secrets.** `.env` (gitignored) locally, Secrets Manager in AWS. The secret value is set out of band, so it never appears in Terraform state. Error messages never include the API key or the webhook URL, and tests assert this.
- **Least privilege.** The Lambda role can only write its own log group, read its own secret and send to its own DLQ.
- **Untrusted input.** Finding fields can be attacker-influenced (e.g. an IAM user name), so they're escaped before going into Slack mrkdwn. That blocks `<!channel>` pings and injected links.
- **Human in the loop.** The destructive action (disabling a key) is only suggested, behind a confirmation dialog.

**Observability.** One structured JSON log line per triaged finding (finding ID, IP, abuse score, verdict), queryable in CloudWatch Logs Insights. Alarms fire on Lambda errors and on a non-empty DLQ.

## Roadmap

- **Wire up the Slack buttons.** Add an API Gateway endpoint that verifies Slack's request signature and, on "Disable access key", calls `iam:UpdateAccessKey --status Inactive`. A natural fit is Step Functions with a task token, so the workflow waits for the human decision.
- **LLM analyst.** Add an implementation of `Analyst` that asks Claude for a structured verdict (JSON schema) and falls back to the rules on error.
- **Idempotency.** EventBridge delivers at least once, so add dedup by finding ID with a DynamoDB conditional write.
- **CloudTrail context.** Include the principal's recent API activity in the verdict.
- **More sources.** Add Security Hub findings, and an MCP server that exposes the same tools (`lookup_ip`, `get_user_activity`) to an AI assistant.
