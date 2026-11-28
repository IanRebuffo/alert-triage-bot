"""Punto de entrada en AWS Lambda.

EventBridge invoca lambda_handler con el evento de GuardDuty. Las claves no
vienen de un .env sino de AWS Secrets Manager: el ARN del secreto llega en la
variable de entorno SECRETS_ARN y el secreto es un JSON con
ABUSEIPDB_API_KEY y SLACK_WEBHOOK_URL.

Si publicar en Slack falla, la excepcion se propaga a proposito: Lambda
reintenta la invocacion y, si sigue fallando, el evento termina en la cola de
mensajes fallidos (DLQ) en vez de perderse.
"""

import json
import logging
import os
from functools import lru_cache

from triage.abuseipdb import AbuseIPDBClient
from triage.analyst import RuleBasedAnalyst
from triage.pipeline import triage_event
from triage.slack import SlackNotifier, build_message

logger = logging.getLogger()
logger.setLevel(logging.INFO)


@lru_cache(maxsize=1)
def load_secrets() -> dict:
    """Lee el secreto una sola vez por contenedor de Lambda (queda en cache
    entre invocaciones "tibias", asi no pagamos una llamada por evento)."""
    import boto3  # Viene incluido en el runtime de Lambda.

    response = boto3.client("secretsmanager").get_secret_value(SecretId=os.environ["SECRETS_ARN"])
    return json.loads(response["SecretString"])


def handle(event: dict, secrets: dict) -> dict:
    abuseipdb_key = secrets.get("ABUSEIPDB_API_KEY")
    abuseipdb = AbuseIPDBClient(abuseipdb_key) if abuseipdb_key else None

    result = triage_event(event, abuseipdb=abuseipdb, analyst=RuleBasedAnalyst())
    alert, verdict = result.alert, result.verdict

    # Log estructurado (JSON): se puede buscar y filtrar en CloudWatch Logs.
    logger.info(
        json.dumps(
            {
                "msg": "finding_triaged",
                "finding_id": alert.finding_id,
                "finding_type": alert.finding_type,
                "account_id": alert.account_id,
                "remote_ip": alert.remote_ip,
                "abuse_score": result.reputation.abuse_confidence_score if result.reputation else None,
                "severity": verdict.severity,
                "recommended_action": str(verdict.recommended_action),
                "analyst": verdict.analyst,
            }
        )
    )

    SlackNotifier(secrets["SLACK_WEBHOOK_URL"]).send(build_message(alert, result.reputation, verdict))

    return {
        "finding_id": alert.finding_id,
        "severity": verdict.severity,
        "recommended_action": str(verdict.recommended_action),
    }


def lambda_handler(event: dict, context: object) -> dict:
    return handle(event, load_secrets())
