"""El recorrido completo de una alarma: leer -> investigar -> decidir.

Lo usan tanto la terminal (cli.py) como AWS Lambda (handler.py), asi la
logica vive en un solo lugar.
"""

import logging
from dataclasses import dataclass

from triage.abuseipdb import AbuseIPDBClient, AbuseIPDBError, IpReputation
from triage.alert import Alert, parse_guardduty_event
from triage.analyst import Analyst, TriageVerdict

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class TriageResult:
    alert: Alert
    reputation: IpReputation | None
    verdict: TriageVerdict


def enrich_ip(alert: Alert, client: AbuseIPDBClient | None) -> IpReputation | None:
    """Consulta la IP en AbuseIPDB. Si no se puede, sigue sin ese dato.

    El enriquecimiento es un "extra": si falla, el triage continua con menos
    informacion en vez de cortarse, y la alarma no se pierde.
    """
    if client is None or not alert.remote_ip:
        return None
    try:
        return client.check_ip(alert.remote_ip)
    except (AbuseIPDBError, ValueError) as exc:
        logger.warning("IP enrichment failed, continuing without reputation: %s", exc)
        return None


def triage_event(event: dict, *, abuseipdb: AbuseIPDBClient | None, analyst: Analyst) -> TriageResult:
    alert = parse_guardduty_event(event)
    reputation = enrich_ip(alert, abuseipdb)
    verdict = analyst.analyze(alert, reputation)
    return TriageResult(alert=alert, reputation=reputation, verdict=verdict)
