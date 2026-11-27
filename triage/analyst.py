"""El "analista": mira la alarma y lo que encontro el investigador, y decide.

Devuelve un veredicto: que tan grave es, un resumen en texto y que accion
recomienda. Es lo que haria una persona del equipo de seguridad.

Por ahora hay un solo analista, RuleBasedAnalyst, que decide con reglas fijas
(modo simulado). Mas adelante se puede agregar un analista con IA: alcanza con
crear otra clase que tenga el mismo metodo analyze() y devuelva el mismo
TriageVerdict. El resto del robot no se entera del cambio.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from triage.abuseipdb import IpReputation
from triage.alert import Alert, severity_label

SEVERITY_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


class Action(StrEnum):
    DISABLE_ACCESS_KEY = "DISABLE_ACCESS_KEY"
    INVESTIGATE = "INVESTIGATE"
    IGNORE = "IGNORE"


@dataclass(frozen=True)
class TriageVerdict:
    severity: str
    summary: str
    recommended_action: Action
    reasons: tuple[str, ...]
    analyst: str


class Analyst(Protocol):
    """Cualquier analista (reglas, IA, etc.) tiene que cumplir este contrato."""

    def analyze(self, alert: Alert, reputation: IpReputation | None) -> TriageVerdict: ...


def _escalate(severity: str) -> str:
    """Sube un nivel la gravedad (MEDIUM -> HIGH), sin pasar de CRITICAL."""
    index = SEVERITY_LEVELS.index(severity)
    return SEVERITY_LEVELS[min(index + 1, len(SEVERITY_LEVELS) - 1)]


class RuleBasedAnalyst:
    """Analista simulado: decide con reglas fijas, sin IA.

    Reglas:
    1. Parte de la gravedad que puso GuardDuty.
    2. Si AbuseIPDB dice que la IP es maliciosa, sube un nivel.
    3. IP maliciosa + hay una access key involucrada -> desactivar la key.
       Gravedad HIGH o mas -> investigar.
       IP sin reportes y gravedad baja -> ignorar.
       Cualquier otro caso -> investigar (ante la duda, que lo mire una persona).
    """

    name = "rule-based"

    def analyze(self, alert: Alert, reputation: IpReputation | None) -> TriageVerdict:
        severity = severity_label(alert.severity)
        reasons = [f"GuardDuty reporto {alert.finding_type} con gravedad {severity}"]

        malicious = reputation is not None and reputation.is_malicious
        if reputation is None:
            reasons.append("Sin datos de reputacion de la IP")
        else:
            reasons.append(
                f"AbuseIPDB: {reputation.abuse_confidence_score}/100 "
                f"con {reputation.total_reports} reportes"
            )
            if reputation.is_tor:
                reasons.append("La IP es un nodo de salida de Tor")
            if malicious:
                severity = _escalate(severity)

        if malicious and alert.access_key_id:
            action = Action.DISABLE_ACCESS_KEY
        elif SEVERITY_LEVELS.index(severity) >= SEVERITY_LEVELS.index("HIGH"):
            action = Action.INVESTIGATE
        elif severity == "LOW" and reputation is not None and reputation.total_reports == 0:
            action = Action.IGNORE
        else:
            action = Action.INVESTIGATE

        return TriageVerdict(
            severity=severity,
            summary=_summarize(alert, reputation),
            recommended_action=action,
            reasons=tuple(reasons),
            analyst=self.name,
        )


def _summarize(alert: Alert, reputation: IpReputation | None) -> str:
    who = alert.user_name or "Un principal desconocido"
    what = alert.api_call or "una accion"
    where = alert.remote_ip or "una IP desconocida"
    times = "1 vez" if alert.count == 1 else f"{alert.count} veces"
    text = f"{who} ejecuto {what} {times} desde {where}"

    if reputation is not None:
        details = [d for d in (reputation.country_code, "Tor" if reputation.is_tor else None) if d]
        if details:
            text += f" ({', '.join(details)})"
        text += f", con puntaje de abuso {reputation.abuse_confidence_score}/100 en AbuseIPDB"
    return text + "."
