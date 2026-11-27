"""Lee una alarma de GuardDuty y extrae los datos que el robot necesita.

Amazon manda la alarma como un JSON enorme. Este modulo lo convierte en un
objeto chico y ordenado (Alert), para que el resto del codigo no tenga que
saber como es el formato original de Amazon.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Alert:
    """Los datos de una alarma que nos importan para el triage."""

    finding_id: str
    finding_type: str
    title: str
    severity: float
    account_id: str
    region: str
    user_name: str | None
    access_key_id: str | None
    remote_ip: str | None
    api_call: str | None
    count: int


def parse_guardduty_event(event: dict) -> Alert:
    """Convierte un evento de EventBridge con un finding de GuardDuty en un Alert.

    Lanza ValueError si el evento no viene de GuardDuty, asi no procesamos por
    error un evento que no corresponde.
    """
    if event.get("source") != "aws.guardduty":
        raise ValueError(f"Evento no es de GuardDuty: source={event.get('source')!r}")

    detail = event["detail"]
    key = detail.get("resource", {}).get("accessKeyDetails", {})
    action = detail.get("service", {}).get("action", {})
    api_action = action.get("awsApiCallAction", {})

    return Alert(
        finding_id=detail["id"],
        finding_type=detail["type"],
        title=detail["title"],
        severity=float(detail["severity"]),
        account_id=detail["accountId"],
        region=detail["region"],
        user_name=key.get("userName"),
        access_key_id=key.get("accessKeyId"),
        remote_ip=api_action.get("remoteIpDetails", {}).get("ipAddressV4"),
        api_call=api_action.get("api"),
        count=detail.get("service", {}).get("count", 1),
    )


def severity_label(severity: float) -> str:
    """Traduce el numero de gravedad de GuardDuty a una palabra.

    Rangos oficiales de AWS: 1-3.9 baja, 4-6.9 media, 7-8.9 alta, 9-10 critica.
    """
    if severity >= 9:
        return "CRITICAL"
    if severity >= 7:
        return "HIGH"
    if severity >= 4:
        return "MEDIUM"
    return "LOW"
