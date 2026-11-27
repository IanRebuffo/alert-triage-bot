"""Manda el veredicto del triage a un canal de Slack.

Usa un "Incoming Webhook": una URL secreta que Slack nos da para publicar
mensajes en un canal. El mensaje se arma con Block Kit, el formato de Slack
para mensajes con secciones, campos y botones.

Docs: https://api.slack.com/messaging/webhooks
      https://api.slack.com/block-kit
"""

import json

import requests

from triage.abuseipdb import IpReputation
from triage.alert import Alert
from triage.analyst import Action, TriageVerdict

SEVERITY_EMOJI = {
    "CRITICAL": ":red_circle:",
    "HIGH": ":large_orange_circle:",
    "MEDIUM": ":large_yellow_circle:",
    "LOW": ":large_green_circle:",
}

ACTION_TEXT = {
    Action.DISABLE_ACCESS_KEY: "Desactivar la access key",
    Action.INVESTIGATE: "Investigar manualmente",
    Action.IGNORE: "Ignorar",
}


class SlackError(Exception):
    """No se pudo publicar el mensaje en Slack."""


def escape(text: str) -> str:
    """Escapa los caracteres especiales del formato de texto de Slack.

    Los datos de la alarma pueden venir del atacante (por ejemplo el nombre
    de un usuario). Sin escapar, alguien podria meter links o menciones
    como <!channel> en nuestro mensaje.
    """
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_message(alert: Alert, reputation: IpReputation | None, verdict: TriageVerdict) -> dict:
    """Arma el mensaje de Slack (Block Kit) para una alarma ya analizada."""
    emoji = SEVERITY_EMOJI.get(verdict.severity, ":white_circle:")
    score = f"{reputation.abuse_confidence_score}/100" if reputation else "sin datos"

    fields = [
        f"*Gravedad:*\n{emoji} {verdict.severity}",
        f"*Accion sugerida:*\n{ACTION_TEXT[verdict.recommended_action]}",
        f"*Usuario:*\n{escape(alert.user_name or '-')}",
        f"*IP origen:*\n`{escape(alert.remote_ip or '-')}`",
        f"*AbuseIPDB:*\n{score}",
        f"*Cuenta / region:*\n{alert.account_id} / {alert.region}",
    ]

    blocks: list[dict] = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"Alerta de seguridad: {verdict.severity}"},
        },
        {"type": "section", "text": {"type": "mrkdwn", "text": escape(verdict.summary)}},
        {"type": "section", "fields": [{"type": "mrkdwn", "text": f} for f in fields]},
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": "\n".join(f"• {escape(r)}" for r in verdict.reasons)
                    + f"\n_Analista: {verdict.analyst} · Finding: {escape(alert.finding_id)}_",
                }
            ],
        },
        {"type": "actions", "elements": _buttons(alert)},
    ]

    return {
        # "text" es lo que se ve en la notificacion del celular.
        "text": f"{emoji} {verdict.severity}: {escape(alert.title)}",
        "blocks": blocks,
    }


def _buttons(alert: Alert) -> list[dict]:
    """Botones de accion. Al tocarlos, Slack avisa a la URL de interactividad
    de la app (cuando el robot este desplegado en AWS)."""
    value = json.dumps({"finding_id": alert.finding_id, "access_key_id": alert.access_key_id})
    buttons = []
    if alert.access_key_id:
        buttons.append(
            {
                "type": "button",
                "action_id": "disable_access_key",
                "style": "danger",
                "text": {"type": "plain_text", "text": "Desactivar access key"},
                "value": value,
                # Pide confirmacion antes de una accion destructiva.
                "confirm": {
                    "title": {"type": "plain_text", "text": "Desactivar access key"},
                    "text": {
                        "type": "mrkdwn",
                        "text": f"Se va a desactivar `{escape(alert.access_key_id)}`. Continuar?",
                    },
                    "confirm": {"type": "plain_text", "text": "Desactivar"},
                    "deny": {"type": "plain_text", "text": "Cancelar"},
                },
            }
        )
    buttons.append(
        {
            "type": "button",
            "action_id": "ignore_finding",
            "text": {"type": "plain_text", "text": "Ignorar"},
            "value": value,
        }
    )
    return buttons


class SlackNotifier:
    def __init__(
        self,
        webhook_url: str,
        *,
        timeout: float = 5.0,
        session: requests.Session | None = None,
    ) -> None:
        if not webhook_url.startswith("https://hooks.slack.com/"):
            raise ValueError("SLACK_WEBHOOK_URL no parece un webhook de Slack")
        self._webhook_url = webhook_url
        self._timeout = timeout
        self._session = session or requests.Session()

    def send(self, message: dict) -> None:
        """Publica el mensaje. No reintenta: un POST repetido podria duplicar
        el mensaje en el canal.

        Los errores nunca incluyen la URL del webhook, porque es secreta.
        """
        try:
            response = self._session.post(self._webhook_url, json=message, timeout=self._timeout)
        except requests.RequestException as exc:
            raise SlackError(f"No se pudo conectar con Slack: {type(exc).__name__}") from exc

        if response.status_code != 200:
            # Slack explica el error en el cuerpo, por ejemplo "invalid_blocks".
            raise SlackError(f"Slack respondio {response.status_code}: {response.text[:200]}")
