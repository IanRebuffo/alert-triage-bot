"""Corre el triage de una alarma desde la terminal, sin AWS.

Uso:
    python -m triage.cli samples/guardduty_finding.json
    python -m triage.cli samples/guardduty_finding.json --slack
"""

import argparse
import json
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

from triage.abuseipdb import AbuseIPDBClient, AbuseIPDBError, IpReputation
from triage.alert import Alert, parse_guardduty_event, severity_label
from triage.analyst import RuleBasedAnalyst
from triage.slack import SlackError, SlackNotifier, build_message


def enrich_ip(alert: Alert) -> IpReputation | None:
    """Consulta la IP en AbuseIPDB. Si no se puede, avisa y devuelve None.

    El enriquecimiento es un "extra": si falla, el triage sigue con menos
    datos en vez de cortarse, y la alarma no se pierde.
    """
    if not alert.remote_ip:
        return None

    api_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        print("Aviso: falta ABUSEIPDB_API_KEY en .env, sigo sin reputacion de IP.", file=sys.stderr)
        return None

    try:
        return AbuseIPDBClient(api_key).check_ip(alert.remote_ip)
    except AbuseIPDBError as exc:
        print(f"Aviso: {exc}. Sigo sin reputacion de IP.", file=sys.stderr)
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Triage de una alarma de GuardDuty")
    parser.add_argument("event_file", type=Path, help="JSON del evento de EventBridge")
    parser.add_argument("--slack", action="store_true", help="publicar el veredicto en Slack")
    args = parser.parse_args(argv)

    load_dotenv()

    event = json.loads(args.event_file.read_text(encoding="utf-8"))
    alert = parse_guardduty_event(event)

    print(f"Alarma:    {alert.title}")
    print(f"Tipo:      {alert.finding_type}")
    print(f"Gravedad:  {severity_label(alert.severity)} ({alert.severity})")
    print(f"Usuario:   {alert.user_name or '-'}  (key {alert.access_key_id or '-'})")
    print(f"Accion:    {alert.api_call or '-'}  x{alert.count}")
    print(f"IP origen: {alert.remote_ip or '-'}")

    reputation = enrich_ip(alert)

    print("\n--- AbuseIPDB ---")
    if reputation is None:
        print("Sin datos de reputacion.")
    else:
        verdict_ip = "MALICIOSA" if reputation.is_malicious else "sin evidencia de abuso"
        print(f"Puntaje:   {reputation.abuse_confidence_score}/100 -> {verdict_ip}")
        print(f"Reportes:  {reputation.total_reports}  (ultimo: {reputation.last_reported_at or '-'})")
        print(f"Pais/ISP:  {reputation.country_code or '-'} / {reputation.isp or '-'}")
        print(f"Uso:       {reputation.usage_type or '-'}")
        print(f"Tor:       {'si' if reputation.is_tor else 'no'}")

    verdict = RuleBasedAnalyst().analyze(alert, reputation)

    print(f"\n--- Veredicto ({verdict.analyst}) ---")
    print(f"Gravedad:  {verdict.severity}")
    print(f"Accion:    {verdict.recommended_action}")
    print(f"Resumen:   {verdict.summary}")
    print("Motivos:")
    for reason in verdict.reasons:
        print(f"  - {reason}")

    if args.slack:
        webhook_url = os.environ.get("SLACK_WEBHOOK_URL", "").strip()
        if not webhook_url:
            print("\nFalta SLACK_WEBHOOK_URL en .env.", file=sys.stderr)
            return 1
        try:
            SlackNotifier(webhook_url).send(build_message(alert, reputation, verdict))
        except (SlackError, ValueError) as exc:
            print(f"\nError publicando en Slack: {exc}", file=sys.stderr)
            return 1
        print("\nPublicado en Slack.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
