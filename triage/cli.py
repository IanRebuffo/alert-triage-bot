"""Corre el triage de una alarma desde la terminal, sin AWS.

Uso:
    python -m triage.cli samples/guardduty_finding.json
    python -m triage.cli samples/guardduty_finding.json --slack
"""

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

from triage.abuseipdb import AbuseIPDBClient
from triage.alert import severity_label
from triage.analyst import RuleBasedAnalyst
from triage.pipeline import triage_event
from triage.slack import SlackError, SlackNotifier, build_message


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Triage de una alarma de GuardDuty")
    parser.add_argument("event_file", type=Path, help="JSON del evento de EventBridge")
    parser.add_argument("--slack", action="store_true", help="publicar el veredicto en Slack")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.WARNING, format="Aviso: %(message)s")
    load_dotenv()

    api_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        print("Aviso: falta ABUSEIPDB_API_KEY en .env, sigo sin reputacion de IP.", file=sys.stderr)
    abuseipdb = AbuseIPDBClient(api_key) if api_key else None

    event = json.loads(args.event_file.read_text(encoding="utf-8"))
    result = triage_event(event, abuseipdb=abuseipdb, analyst=RuleBasedAnalyst())
    alert, reputation, verdict = result.alert, result.reputation, result.verdict

    print(f"Alarma:    {alert.title}")
    print(f"Tipo:      {alert.finding_type}")
    print(f"Gravedad:  {severity_label(alert.severity)} ({alert.severity})")
    print(f"Usuario:   {alert.user_name or '-'}  (key {alert.access_key_id or '-'})")
    print(f"Accion:    {alert.api_call or '-'}  x{alert.count}")
    print(f"IP origen: {alert.remote_ip or '-'}")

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
