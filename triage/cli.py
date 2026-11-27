"""Corre el triage de una alarma desde la terminal, sin AWS.

Uso:
    python -m triage.cli samples/guardduty_finding.json
"""

import argparse
import json
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

from triage.abuseipdb import AbuseIPDBClient, AbuseIPDBError
from triage.alert import parse_guardduty_event, severity_label


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Triage de una alarma de GuardDuty")
    parser.add_argument("event_file", type=Path, help="JSON del evento de EventBridge")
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

    if not alert.remote_ip:
        return 0

    api_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        print("\nFalta ABUSEIPDB_API_KEY: copia .env.example a .env y completala.", file=sys.stderr)
        return 1

    try:
        rep = AbuseIPDBClient(api_key).check_ip(alert.remote_ip)
    except AbuseIPDBError as exc:
        print(f"\nError consultando AbuseIPDB: {exc}", file=sys.stderr)
        return 1

    print("\n--- AbuseIPDB ---")
    if rep is None:
        print("IP privada: no tiene reputacion publica.")
        return 0
    verdict = "MALICIOSA" if rep.is_malicious else "sin evidencia de abuso"
    print(f"Puntaje:   {rep.abuse_confidence_score}/100 -> {verdict}")
    print(f"Reportes:  {rep.total_reports}  (ultimo: {rep.last_reported_at or '-'})")
    print(f"Pais/ISP:  {rep.country_code or '-'} / {rep.isp or '-'}")
    print(f"Uso:       {rep.usage_type or '-'}")
    print(f"Tor:       {'si' if rep.is_tor else 'no'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
