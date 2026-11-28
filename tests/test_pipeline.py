import json
from pathlib import Path

import requests
import responses

from triage.abuseipdb import CHECK_URL, AbuseIPDBClient
from triage.analyst import Action, RuleBasedAnalyst
from triage.pipeline import triage_event

SAMPLE = Path(__file__).parent.parent / "samples" / "guardduty_finding.json"


def load_sample() -> dict:
    return json.loads(SAMPLE.read_text(encoding="utf-8"))


def client() -> AbuseIPDBClient:
    return AbuseIPDBClient("test-key", session=requests.Session())


@responses.activate
def test_full_triage_with_malicious_ip():
    responses.get(
        CHECK_URL,
        json={
            "data": {
                "ipAddress": "185.220.101.45",
                "abuseConfidenceScore": 100,
                "totalReports": 311,
                "isTor": True,
            }
        },
    )

    result = triage_event(load_sample(), abuseipdb=client(), analyst=RuleBasedAnalyst())

    assert result.reputation.abuse_confidence_score == 100
    assert result.verdict.severity == "HIGH"
    assert result.verdict.recommended_action is Action.DISABLE_ACCESS_KEY


@responses.activate
def test_enrichment_failure_does_not_stop_triage():
    responses.get(CHECK_URL, status=503)

    result = triage_event(load_sample(), abuseipdb=client(), analyst=RuleBasedAnalyst())

    assert result.reputation is None
    assert result.verdict.recommended_action is Action.INVESTIGATE


def test_triage_without_enrichment_client():
    result = triage_event(load_sample(), abuseipdb=None, analyst=RuleBasedAnalyst())

    assert result.reputation is None
    assert result.verdict.severity == "MEDIUM"
