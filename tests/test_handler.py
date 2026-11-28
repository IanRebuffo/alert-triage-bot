import json
from pathlib import Path

import pytest
import responses

from triage import handler
from triage.abuseipdb import CHECK_URL
from triage.slack import SlackError

SAMPLE = Path(__file__).parent.parent / "samples" / "guardduty_finding.json"
WEBHOOK = "https://hooks.slack.com/services/T000/B000/secret-token"
SECRETS = {"ABUSEIPDB_API_KEY": "test-key", "SLACK_WEBHOOK_URL": WEBHOOK}


def load_sample() -> dict:
    return json.loads(SAMPLE.read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def no_retry_sessions(monkeypatch):
    # Evita las esperas de los reintentos en los tests.
    import requests

    monkeypatch.setattr("triage.abuseipdb._build_session", requests.Session)


@responses.activate
def test_handle_triages_and_posts_to_slack():
    responses.get(CHECK_URL, json={"data": {"ipAddress": "185.220.101.45", "abuseConfidenceScore": 100}})
    responses.post(WEBHOOK, body="ok")

    result = handler.handle(load_sample(), SECRETS)

    assert result == {
        "finding_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
        "severity": "HIGH",
        "recommended_action": "DISABLE_ACCESS_KEY",
    }
    slack_body = json.loads(responses.calls[1].request.body)
    assert "HIGH" in slack_body["text"]


@responses.activate
def test_handle_works_without_abuseipdb_key():
    responses.post(WEBHOOK, body="ok")

    result = handler.handle(load_sample(), {"SLACK_WEBHOOK_URL": WEBHOOK})

    assert result["severity"] == "MEDIUM"
    assert len(responses.calls) == 1


@responses.activate
def test_slack_failure_propagates_so_lambda_retries():
    responses.get(CHECK_URL, json={"data": {"ipAddress": "185.220.101.45", "abuseConfidenceScore": 0}})
    responses.post(WEBHOOK, status=500, body="internal_error")

    with pytest.raises(SlackError):
        handler.handle(load_sample(), SECRETS)


def test_lambda_handler_uses_loaded_secrets(monkeypatch):
    captured = {}

    def fake_handle(event, secrets):
        captured["secrets"] = secrets
        return {"ok": True}

    monkeypatch.setattr(handler, "load_secrets", lambda: SECRETS)
    monkeypatch.setattr(handler, "handle", fake_handle)

    assert handler.lambda_handler(load_sample(), None) == {"ok": True}
    assert captured["secrets"] is SECRETS
