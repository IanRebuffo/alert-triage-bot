import dataclasses
import json

import pytest
import requests
import responses

from triage.abuseipdb import IpReputation
from triage.alert import Alert
from triage.analyst import Action, TriageVerdict
from triage.slack import SlackError, SlackNotifier, build_message, escape

WEBHOOK = "https://hooks.slack.com/services/T000/B000/secret-token"

ALERT = Alert(
    finding_id="abc",
    finding_type="UnauthorizedAccess:IAMUser/MaliciousIPCaller",
    title="API ListBuckets was invoked from a known malicious IP address.",
    severity=5.0,
    account_id="123456789012",
    region="us-east-1",
    user_name="juan.perez",
    access_key_id="AKIAEXAMPLE7QHZ2LMNO",
    remote_ip="185.220.101.45",
    api_call="ListBuckets",
    count=3,
)

REPUTATION = IpReputation(
    ip="185.220.101.45",
    abuse_confidence_score=100,
    total_reports=311,
    country_code="DE",
    isp="Tor exit",
    usage_type=None,
    is_tor=True,
    last_reported_at=None,
)

VERDICT = TriageVerdict(
    severity="HIGH",
    summary="juan.perez ejecuto ListBuckets 3 veces desde 185.220.101.45.",
    recommended_action=Action.DISABLE_ACCESS_KEY,
    reasons=("AbuseIPDB: 100/100 con 311 reportes",),
    analyst="rule-based",
)


def action_ids(message: dict) -> list[str]:
    actions = next(b for b in message["blocks"] if b["type"] == "actions")
    return [e["action_id"] for e in actions["elements"]]


def test_message_contains_verdict_and_buttons():
    message = build_message(ALERT, REPUTATION, VERDICT)
    rendered = json.dumps(message, ensure_ascii=False)

    assert "HIGH" in message["text"]
    assert "100/100" in rendered
    assert "Desactivar la access key" in rendered
    assert action_ids(message) == ["disable_access_key", "ignore_finding"]


def test_disable_button_requires_confirmation_and_carries_key():
    message = build_message(ALERT, REPUTATION, VERDICT)
    actions = next(b for b in message["blocks"] if b["type"] == "actions")
    disable = actions["elements"][0]

    assert "confirm" in disable
    assert json.loads(disable["value"]) == {"finding_id": "abc", "access_key_id": "AKIAEXAMPLE7QHZ2LMNO"}


def test_no_disable_button_without_access_key():
    alert = dataclasses.replace(ALERT, access_key_id=None)

    assert action_ids(build_message(alert, REPUTATION, VERDICT)) == ["ignore_finding"]


def test_missing_reputation_is_shown_as_no_data():
    rendered = json.dumps(build_message(ALERT, None, VERDICT), ensure_ascii=False)

    assert "sin datos" in rendered


def test_untrusted_fields_are_escaped():
    alert = dataclasses.replace(ALERT, user_name="<!channel> <https://evil.example|click>")

    rendered = json.dumps(build_message(alert, REPUTATION, VERDICT))

    assert "<!channel>" not in rendered
    assert "&lt;!channel&gt;" in rendered


def test_escape():
    assert escape("a & <b>") == "a &amp; &lt;b&gt;"


@responses.activate
def test_send_posts_json_to_webhook():
    responses.post(WEBHOOK, body="ok")
    message = build_message(ALERT, REPUTATION, VERDICT)

    SlackNotifier(WEBHOOK).send(message)

    assert json.loads(responses.calls[0].request.body) == message


@responses.activate
def test_send_error_does_not_leak_webhook_url():
    responses.post(WEBHOOK, status=400, body="invalid_blocks")

    with pytest.raises(SlackError) as exc_info:
        SlackNotifier(WEBHOOK).send({"text": "x"})

    assert "invalid_blocks" in str(exc_info.value)
    assert "secret-token" not in str(exc_info.value)


@responses.activate
def test_connection_error_is_wrapped():
    responses.post(WEBHOOK, body=requests.ConnectionError("boom"))

    with pytest.raises(SlackError, match="conectar"):
        SlackNotifier(WEBHOOK).send({"text": "x"})


def test_rejects_non_slack_url():
    with pytest.raises(ValueError):
        SlackNotifier("https://evil.example/hook")
