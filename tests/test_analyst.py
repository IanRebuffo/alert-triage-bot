import dataclasses

import pytest

from triage.abuseipdb import IpReputation
from triage.alert import Alert
from triage.analyst import Action, RuleBasedAnalyst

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

MALICIOUS = IpReputation(
    ip="185.220.101.45",
    abuse_confidence_score=100,
    total_reports=311,
    country_code="DE",
    isp="Tor exit",
    usage_type="Data Center/Web Hosting/Transit",
    is_tor=True,
    last_reported_at="2026-11-27T21:01:56+00:00",
)

CLEAN = dataclasses.replace(MALICIOUS, abuse_confidence_score=0, total_reports=0, is_tor=False)


@pytest.fixture
def analyst() -> RuleBasedAnalyst:
    return RuleBasedAnalyst()


def test_malicious_ip_with_access_key_escalates_and_disables_key(analyst):
    verdict = analyst.analyze(ALERT, MALICIOUS)

    assert verdict.severity == "HIGH"
    assert verdict.recommended_action is Action.DISABLE_ACCESS_KEY
    assert verdict.analyst == "rule-based"
    assert any("Tor" in reason for reason in verdict.reasons)
    assert "juan.perez ejecuto ListBuckets 3 veces" in verdict.summary
    assert "100/100" in verdict.summary


def test_summary_uses_singular_for_one_occurrence(analyst):
    alert = dataclasses.replace(ALERT, count=1)

    assert "1 vez desde" in analyst.analyze(alert, MALICIOUS).summary


def test_malicious_ip_without_access_key_is_investigated(analyst):
    alert = dataclasses.replace(ALERT, access_key_id=None)

    verdict = analyst.analyze(alert, MALICIOUS)

    assert verdict.recommended_action is Action.INVESTIGATE


def test_severity_does_not_escalate_past_critical(analyst):
    alert = dataclasses.replace(ALERT, severity=9.5)

    assert analyst.analyze(alert, MALICIOUS).severity == "CRITICAL"


def test_clean_ip_with_low_severity_is_ignored(analyst):
    alert = dataclasses.replace(ALERT, severity=2.0)

    verdict = analyst.analyze(alert, CLEAN)

    assert verdict.severity == "LOW"
    assert verdict.recommended_action is Action.IGNORE


def test_missing_reputation_defaults_to_investigate(analyst):
    alert = dataclasses.replace(ALERT, severity=2.0)

    verdict = analyst.analyze(alert, None)

    assert verdict.severity == "LOW"
    assert verdict.recommended_action is Action.INVESTIGATE
    assert "Sin datos de reputacion de la IP" in verdict.reasons
