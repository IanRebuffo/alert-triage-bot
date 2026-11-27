import json
from pathlib import Path

import pytest

from triage.alert import parse_guardduty_event, severity_label

SAMPLE = Path(__file__).parent.parent / "samples" / "guardduty_finding.json"


def load_sample() -> dict:
    return json.loads(SAMPLE.read_text(encoding="utf-8"))


def test_parses_key_fields_from_sample():
    alert = parse_guardduty_event(load_sample())

    assert alert.finding_type == "UnauthorizedAccess:IAMUser/MaliciousIPCaller"
    assert alert.user_name == "juan.perez"
    assert alert.access_key_id == "AKIAEXAMPLE7QHZ2LMNO"
    assert alert.remote_ip == "185.220.101.45"
    assert alert.api_call == "ListBuckets"
    assert alert.severity == 5.0
    assert alert.count == 3


def test_rejects_events_that_are_not_guardduty():
    event = load_sample()
    event["source"] = "aws.s3"

    with pytest.raises(ValueError):
        parse_guardduty_event(event)


def test_missing_optional_fields_become_none():
    event = load_sample()
    del event["detail"]["resource"]
    del event["detail"]["service"]

    alert = parse_guardduty_event(event)

    assert alert.user_name is None
    assert alert.remote_ip is None
    assert alert.count == 1


@pytest.mark.parametrize(
    ("severity", "label"),
    [(2.0, "LOW"), (4.0, "MEDIUM"), (6.9, "MEDIUM"), (7.0, "HIGH"), (9.5, "CRITICAL")],
)
def test_severity_label(severity, label):
    assert severity_label(severity) == label
