import pytest
import requests
import responses
from responses import matchers

from triage.abuseipdb import CHECK_URL, AbuseIPDBClient, AbuseIPDBError

FAKE_KEY = "test-key-not-real"

CHECK_RESPONSE = {
    "data": {
        "ipAddress": "185.220.101.45",
        "isPublic": True,
        "ipVersion": 4,
        "isWhitelisted": False,
        "abuseConfidenceScore": 100,
        "countryCode": "DE",
        "usageType": "Data Center/Web Hosting/Transit",
        "isp": "Example Hosting",
        "domain": "example.net",
        "hostnames": [],
        "isTor": True,
        "totalReports": 1520,
        "numDistinctUsers": 310,
        "lastReportedAt": "2026-11-27T22:51:03+00:00",
    }
}


@pytest.fixture
def client() -> AbuseIPDBClient:
    # Sesion sin reintentos para que los tests sean rapidos y deterministas.
    return AbuseIPDBClient(FAKE_KEY, session=requests.Session())


@responses.activate
def test_check_ip_returns_reputation(client):
    responses.get(
        CHECK_URL,
        json=CHECK_RESPONSE,
        match=[
            matchers.header_matcher({"Key": FAKE_KEY, "Accept": "application/json"}),
            matchers.query_param_matcher({"ipAddress": "185.220.101.45", "maxAgeInDays": "90"}),
        ],
    )

    rep = client.check_ip("185.220.101.45")

    assert rep is not None
    assert rep.abuse_confidence_score == 100
    assert rep.total_reports == 1520
    assert rep.country_code == "DE"
    assert rep.is_tor is True
    assert rep.is_malicious is True


@responses.activate
def test_low_score_is_not_malicious(client):
    body = {"data": {**CHECK_RESPONSE["data"], "abuseConfidenceScore": 0, "isTor": False}}
    responses.get(CHECK_URL, json=body)

    rep = client.check_ip("185.220.101.45")

    assert rep.is_malicious is False


@responses.activate
def test_private_ip_is_skipped_without_calling_api(client):
    assert client.check_ip("10.0.0.5") is None
    assert len(responses.calls) == 0


def test_invalid_ip_raises_value_error(client):
    with pytest.raises(ValueError):
        client.check_ip("not-an-ip")


@responses.activate
def test_unauthorized_raises_without_leaking_key(client):
    responses.get(CHECK_URL, status=401, json={"errors": [{"detail": "Authentication failed"}]})

    with pytest.raises(AbuseIPDBError) as exc_info:
        client.check_ip("185.220.101.45")

    assert "401" in str(exc_info.value)
    assert FAKE_KEY not in str(exc_info.value)


@responses.activate
def test_rate_limit_raises(client):
    responses.get(CHECK_URL, status=429)

    with pytest.raises(AbuseIPDBError, match="429"):
        client.check_ip("185.220.101.45")


@responses.activate
def test_connection_error_is_wrapped(client):
    responses.get(CHECK_URL, body=requests.ConnectionError("boom"))

    with pytest.raises(AbuseIPDBError, match="conectar"):
        client.check_ip("185.220.101.45")


def test_empty_api_key_is_rejected():
    with pytest.raises(ValueError):
        AbuseIPDBClient("")
