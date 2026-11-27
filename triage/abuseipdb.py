"""Consulta la reputacion de una IP en AbuseIPDB.

AbuseIPDB es una base de datos publica donde empresas de todo el mundo
reportan IPs que las atacaron. Le preguntamos "esta IP es conocida por
ataques?" y nos devuelve un puntaje de 0 a 100.

Docs de la API: https://docs.abuseipdb.com/#check-endpoint
"""

import ipaddress
from dataclasses import dataclass

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

CHECK_URL = "https://api.abuseipdb.com/api/v2/check"

# A partir de este puntaje consideramos que la IP es maliciosa.
MALICIOUS_SCORE_THRESHOLD = 50


class AbuseIPDBError(Exception):
    """La consulta a AbuseIPDB fallo (red, clave invalida, limite, etc.)."""


@dataclass(frozen=True)
class IpReputation:
    """Lo que AbuseIPDB sabe de una IP."""

    ip: str
    abuse_confidence_score: int
    total_reports: int
    country_code: str | None
    isp: str | None
    usage_type: str | None
    is_tor: bool
    last_reported_at: str | None

    @property
    def is_malicious(self) -> bool:
        return self.abuse_confidence_score >= MALICIOUS_SCORE_THRESHOLD


def _build_session() -> requests.Session:
    """Sesion HTTP que reintenta sola si AbuseIPDB falla momentaneamente.

    Solo reintenta errores del servidor (5xx) y de conexion, con espera
    creciente entre intentos (0.5s, 1s, 2s). No reintenta 429 (limite de
    consultas): el limite del plan gratis es diario, reintentar no sirve.
    """
    retry = Retry(
        total=3,
        backoff_factor=0.5,
        status_forcelist=(500, 502, 503, 504),
        allowed_methods=frozenset({"GET"}),
        raise_on_status=False,
    )
    session = requests.Session()
    session.mount("https://", HTTPAdapter(max_retries=retry))
    return session


class AbuseIPDBClient:
    def __init__(
        self,
        api_key: str,
        *,
        timeout: float = 5.0,
        max_age_days: int = 90,
        session: requests.Session | None = None,
    ) -> None:
        if not api_key:
            raise ValueError("Falta la API key de AbuseIPDB")
        self._api_key = api_key
        self._timeout = timeout
        self._max_age_days = max_age_days
        self._session = session or _build_session()

    def check_ip(self, ip: str) -> IpReputation | None:
        """Devuelve la reputacion de la IP, o None si es una IP privada.

        Las IPs privadas (10.x, 192.168.x, etc.) no existen en internet, asi
        que no tienen reputacion: no gastamos una consulta en ellas.
        Lanza ValueError si el texto no es una IP valida.
        """
        address = ipaddress.ip_address(ip)
        if not address.is_global:
            return None

        try:
            response = self._session.get(
                CHECK_URL,
                headers={"Key": self._api_key, "Accept": "application/json"},
                params={"ipAddress": str(address), "maxAgeInDays": self._max_age_days},
                timeout=self._timeout,
            )
        except requests.RequestException as exc:
            raise AbuseIPDBError(f"No se pudo conectar con AbuseIPDB: {type(exc).__name__}") from exc

        # Los mensajes de error nunca incluyen la API key.
        if response.status_code == 401:
            raise AbuseIPDBError("AbuseIPDB rechazo la API key (401). Revisa ABUSEIPDB_API_KEY en .env")
        if response.status_code == 429:
            raise AbuseIPDBError("Se alcanzo el limite de consultas de AbuseIPDB (429)")
        if response.status_code != 200:
            raise AbuseIPDBError(f"AbuseIPDB respondio con error {response.status_code}")

        data = response.json()["data"]
        return IpReputation(
            ip=data["ipAddress"],
            abuse_confidence_score=int(data["abuseConfidenceScore"]),
            total_reports=int(data.get("totalReports", 0)),
            country_code=data.get("countryCode"),
            isp=data.get("isp"),
            usage_type=data.get("usageType"),
            is_tor=bool(data.get("isTor", False)),
            last_reported_at=data.get("lastReportedAt"),
        )
