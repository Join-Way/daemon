"""Domain expiry parsers and lookup, on real response formats. No network."""

from datetime import UTC, datetime

import httpx
import pytest

from app.checks.domain import (
    DomainExpiryLookup,
    DomainLookupError,
    rdap_base_url,
    rdap_expiry,
    registrable_domain,
    whois_expiry,
    whois_referral,
)

TCINET_RU = """\
% TCI Whois Service. Terms of use:
% https://tcinet.ru/documents/whois_ru_rf.pdf (in Russian)

domain:        EXAMPLE.RU
nserver:       ns1.example.ru.
state:         REGISTERED, DELEGATED, VERIFIED
org:           EXAMPLE, LLC.
registrar:     RU-CENTER-RU
created:       1997-09-23T09:45:07Z
paid-till:     2027-09-30T21:00:00Z
free-date:     2027-11-01
source:        TCI
"""

VERISIGN_COM = """\
   Domain Name: EXAMPLE.COM
   Registry Domain ID: 2336799_DOMAIN_COM-VRSN
   Updated Date: 2024-08-14T07:01:34Z
   Creation Date: 1995-08-14T04:00:00Z
   Registry Expiry Date: 2027-08-13T04:00:00Z
   Registrar: RESERVED-Internet Assigned Numbers Authority
"""

KAZNIC_KZ = """\
Whois Server for the .kz and .xn--80ao21a top level domains.

Domain Name............: example.kz

Domain created.........: 1998-11-10 13:25:38 (GMT+0:00)
Last modified..........: 2022-12-21 08:23:43 (GMT+0:00)
Expiration date........: 2031-01-01 18:59:59 (GMT+0:00)
Domain status..........: ok - Normal state.
"""

IANA_RU = """\
% IANA WHOIS server
% for more information on IANA, visit http://www.iana.org

domain:       RU

organisation: Coordination Center for TLD RU
address:      Moscow

whois:        whois.tcinet.ru

status:       ACTIVE
remarks:      Registration information: http://www.cctld.ru/en
"""

RDAP_DOC = {
    "objectClassName": "domain",
    "ldhName": "EXAMPLE.COM",
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
        {"eventAction": "last update of RDAP database", "eventDate": "2026-12-12T10:00:00Z"},
    ],
}

BOOTSTRAP = {
    "services": [
        [["com", "net"], ["https://rdap.verisign.com/com/v1/"]],
        [
            ["org"],
            ["http://rdap.example-org.test/", "https://rdap.publicinterestregistry.org/rdap/"],
        ],
    ]
}


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("example.com", "example.com"),
        ("www.shop.example.com", "example.com"),
        ("shop.example.co.uk", "example.co.uk"),
        ("client.com.kz", "client.com.kz"),
        ("api.client.kz", "client.kz"),
        ("EXAMPLE.RU.", "example.ru"),
        ("localhost", None),
        ("192.168.1.10", None),
        ("", None),
    ],
)
def test_registrable_domain(host: str, expected: str | None) -> None:
    assert registrable_domain(host) == expected


def test_rdap_expiry() -> None:
    assert rdap_expiry(RDAP_DOC) == datetime(2027, 8, 13, 4, tzinfo=UTC)
    assert rdap_expiry({"events": []}) is None


def test_rdap_base_url_prefers_https() -> None:
    assert rdap_base_url(BOOTSTRAP, "COM") == "https://rdap.verisign.com/com/v1/"
    assert rdap_base_url(BOOTSTRAP, "org") == "https://rdap.publicinterestregistry.org/rdap/"
    assert rdap_base_url(BOOTSTRAP, "ru") is None


def test_whois_expiry_formats() -> None:
    assert whois_expiry(TCINET_RU) == datetime(2027, 9, 30, 21, tzinfo=UTC)
    assert whois_expiry(VERISIGN_COM) == datetime(2027, 8, 13, 4, tzinfo=UTC)
    assert whois_expiry(KAZNIC_KZ) == datetime(2031, 1, 1, 18, 59, 59, tzinfo=UTC)
    assert whois_expiry("Expiration Date: 14.02.2028\n") == datetime(2028, 2, 14, tzinfo=UTC)
    assert whois_expiry("domain: x\ncreated: 2020-01-01\n") is None


def test_whois_referral() -> None:
    assert whois_referral(IANA_RU) == "whois.tcinet.ru"
    assert whois_referral("nothing here") is None


def _lookup(rdap_handler, whois_responses: dict[tuple[str, str], str]) -> DomainExpiryLookup:
    async def fake_whois(server: str, query: str) -> str:
        return whois_responses[(server, query)]

    http = httpx.AsyncClient(transport=httpx.MockTransport(rdap_handler))
    return DomainExpiryLookup(http, whois=fake_whois)


async def test_lookup_uses_rdap_when_available() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "data.iana.org":
            return httpx.Response(200, json=BOOTSTRAP)
        assert str(request.url) == "https://rdap.verisign.com/com/v1/domain/example.com"
        return httpx.Response(200, json=RDAP_DOC)

    lookup = _lookup(handler, {})
    assert await lookup.expiry("example.com") == datetime(2027, 8, 13, 4, tzinfo=UTC)


async def test_lookup_falls_back_to_whois_for_tlds_without_rdap() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=BOOTSTRAP)

    lookup = _lookup(
        handler,
        {("whois.iana.org", "ru"): IANA_RU, ("whois.tcinet.ru", "example.ru"): TCINET_RU},
    )
    assert await lookup.expiry("example.ru") == datetime(2027, 9, 30, 21, tzinfo=UTC)


async def test_lookup_reports_missing_expiry() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=BOOTSTRAP)

    lookup = _lookup(
        handler,
        {("whois.iana.org", "ru"): IANA_RU, ("whois.tcinet.ru", "example.ru"): "domain: x\n"},
    )
    with pytest.raises(DomainLookupError, match="no expiry date"):
        await lookup.expiry("example.ru")
