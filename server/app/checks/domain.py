"""Domain expiry lookup: RDAP first, WHOIS for TLDs without RDAP (.ru, .kz, ...).

Parsers are pure functions tested on real responses. Network code is thin and
injectable.
"""

import asyncio
import re
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import httpx

IANA_RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
IANA_WHOIS = "whois.iana.org"
WHOIS_PORT = 43
_BOOTSTRAP_TTL_SECONDS = 24 * 3600

# Second-level registry suffixes where the registrable domain has three labels.
# Not a full public suffix list: covers what agencies in our region commonly use.
_MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "com.ru", "net.ru", "org.ru", "pp.ru", "msk.ru", "spb.ru",
    "com.kz", "org.kz", "gov.kz", "edu.kz",
    "com.ua", "kiev.ua", "com.by", "co.il", "com.tr", "com.br", "co.jp",
}  # fmt: skip


def registrable_domain(hostname: str) -> str | None:
    """The domain a registrar sells, e.g. "shop.example.co.uk" -> "example.co.uk"."""
    host = hostname.strip(".").lower()
    if not host or host.replace(".", "").isdigit() or ":" in host:
        return None  # IP addresses have no domain expiry
    labels = host.split(".")
    if len(labels) < 2:
        return None
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _parse_dt(value: str) -> datetime | None:
    # Drop a trailing zone note such as "(GMT+0:00)"; registries that add it use UTC.
    value = re.sub(r"\s*\([^)]*\)\s*$", "", value.strip())
    candidates = [value, value.replace("Z", "+00:00")]
    for v in candidates:
        try:
            dt = datetime.fromisoformat(v)
        except ValueError:
            continue
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    for fmt in ("%Y.%m.%d", "%d.%m.%Y", "%Y-%m-%d %H:%M:%S", "%d-%b-%Y", "%Y/%m/%d"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def rdap_expiry(doc: Mapping[str, Any]) -> datetime | None:
    """Expiration date from an RDAP domain response."""
    for event in doc.get("events", []):
        if event.get("eventAction") == "expiration" and event.get("eventDate"):
            return _parse_dt(str(event["eventDate"]))
    return None


def rdap_base_url(bootstrap: Mapping[str, Any], tld: str) -> str | None:
    """RDAP server for a TLD from the IANA bootstrap file."""
    for tlds, urls in bootstrap.get("services", []):
        if tld.lower() in (t.lower() for t in tlds) and urls:
            https = [u for u in urls if u.startswith("https://")]
            return (https or urls)[0].rstrip("/") + "/"
    return None


_WHOIS_EXPIRY = re.compile(
    r"^\s*(?:paid-till|registry expiry date|registrar registration expiration date|"
    r"expiration date|expiry date|expires on|expires|expire date|"
    # KazNIC pads keys with dots: "Expiration date........: 2031-01-01 18:59:59 (GMT+0:00)"
    r"domain expiration date|free-date|expiration time)[\s.]*:\s*(.+?)\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_WHOIS_REFER = re.compile(r"^\s*(?:refer|whois)\s*:\s*(\S+)\s*$", re.IGNORECASE | re.MULTILINE)


def whois_expiry(text: str) -> datetime | None:
    """Expiration date from a WHOIS response, across common registry formats."""
    for match in _WHOIS_EXPIRY.finditer(text):
        dt = _parse_dt(match.group(1))
        if dt:
            return dt
    return None


def whois_referral(text: str) -> str | None:
    """The TLD's WHOIS server from a whois.iana.org response."""
    match = _WHOIS_REFER.search(text)
    return match.group(1) if match else None


class DomainLookupError(Exception):
    pass


async def whois_query(server: str, query: str, limit_seconds: float = 10.0) -> str:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(server, WHOIS_PORT), timeout=limit_seconds
    )
    try:
        writer.write(query.encode("idna") + b"\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(256 * 1024), timeout=limit_seconds)
    finally:
        writer.close()
    return data.decode("utf-8", errors="replace")


class DomainExpiryLookup:
    """Looks up domain expiry. Caches the IANA RDAP bootstrap for a day."""

    def __init__(self, http: httpx.AsyncClient, whois=whois_query) -> None:
        self._http = http
        self._whois = whois
        self._bootstrap: Mapping[str, Any] | None = None
        self._bootstrap_at = 0.0

    async def _rdap_bootstrap(self) -> Mapping[str, Any]:
        stale = time.monotonic() - self._bootstrap_at > _BOOTSTRAP_TTL_SECONDS
        if self._bootstrap is not None and not stale:
            return self._bootstrap
        resp = await self._http.get(IANA_RDAP_BOOTSTRAP)
        resp.raise_for_status()
        bootstrap: Mapping[str, Any] = resp.json()
        self._bootstrap, self._bootstrap_at = bootstrap, time.monotonic()
        return bootstrap

    async def expiry(self, domain: str) -> datetime:
        tld = domain.rsplit(".", 1)[-1]
        base = rdap_base_url(await self._rdap_bootstrap(), tld)
        if base:
            resp = await self._http.get(
                f"{base}domain/{domain}", headers={"Accept": "application/rdap+json"}
            )
            if resp.status_code == 200:
                found = rdap_expiry(resp.json())
                if found:
                    return found
            elif resp.status_code == 404:
                raise DomainLookupError(f"{domain}: not found in RDAP")

        iana = await self._whois(IANA_WHOIS, tld)
        server = whois_referral(iana)
        if not server:
            raise DomainLookupError(f"{domain}: no RDAP or WHOIS server for .{tld}")
        found = whois_expiry(await self._whois(server, domain))
        if not found:
            raise DomainLookupError(f"{domain}: no expiry date in WHOIS from {server}")
        return found
