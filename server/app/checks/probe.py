"""HTTP and TLS probes for site checks."""

import asyncio
import ssl
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

import certifi
import httpx


@dataclass(frozen=True, slots=True)
class HttpResult:
    ok: bool
    status: int | None
    latency_ms: int | None
    error: str | None


def is_success(status: int) -> bool:
    """2xx and 3xx count as up. A redirect means the site answered."""
    return 200 <= status < 400


async def probe_http(
    client: httpx.AsyncClient, url: str, limit_seconds: float = 10.0
) -> HttpResult:
    started = time.perf_counter()
    try:
        resp = await client.get(url, timeout=limit_seconds, follow_redirects=False)
    except httpx.TimeoutException:
        return HttpResult(False, None, None, f"timeout after {limit_seconds:.0f}s")
    except httpx.HTTPError as exc:
        return HttpResult(False, None, None, _short_error(exc))
    latency = int((time.perf_counter() - started) * 1000)
    ok = is_success(resp.status_code)
    return HttpResult(ok, resp.status_code, latency, None if ok else f"HTTP {resp.status_code}")


def _short_error(exc: BaseException) -> str:
    text = str(exc) or type(exc).__name__
    return text if len(text) <= 300 else text[:300] + "…"


def cert_not_after(peercert: dict) -> datetime:
    """Expiry of a certificate as returned by SSLSocket.getpeercert()."""
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(peercert["notAfter"]), tz=UTC)


async def probe_cert_expiry(url: str, limit_seconds: float = 10.0) -> datetime:
    """Expiry of the certificate the site presents. Raises if the handshake fails,
    including when the certificate does not verify."""
    parts = urlsplit(url)
    host = parts.hostname
    if parts.scheme != "https" or not host:
        raise ValueError("not an https URL")
    port = parts.port or 443
    # Same trust store as the HTTP probe (httpx uses certifi), on every OS.
    ctx = ssl.create_default_context(cafile=certifi.where())
    _, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ctx, server_hostname=host),
        timeout=limit_seconds,
    )
    try:
        ssl_obj = writer.get_extra_info("ssl_object")
        peercert = ssl_obj.getpeercert() if ssl_obj else None
        if not peercert:
            raise ssl.SSLError("no peer certificate")
        return cert_not_after(peercert)
    finally:
        writer.close()
