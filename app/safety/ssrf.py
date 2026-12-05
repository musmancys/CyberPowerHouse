"""SSRF protection, DNS validation, and safe HTTP fetching."""
from __future__ import annotations

import ipaddress
import socket
from typing import Optional
from urllib.parse import urljoin, urlparse

import httpx

from app.config import get_settings

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "169.254.169.254",
    "100.100.100.200",
    "fd00:ec2::254",
}

ALLOWED_SCHEMES = {"http", "https"}


class SSRFError(ValueError):
    """Raised when a URL fails SSRF or safety validation."""


def is_ip_blocked(ip_str: str) -> bool:
    """Return True if the IP address is private, loopback, link-local, or reserved."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True

    # Carrier-grade NAT 100.64.0.0/10
    if isinstance(ip, ipaddress.IPv4Address):
        cgnat = ipaddress.ip_network("100.64.0.0/10")
        if ip in cgnat:
            return True

    return False


def is_inprocess_demo_url(url: str) -> bool:
    """Return True ONLY for the internal in-process demo-site sentinel URL."""
    parsed = urlparse((url or "").strip())
    return (
        parsed.scheme.lower() in ALLOWED_SCHEMES
        and (parsed.hostname or "").lower().rstrip(".") == "demo-site.local"
        and parsed.path.startswith("/demo-site")
    )


def validate_url_ssrf(url: str, *, allow_local_sample: bool = False) -> str:
    """Validate a URL scheme, hostname, and resolved IPs against SSRF rules.

    Returns the normalized URL if safe; raises SSRFError otherwise.
    """
    if not url or not isinstance(url, str):
        raise SSRFError("URL is required.")

    url = url.strip()
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise SSRFError(f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed.")

    if not parsed.netloc or not parsed.hostname:
        raise SSRFError("Invalid URL: missing hostname.")

    if parsed.username or parsed.password:
        raise SSRFError("URLs with embedded credentials are not allowed.")

    hostname = parsed.hostname.lower().rstrip(".")

    # Built-in local sample site exception (strictly 127.0.0.1 / localhost / in-process demo-site)
    if allow_local_sample and (
        hostname in {"127.0.0.1", "localhost"} or is_inprocess_demo_url(url)
    ):
        return url

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".internal") or hostname.endswith(".local"):
        raise SSRFError(f"Blocked internal or metadata hostname: {hostname}")

    # Direct IP literal check
    try:
        ipaddress.ip_address(hostname)
        if is_ip_blocked(hostname):
            raise SSRFError(f"Blocked non-public IP address: {hostname}")
        return url
    except ValueError:
        pass

    # DNS resolution check (protects against private DNS & checks all A/AAAA records)
    try:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFError(f"Could not resolve hostname '{hostname}': {exc}") from exc

    if not addr_info:
        raise SSRFError(f"No DNS records found for '{hostname}'.")

    for family, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0]
        if is_ip_blocked(ip_str):
            raise SSRFError(
                f"Hostname '{hostname}' resolves to a restricted IP ({ip_str})."
            )

    return url


async def safe_fetch(
    url: str,
    *,
    allow_local_sample: bool = False,
    timeout: Optional[float] = None,
    max_redirects: Optional[int] = None,
    max_bytes: Optional[int] = None,
    headers: Optional[dict[str, str]] = None,
) -> tuple[httpx.Response, list[str]]:
    """Fetch a URL safely with SSRF checks on initial URL and every redirect hop.

    Returns (final_response, redirect_chain_urls).
    """
    settings = get_settings()
    timeout = timeout or settings.http_timeout_seconds
    max_redirects = max_redirects if max_redirects is not None else settings.max_http_redirects
    max_bytes = max_bytes or settings.max_response_bytes

    req_headers = {
        "User-Agent": settings.user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    if headers:
        req_headers.update(headers)

    current_url = validate_url_ssrf(url, allow_local_sample=allow_local_sample)
    chain: list[str] = [current_url]

    if allow_local_sample and is_inprocess_demo_url(current_url):
        from app.main import app as main_app

        client_cm = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=main_app),
            follow_redirects=False,
            timeout=httpx.Timeout(timeout),
        )
    else:
        client_cm = httpx.AsyncClient(
            follow_redirects=False,
            timeout=httpx.Timeout(timeout),
            verify=True,
        )

    async with client_cm as client:
        for _ in range(max_redirects + 1):
            resp = await client.get(current_url, headers=req_headers)
            if resp.is_redirect and "location" in resp.headers:
                next_url = urljoin(current_url, resp.headers["location"])
                current_url = validate_url_ssrf(
                    next_url, allow_local_sample=allow_local_sample
                )
                chain.append(current_url)
                continue

            if len(resp.content) > max_bytes:
                raise SSRFError(
                    f"Response exceeded maximum allowed size ({max_bytes} bytes)."
                )
            return resp, chain

    raise SSRFError(f"Exceeded maximum redirect limit ({max_redirects}).")
