"""Verified-owner checks for enabling safe light probing."""
from __future__ import annotations

import hashlib
from urllib.parse import urljoin, urlparse

import dns.resolver
from bs4 import BeautifulSoup

from app.safety.ssrf import safe_fetch, validate_url_ssrf


def generate_verification_token(target_url: str) -> str:
    """Generate a deterministic, non-secret verification token for a target origin."""
    parsed = urlparse(target_url.strip())
    origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    digest = hashlib.sha256(f"cph-verify:{origin}".encode("utf-8")).hexdigest()[:20]
    return f"cph-verify-{digest}"


async def verify_site_ownership(
    target_url: str,
    *,
    allow_local_sample: bool = False,
) -> tuple[bool, str | None, str]:
    """Verify ownership via meta tag, /.well-known/cyberpowerhouse-verify.txt, or DNS TXT.

    Returns (verified, method, expected_token).
    """
    normalized = validate_url_ssrf(target_url, allow_local_sample=allow_local_sample)
    token = generate_verification_token(normalized)
    parsed = urlparse(normalized)
    hostname = parsed.hostname or ""

    # 1. Check /.well-known/cyberpowerhouse-verify.txt
    well_known_url = urljoin(f"{parsed.scheme}://{parsed.netloc}/", ".well-known/cyberpowerhouse-verify.txt")
    try:
        resp, _ = await safe_fetch(well_known_url, allow_local_sample=allow_local_sample, timeout=6.0)
        if resp.status_code == 200 and token in resp.text:
            return True, "well-known", token
    except Exception:
        pass

    # 2. Check HTML <meta name="cyberpowerhouse-verify" content="<token>">
    try:
        resp, _ = await safe_fetch(normalized, allow_local_sample=allow_local_sample, timeout=6.0)
        if resp.status_code == 200:
            soup = BeautifulSoup(resp.text, "html.parser")
            meta = soup.find("meta", attrs={"name": "cyberpowerhouse-verify"})
            if meta and meta.get("content", "").strip() == token:
                return True, "meta-tag", token
    except Exception:
        pass

    # 3. Check DNS TXT record
    if hostname and hostname not in {"localhost", "127.0.0.1"}:
        try:
            answers = dns.resolver.resolve(hostname, "TXT", lifetime=4.0)
            for rdata in answers:
                txt_val = "".join(
                    s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s)
                    for s in getattr(rdata, "strings", [str(rdata)])
                )
                if f"cyberpowerhouse-verify={token}" in txt_val or token in txt_val:
                    return True, "dns-txt", token
        except Exception:
            pass

    return False, None, token
