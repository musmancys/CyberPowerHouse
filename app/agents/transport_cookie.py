"""Agent 2: TransportAndCookieAnalyst — TLS, HTTP headers scorecard, CORS, mixed content, and deep cookie/JWT analysis."""
from __future__ import annotations

import base64
import json
import math
import re
import socket
import ssl
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from urllib.parse import urlparse

from bs4 import BeautifulSoup
from cryptography import x509

from app.agents.base import BaseAgent
from app.models import (
    Confidence,
    CookieInfo,
    Finding,
    HeaderScoreItem,
    ScanTarget,
    Severity,
)
from app.safety.ssrf import safe_fetch

SESSION_NAME_RE = re.compile(r"(sess|sid|auth|token|jwt|login|user|csrf|xsrf|connect\.sid|phpsessid|jsessionid)", re.I)
TRACKING_NAME_RE = re.compile(r"(_ga|_gid|_fbp|_fbc|utm|track|analytics|pixel|ad)", re.I)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {ch: s.count(ch) for ch in set(s)}
    return -sum((c / len(s)) * math.log2(c / len(s)) for c in freq.values())


def _b64url_decode(segment: str) -> dict | None:
    try:
        padded = segment + "=" * (-len(segment) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        return json.loads(raw.decode("utf-8", errors="ignore"))
    except Exception:
        return None


def _inspect_tls(hostname: str, port: int = 443) -> dict:
    """Inspect TLS protocol, cipher, and X.509 certificate metadata."""
    info: dict = {"supported": False}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                der = ssock.getpeercert(binary_form=True)
                cipher = ssock.cipher()
                proto = ssock.version()
                info["supported"] = True
                info["protocol"] = proto
                info["cipher"] = cipher[0] if cipher else "unknown"
                info["cipher_bits"] = cipher[2] if cipher and len(cipher) > 2 else 0
                if der:
                    cert = x509.load_der_x509_certificate(der)
                    now = datetime.now(timezone.utc)
                    not_after = cert.not_valid_after_utc
                    days_left = (not_after - now).days
                    info["subject"] = cert.subject.rfc4514_string()
                    info["issuer"] = cert.issuer.rfc4514_string()
                    info["expires_at"] = not_after.isoformat()
                    info["days_remaining"] = days_left
    except Exception as exc:
        info["error"] = str(exc)
    return info


class TransportAndCookieAnalystAgent(BaseAgent):
    name = "TransportAndCookieAnalyst"
    display_name = "Transport & Cookie Analyst"
    description = "Audits TLS, HSTS, CSP & security headers, CORS, mixed content, and every cookie/JWT."
    supports_code = False
    supports_website = True

    async def run(self, target: ScanTarget) -> list[Finding]:
        if not target.target_url:
            return []

        findings: list[Finding] = []
        url = target.target_url
        parsed = urlparse(url)
        allow_local = target.is_sample
        is_https = parsed.scheme.lower() == "https"

        # 1. TLS Inspection or HTTP-only warning
        if is_https and parsed.hostname:
            tls_info = _inspect_tls(parsed.hostname, parsed.port or 443)
            target.tls_info = tls_info
            if tls_info.get("supported"):
                proto = tls_info.get("protocol", "")
                if proto in {"TLSv1", "TLSv1.1", "SSLv3"}:
                    findings.append(
                        self.make_finding(
                            title=f"Deprecated TLS Protocol Negotiated ({proto})",
                            severity=Severity.HIGH,
                            location=url,
                            evidence=f"Protocol: {proto}, Cipher: {tls_info.get('cipher')}",
                            description="The server accepts outdated TLS versions vulnerable to known cryptographic attacks.",
                            impact="Attackers on the network path may downgrade connections and decrypt traffic.",
                            remediation="Disable TLS 1.0 and 1.1; enforce TLS 1.2 and TLS 1.3 only.",
                            cwe="CWE-326",
                            owasp="A02:2021-Cryptographic Failures",
                            category="Transport Security",
                        )
                    )
                days = tls_info.get("days_remaining", 999)
                if days < 0:
                    findings.append(
                        self.make_finding(
                            title="Expired TLS Certificate",
                            severity=Severity.CRITICAL,
                            location=url,
                            evidence=f"Expired at {tls_info.get('expires_at')}",
                            description="The site's TLS certificate has expired.",
                            impact="Browsers block users with security warnings and trust is broken.",
                            remediation="Renew the TLS certificate immediately (e.g. via Let's Encrypt / certbot).",
                            cwe="CWE-298",
                            owasp="A02:2021-Cryptographic Failures",
                            category="Transport Security",
                        )
                    )
                elif days < 14:
                    findings.append(
                        self.make_finding(
                            title="TLS Certificate Expiring Soon",
                            severity=Severity.MEDIUM,
                            location=url,
                            evidence=f"{days} days remaining ({tls_info.get('expires_at')})",
                            description="The TLS certificate expires in less than 14 days.",
                            impact="Risk of imminent site outage and browser security errors.",
                            remediation="Enable automated certificate renewal.",
                            cwe="CWE-298",
                            owasp="A02:2021-Cryptographic Failures",
                            category="Transport Security",
                        )
                    )
        else:
            target.tls_info = {"supported": False, "protocol": "HTTP (Cleartext)"}
            findings.append(
                self.make_finding(
                    title="Site Served Over Unencrypted HTTP",
                    severity=Severity.HIGH,
                    location=url,
                    evidence=f"Scheme is http:// on {parsed.netloc}",
                    description="The target is served over unencrypted HTTP without TLS.",
                    impact="Passwords, cookies, and session tokens can be intercepted or modified in transit.",
                    remediation="Enable HTTPS with a valid TLS certificate and redirect all HTTP traffic to HTTPS.",
                    fix_diff="- listen 80;\n+ listen 443 ssl http2;\n+ return 301 https://$host$request_uri;",
                    cwe="CWE-319",
                    owasp="A02:2021-Cryptographic Failures",
                    asvs="V9.1.1",
                    category="Transport Security",
                )
            )

        # 2. Fetch primary page (or reuse crawled_pages[0])
        resp_headers: dict[str, str] = {}
        html_text = ""
        set_cookie_headers: list[str] = []

        try:
            resp, _ = await safe_fetch(url, allow_local_sample=allow_local)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            html_text = resp.text
            set_cookie_headers = resp.headers.get_list("set-cookie")
        except Exception:
            if target.crawled_pages:
                p0 = target.crawled_pages[0]
                resp_headers = {k.lower(): v for k, v in p0.get("headers", {}).items()}
                html_text = p0.get("html", "")

        # 3. Security Headers Scorecard (A-F)
        scorecard: list[HeaderScoreItem] = []

        # HSTS
        hsts = resp_headers.get("strict-transport-security", "")
        if not hsts:
            scorecard.append(
                HeaderScoreItem(
                    name="Strict-Transport-Security",
                    present=False,
                    grade="F",
                    status="Missing",
                    explanation="HSTS is missing; browsers may connect over insecure HTTP first.",
                    recommendation="Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                )
            )
            findings.append(
                self.make_finding(
                    title="Missing Strict-Transport-Security (HSTS) Header",
                    severity=Severity.MEDIUM,
                    location=url,
                    description="The site does not send a Strict-Transport-Security header.",
                    impact="Users remain vulnerable to SSL-stripping downgrade attacks on first visit.",
                    remediation="Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                    fix_diff="+ Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
                    cwe="CWE-523",
                    owasp="A05:2021-Security Misconfiguration",
                    category="Security Headers",
                )
            )
        else:
            preload_ok = "preload" in hsts.lower() and "includesubdomains" in hsts.lower()
            scorecard.append(
                HeaderScoreItem(
                    name="Strict-Transport-Security",
                    present=True,
                    value=hsts,
                    grade="A" if preload_ok else "B",
                    status="Good" if preload_ok else "Weak",
                    explanation="HSTS enabled." if preload_ok else "HSTS present but missing includeSubDomains or preload.",
                    recommendation="Ensure max-age>=31536000; includeSubDomains; preload",
                )
            )

        # CSP with quality analysis
        csp = resp_headers.get("content-security-policy", "")
        if not csp:
            scorecard.append(
                HeaderScoreItem(
                    name="Content-Security-Policy",
                    present=False,
                    grade="F",
                    status="Missing",
                    explanation="No CSP header found to restrict script execution and prevent XSS.",
                    recommendation="Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
                )
            )
            findings.append(
                self.make_finding(
                    title="Missing Content-Security-Policy (CSP) Header",
                    severity=Severity.MEDIUM,
                    location=url,
                    description="No Content-Security-Policy header is configured.",
                    impact="Without CSP, any XSS bug can execute arbitrary inline or third-party scripts.",
                    remediation="Define a strict CSP with default-src 'self', object-src 'none', and frame-ancestors 'none'.",
                    fix_diff="+ Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'",
                    cwe="CWE-693",
                    owasp="A05:2021-Security Misconfiguration",
                    asvs="V14.4.3",
                    category="Security Headers",
                )
            )
        else:
            weaknesses = []
            if "'unsafe-inline'" in csp:
                weaknesses.append("'unsafe-inline'")
            if "'unsafe-eval'" in csp:
                weaknesses.append("'unsafe-eval'")
            if re.search(r"script-src[^;]*\*", csp):
                weaknesses.append("wildcard * in script-src")
            if weaknesses:
                scorecard.append(
                    HeaderScoreItem(
                        name="Content-Security-Policy",
                        present=True,
                        value=csp[:160],
                        grade="D",
                        status="Weak",
                        explanation=f"CSP is weakened by: {', '.join(weaknesses)}.",
                        recommendation="Remove 'unsafe-inline' and 'unsafe-eval'; use nonces or hashes.",
                    )
                )
                findings.append(
                    self.make_finding(
                        title="Weak Content-Security-Policy (CSP) Directives",
                        severity=Severity.MEDIUM,
                        location=url,
                        evidence=f"Weaknesses: {', '.join(weaknesses)} in CSP: {csp[:160]}",
                        description="The CSP header allows unsafe directives that bypass XSS protections.",
                        impact="Attackers can still execute injected scripts despite CSP being present.",
                        remediation="Replace 'unsafe-inline'/'unsafe-eval' with cryptographic nonces or strict-dynamic.",
                        cwe="CWE-693",
                        owasp="A05:2021-Security Misconfiguration",
                        category="Security Headers",
                    )
                )
            else:
                scorecard.append(
                    HeaderScoreItem(
                        name="Content-Security-Policy",
                        present=True,
                        value=csp[:160],
                        grade="A",
                        status="Good",
                        explanation="CSP is present without obvious unsafe-inline/unsafe-eval directives.",
                    )
                )

        # X-Frame-Options / frame-ancestors
        xfo = resp_headers.get("x-frame-options", "")
        has_frame_ancestors = "frame-ancestors" in csp.lower()
        if not xfo and not has_frame_ancestors:
            scorecard.append(
                HeaderScoreItem(
                    name="X-Frame-Options",
                    present=False,
                    grade="F",
                    status="Missing",
                    explanation="Missing X-Frame-Options and CSP frame-ancestors; site may be clickjacked.",
                    recommendation="X-Frame-Options: DENY",
                )
            )
            findings.append(
                self.make_finding(
                    title="Missing Clickjacking Protection (X-Frame-Options)",
                    severity=Severity.LOW,
                    location=url,
                    description="Neither X-Frame-Options nor CSP frame-ancestors is set.",
                    impact="The site can be embedded in an invisible iframe on an attacker's page (Clickjacking).",
                    remediation="Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'none'.",
                    fix_diff="+ X-Frame-Options: DENY",
                    cwe="CWE-1021",
                    owasp="A05:2021-Security Misconfiguration",
                    category="Security Headers",
                )
            )
        else:
            scorecard.append(
                HeaderScoreItem(
                    name="X-Frame-Options",
                    present=True,
                    value=xfo or "CSP frame-ancestors",
                    grade="A",
                    status="Good",
                    explanation="Clickjacking protection is configured.",
                )
            )

        # X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP
        simple_headers = [
            ("X-Content-Type-Options", "nosniff", "Prevents MIME-type sniffing attacks.", "X-Content-Type-Options: nosniff"),
            ("Referrer-Policy", "", "Controls how much URL referrer data is leaked to third parties.", "Referrer-Policy: strict-origin-when-cross-origin"),
            ("Permissions-Policy", "", "Restricts browser APIs like camera, microphone, and geolocation.", "Permissions-Policy: geolocation=(), microphone=(), camera=()"),
            ("Cross-Origin-Opener-Policy", "", "Isolates browsing context from cross-origin popups (Spectre defense).", "Cross-Origin-Opener-Policy: same-origin"),
        ]
        for h_name, expected, expl, rec in simple_headers:
            val = resp_headers.get(h_name.lower(), "")
            if not val or (expected and expected not in val.lower()):
                scorecard.append(
                    HeaderScoreItem(
                        name=h_name,
                        present=bool(val),
                        value=val,
                        grade="F" if not val else "C",
                        status="Missing" if not val else "Weak",
                        explanation=expl,
                        recommendation=rec,
                    )
                )
                if h_name == "X-Content-Type-Options":
                    findings.append(
                        self.make_finding(
                            title="Missing X-Content-Type-Options: nosniff",
                            severity=Severity.LOW,
                            location=url,
                            description="X-Content-Type-Options is missing or not set to nosniff.",
                            impact="Browsers may MIME-sniff non-script files and execute them as scripts.",
                            remediation="Add header X-Content-Type-Options: nosniff.",
                            cwe="CWE-16",
                            owasp="A05:2021-Security Misconfiguration",
                            category="Security Headers",
                        )
                    )
            else:
                scorecard.append(
                    HeaderScoreItem(
                        name=h_name,
                        present=True,
                        value=val,
                        grade="A",
                        status="Good",
                        explanation=f"{h_name} is properly configured.",
                    )
                )

        target.header_scorecard = scorecard
        grade_points = {"A": 4, "B": 3, "C": 2, "D": 1, "F": 0}
        avg = sum(grade_points.get(h.grade, 0) for h in scorecard) / max(len(scorecard), 1)
        target.headers_grade = "A" if avg >= 3.5 else "B" if avg >= 2.7 else "C" if avg >= 1.8 else "D" if avg >= 0.9 else "F"

        # 4. CORS check
        acao = resp_headers.get("access-control-allow-origin", "")
        acac = resp_headers.get("access-control-allow-credentials", "").lower() == "true"
        if acao == "*" and acac:
            findings.append(
                self.make_finding(
                    title="Dangerous CORS Policy: Wildcard Origin with Credentials",
                    severity=Severity.HIGH,
                    location=url,
                    evidence=f"Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: true",
                    description="CORS allows any origin while also allowing credentials.",
                    impact="Malicious websites could attempt authenticated cross-origin reads.",
                    remediation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
                    cwe="CWE-942",
                    owasp="A01:2021-Broken Access Control",
                    category="CORS",
                )
            )
        elif acao == "*":
            findings.append(
                self.make_finding(
                    title="Permissive CORS Policy (Access-Control-Allow-Origin: *)",
                    severity=Severity.LOW,
                    location=url,
                    evidence="Access-Control-Allow-Origin: *",
                    description="The endpoint allows any website to read its responses via CORS.",
                    impact="If any sensitive or user-specific data is served here, third-party sites can read it.",
                    remediation="Use an explicit origin allowlist for endpoints serving non-public data.",
                    cwe="CWE-942",
                    owasp="A05:2021-Security Misconfiguration",
                    category="CORS",
                )
            )

        # 5. Mixed Content Check
        if html_text:
            soup = BeautifulSoup(html_text, "html.parser")
            mixed_urls = []
            for tag, attr in [("script", "src"), ("link", "href"), ("iframe", "src"), ("img", "src")]:
                for el in soup.find_all(tag):
                    src = el.get(attr, "")
                    if src.startswith("http://") and (is_https or "localhost" not in src):
                        mixed_urls.append(src)
            if mixed_urls:
                findings.append(
                    self.make_finding(
                        title="Insecure HTTP Subresources / Mixed Content Detected",
                        severity=Severity.MEDIUM if is_https else Severity.LOW,
                        location=url,
                        evidence=", ".join(mixed_urls[:3]),
                        description="Page loads external scripts, styles, or media over unencrypted http://.",
                        impact="Network attackers can tamper with loaded scripts or track users.",
                        remediation="Upgrade all subresource URLs to https://.",
                        cwe="CWE-319",
                        owasp="A02:2021-Cryptographic Failures",
                        category="Transport Security",
                    )
                )

        # 6. Detailed Cookie Analysis
        all_raw_cookies: list[str] = list(set_cookie_headers)
        for p in target.crawled_pages:
            # httpx Headers flattened in dict might join set-cookie; already got primary via get_list
            pass

        analyzed_cookies: list[CookieInfo] = []
        seen_cookie_names: set[str] = set()

        for raw_sc in all_raw_cookies:
            sc = SimpleCookie()
            try:
                sc.load(raw_sc)
            except Exception:
                continue
            for name, morsel in sc.items():
                if name in seen_cookie_names:
                    continue
                seen_cookie_names.add(name)

                val = morsel.value or ""
                secure = bool(morsel["secure"])
                httponly = bool(morsel["httponly"])
                samesite = str(morsel["samesite"] or "Unset")
                domain = str(morsel["domain"] or parsed.hostname or "")
                path = str(morsel["path"] or "/")
                expires = str(morsel["expires"] or morsel["max-age"] or "Session")
                persistent = expires != "Session"
                prefix = "__Host-" if name.startswith("__Host-") else "__Secure-" if name.startswith("__Secure-") else ""

                classification = "Preference"
                if val.count(".") == 2 and val.startswith("eyJ"):
                    classification = "JWT"
                elif SESSION_NAME_RE.search(name):
                    classification = "Session/Auth"
                elif TRACKING_NAME_RE.search(name):
                    classification = "Tracking"

                issues: list[str] = []
                jwt_issues: list[str] = []
                risk = Severity.INFO

                if not secure:
                    issues.append("Missing Secure flag (transmitted over HTTP)")
                    risk = Severity.HIGH if classification in {"Session/Auth", "JWT"} else Severity.MEDIUM
                if not httponly and classification in {"Session/Auth", "JWT"}:
                    issues.append("Missing HttpOnly flag (readable by JavaScript / XSS)")
                    risk = Severity.HIGH
                if samesite.lower() in {"unset", ""}:
                    issues.append("Missing SameSite attribute (CSRF risk)")
                    if risk == Severity.INFO:
                        risk = Severity.MEDIUM
                elif samesite.lower() == "none" and not secure:
                    issues.append("SameSite=None without Secure flag")
                    risk = Severity.HIGH

                # Predictable session ID heuristics
                if classification == "Session/Auth" and val:
                    if len(val) < 16 or val.isdigit() or _shannon_entropy(val) < 3.0:
                        issues.append("Low-entropy or short session ID (predictable token risk)")
                        risk = Severity.HIGH

                # JWT Inspection
                if classification == "JWT":
                    parts = val.split(".")
                    hdr = _b64url_decode(parts[0]) or {}
                    payload = _b64url_decode(parts[1]) or {}
                    alg = str(hdr.get("alg", ""))
                    if alg.lower() == "none":
                        jwt_issues.append("JWT uses alg=none (signature bypass!)")
                        risk = Severity.CRITICAL
                    if "exp" not in payload:
                        jwt_issues.append("JWT missing 'exp' expiration claim")
                        if risk not in {Severity.CRITICAL, Severity.HIGH}:
                            risk = Severity.MEDIUM
                    for sensitive_k in ("password", "secret", "ssn", "credit_card"):
                        if sensitive_k in payload:
                            jwt_issues.append(f"Sensitive field '{sensitive_k}' stored in readable JWT payload")
                            risk = Severity.HIGH
                    issues.extend(jwt_issues)

                fix_str = (
                    f"Set-Cookie: __Host-{name}=<value>; Path=/; Secure; HttpOnly; SameSite=Lax"
                    if classification in {"Session/Auth", "JWT"}
                    else f"Set-Cookie: {name}=<value>; Path=/; Secure; SameSite=Lax"
                )

                cookie_obj = CookieInfo(
                    name=name,
                    domain=domain,
                    path=path,
                    secure=secure,
                    httponly=httponly,
                    samesite=samesite,
                    prefix=prefix,
                    expires=expires,
                    persistent=persistent,
                    size=len(val),
                    classification=classification,
                    jwt_issues=jwt_issues,
                    third_party=bool(domain and parsed.hostname and parsed.hostname not in domain),
                    risk=risk,
                    issues=issues,
                    fix=fix_str,
                )
                analyzed_cookies.append(cookie_obj)

                if issues:
                    findings.append(
                        self.make_finding(
                            title=f"Insecure Cookie Configuration: '{name}' ({classification})",
                            severity=risk,
                            location=url,
                            evidence="; ".join(issues),
                            description=f"Cookie '{name}' has security gaps: {', '.join(issues)}.",
                            impact="Session hijacking via XSS/network sniffing or Cross-Site Request Forgery (CSRF).",
                            remediation=f"Harden cookie attributes: {fix_str}",
                            fix_diff=f"- Set-Cookie: {name}=...\n+ {fix_str}",
                            cwe="CWE-614" if not secure else "CWE-1004",
                            owasp="A07:2021-Identification and Authentication Failures",
                            asvs="V3.4.1",
                            category="Cookies & Sessions",
                        )
                    )

        target.collected_cookies = analyzed_cookies
        return findings
