"""Agent 6: AuthPrivacyCompliance — Auth forms, CSRF, JWT/password handling, PII logging, GDPR & compliance."""
from __future__ import annotations

import re

from bs4 import BeautifulSoup

from app.agents.base import BaseAgent, iter_code_files
from app.models import Confidence, Finding, ScanTarget, Severity

PII_LOG_RE = re.compile(
    r"(?:logger\.|logging\.|console\.log|print\s*\().*(?:password|passwd|secret|ssn|credit_card|token|api_key)",
    re.I,
)
PLAINTEXT_PASS_RE = re.compile(
    r"(?:password\s*==\s*['\"]|stored_password\s*==\s*password|user\.password\s*==\s*)",
    re.I,
)
JWT_NONE_RE = re.compile(r"(verify_signature\s*:\s*False|algorithms\s*=\s*\[[^\]]*none)", re.I)
TRACKER_HINTS = ("google-analytics.com", "googletagmanager.com", "connect.facebook.net", "hotjar.com", "mixpanel.com")


class AuthPrivacyComplianceAgent(BaseAgent):
    name = "AuthPrivacyCompliance"
    display_name = "Auth, Privacy & Compliance"
    description = "Checks login/CSRF/auth security, PII logging, GDPR/cookie consent, and OWASP/CWE/ASVS mapping."
    supports_code = True
    supports_website = True

    async def run(self, target: ScanTarget) -> list[Finding]:
        findings: list[Finding] = []

        # 1. Website form & privacy checks
        has_trackers = False
        has_consent_banner = False

        for page in target.crawled_pages:
            page_url = page["url"]
            html = page.get("html", "")
            lower_html = html.lower()

            if any(tr in lower_html for tr in TRACKER_HINTS):
                has_trackers = True
            if any(kw in lower_html for kw in ("cookie consent", "accept cookies", "cookie-banner", "gdpr")):
                has_consent_banner = True

            for form in page.get("forms", []):
                inputs = form.get("inputs", [])
                input_types = [i.get("type", "").lower() for i in inputs]
                input_names = [i.get("name", "").lower() for i in inputs]
                has_password = "password" in input_types
                method = form.get("method", "GET")

                if has_password:
                    if page_url.startswith("http://"):
                        findings.append(
                            self.make_finding(
                                title="Password Form Served Over Insecure HTTP",
                                severity=Severity.CRITICAL,
                                location=page_url,
                                evidence=f"<form method='{method}' action='{form.get('action')}'>",
                                description="A login/signup form with a password field is served over unencrypted HTTP.",
                                impact="Credentials can be captured in plaintext by anyone on the network.",
                                remediation="Serve all authentication pages exclusively over HTTPS.",
                                cwe="CWE-319",
                                owasp="A02:2021-Cryptographic Failures",
                                asvs="V9.1.1",
                                category="Authentication",
                            )
                        )

                    # Missing CSRF token on POST auth/state-changing forms
                    has_csrf = any(
                        "csrf" in n or "xsrf" in n or "_token" in n for n in input_names
                    )
                    if method == "POST" and not has_csrf:
                        findings.append(
                            self.make_finding(
                                title="Authentication Form Missing Anti-CSRF Token",
                                severity=Severity.MEDIUM,
                                location=page_url,
                                evidence=f"POST form to {form.get('action')} has no csrf/xsrf hidden token",
                                description="The POST form lacks a visible anti-CSRF hidden input token.",
                                impact="Attackers may trick logged-in users into submitting unintended requests (CSRF).",
                                remediation="Include a server-verified CSRF token and set SameSite=Lax/Strict on session cookies.",
                                cwe="CWE-352",
                                owasp="A01:2021-Broken Access Control",
                                asvs="V4.2.2",
                                category="Authentication",
                            )
                        )

        if has_trackers and not has_consent_banner:
            findings.append(
                self.make_finding(
                    title="Third-Party Trackers Loaded Without Visible Cookie Consent",
                    severity=Severity.LOW,
                    location=target.target_url or "Website",
                    description="Analytics/tracking scripts were detected without a visible GDPR-style cookie consent banner.",
                    impact="Potential GDPR / ePrivacy compliance gap for EU/UK visitors.",
                    remediation="Implement an opt-in cookie consent banner before loading non-essential analytics scripts.",
                    cwe="CWE-359",
                    owasp="A04:2021-Insecure Design",
                    category="Privacy & GDPR",
                )
            )

        # 2. Code auth & PII logging checks
        if target.code_dir:
            for path, rel in iter_code_files(target.code_dir):
                if path.suffix.lower() not in {".py", ".js", ".ts", ".php", ".java", ".go"}:
                    continue
                try:
                    content = path.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue

                for idx, line in enumerate(content.splitlines(), start=1):
                    if PII_LOG_RE.search(line):
                        findings.append(
                            self.make_finding(
                                title="Sensitive Data / PII Written to Application Logs",
                                severity=Severity.HIGH,
                                location=f"{rel}:{idx}",
                                evidence=line.strip(),
                                description="Passwords, tokens, or PII appear to be logged directly.",
                                impact="Log files and monitoring dashboards expose user credentials and violate GDPR/PCI-DSS.",
                                remediation="Redact or omit sensitive fields before logging.",
                                fix_diff="- logger.info(f'Login attempt password={password}')\n+ logger.info('Login attempt for user_id=%s', user_id)",
                                cwe="CWE-532",
                                owasp="A09:2021-Security Logging and Monitoring Failures",
                                category="Privacy & Logging",
                            )
                        )
                        break

                if PLAINTEXT_PASS_RE.search(content):
                    findings.append(
                        self.make_finding(
                            title="Plaintext Password Comparison / Storage Detected",
                            severity=Severity.CRITICAL,
                            location=rel,
                            evidence="Direct string comparison on password field",
                            description="Passwords appear to be compared or stored in plaintext instead of salted adaptive hashes.",
                            impact="Any database leak immediately compromises all user passwords.",
                            remediation="Hash passwords with Argon2id or bcrypt and verify using constant-time comparison.",
                            fix_diff="- if user.password == password:\n+ if bcrypt.checkpw(password.encode(), user.password_hash):",
                            cwe="CWE-256",
                            owasp="A02:2021-Cryptographic Failures",
                            asvs="V2.4.1",
                            category="Authentication",
                        )
                    )

                if JWT_NONE_RE.search(content):
                    findings.append(
                        self.make_finding(
                            title="JWT Signature Verification Disabled or 'none' Algorithm Allowed",
                            severity=Severity.CRITICAL,
                            location=rel,
                            evidence="verify_signature=False or alg=none",
                            description="JWT verification accepts unsigned tokens or disables signature checking.",
                            impact="Attackers can forge arbitrary admin/user JWTs without knowing the signing key.",
                            remediation="Always enforce verify_signature=True and pin allowed algorithms (e.g., ['HS256'] or ['RS256']).",
                            cwe="CWE-347",
                            owasp="A07:2021-Identification and Authentication Failures",
                            category="Authentication",
                        )
                    )

        return findings
