"""Agent 5: InfraAndThreatHunter — IaC/CI-CD/OpenAPI misconfigs, DNS/email security, YARA-style malware rules, verified-owner checks."""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlparse

import dns.resolver

from app.agents.base import BaseAgent, iter_code_files
from app.models import Confidence, Finding, ScanTarget, Severity
from app.safety.ssrf import safe_fetch

YARA_STYLE_RULES = [
    (
        "Potential Reverse Shell Pattern",
        re.compile(r"(/dev/tcp/\d+\.\d+\.\d+\.\d+|nc\s+-e\s+/bin/(?:sh|bash)|bash\s+-i\s+>&\s+/dev/tcp)", re.I),
        Severity.CRITICAL,
        "CWE-506",
    ),
    (
        "Obfuscated Base64 Payload Execution",
        re.compile(r"(exec\s*\(\s*base64\.b64decode\(|echo\s+[A-Za-z0-9+/=]{20,}\s*\|\s*base64\s+-d\s*\|\s*(?:sh|bash))", re.I),
        Severity.CRITICAL,
        "CWE-506",
    ),
    (
        "Cryptominer Indicator (Stratum / XMRig)",
        re.compile(r"(stratum\+tcp://|xmrig|coinhive)", re.I),
        Severity.HIGH,
        "CWE-506",
    ),
]

VERIFIED_SAFE_SENSITIVE_PATHS = [
    "/.git/HEAD",
    "/.env",
    "/backup.zip",
    "/.DS_Store",
]


class InfraAndThreatHunterAgent(BaseAgent):
    name = "InfraAndThreatHunter"
    display_name = "Infra & Threat Hunter"
    description = "Audits Docker/K8s/Terraform/CI-CD, OpenAPI specs, DNS/SPF/DMARC, YARA-style malware rules, and verified exposed paths."
    supports_code = True
    supports_website = True

    async def run(self, target: ScanTarget) -> list[Finding]:
        findings: list[Finding] = []

        # 1. Code / IaC / OpenAPI / Malware Rules
        if target.code_dir:
            for path, rel in iter_code_files(target.code_dir):
                name_lower = path.name.lower()
                ext = path.suffix.lower()
                try:
                    content = path.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue

                # Dockerfile checks
                if name_lower == "dockerfile" or ext == ".dockerfile":
                    if "USER " not in content:
                        findings.append(
                            self.make_finding(
                                title="Dockerfile Runs Container as Root User",
                                severity=Severity.MEDIUM,
                                location=rel,
                                evidence="No USER directive found in Dockerfile",
                                description="Containers without a non-root USER directive run as root by default.",
                                impact="Container breakout or file-permission exploits gain root privileges.",
                                remediation="Create a non-root user and add 'USER appuser' before CMD/ENTRYPOINT.",
                                fix_diff="+ RUN useradd -m appuser\n+ USER appuser",
                                cwe="CWE-250",
                                owasp="A05:2021-Security Misconfiguration",
                                category="Infrastructure",
                            )
                        )
                    if re.search(r"FROM\s+\S+:latest", content, re.I):
                        findings.append(
                            self.make_finding(
                                title="Dockerfile Uses Unpinned ':latest' Base Image",
                                severity=Severity.LOW,
                                location=rel,
                                evidence="FROM ...:latest",
                                description="Using :latest leads to non-reproducible builds and unexpected breaking/insecure updates.",
                                impact="Supply-chain unpredictability in production containers.",
                                remediation="Pin a specific version tag or SHA256 digest.",
                                cwe="CWE-1104",
                                owasp="A06:2021-Vulnerable and Outdated Components",
                                category="Infrastructure",
                            )
                        )

                # docker-compose / Kubernetes YAML
                if name_lower in {"docker-compose.yml", "docker-compose.yaml"} or ext in {".yml", ".yaml"}:
                    if re.search(r"privileged\s*:\s*true", content, re.I):
                        findings.append(
                            self.make_finding(
                                title="Privileged Container Enabled (privileged: true)",
                                severity=Severity.CRITICAL,
                                location=rel,
                                evidence="privileged: true",
                                description="Running a container in privileged mode disables isolation from the host kernel.",
                                impact="Trivial container escape to full host root compromise.",
                                remediation="Remove 'privileged: true' and grant only minimal Linux capabilities if needed.",
                                fix_diff="- privileged: true\n+ security_opt:\n+   - no-new-privileges:true",
                                cwe="CWE-250",
                                owasp="A05:2021-Security Misconfiguration",
                                category="Infrastructure",
                            )
                        )
                    if ".github/workflows" in rel.replace("\\", "/") and "pull_request_target" in content:
                        findings.append(
                            self.make_finding(
                                title="Risky GitHub Actions 'pull_request_target' Trigger",
                                severity=Severity.HIGH,
                                location=rel,
                                evidence="on: pull_request_target",
                                description="pull_request_target runs with write permissions and repo secrets on fork PRs.",
                                impact="Malicious PRs that check out head code can exfiltrate CI secrets.",
                                remediation="Use 'pull_request' or avoid checking out untrusted PR code under pull_request_target.",
                                cwe="CWE-284",
                                owasp="A01:2021-Broken Access Control",
                                category="CI/CD",
                            )
                        )

                # Terraform checks
                if ext in {".tf", ".tfvars"}:
                    if "0.0.0.0/0" in content:
                        findings.append(
                            self.make_finding(
                                title="Terraform Security Group Open to World (0.0.0.0/0)",
                                severity=Severity.HIGH,
                                location=rel,
                                evidence='cidr_blocks = ["0.0.0.0/0"]',
                                description="Ingress rule allows traffic from any IPv4 address on the internet.",
                                impact="Exposes internal admin ports or databases to internet-wide scanning.",
                                remediation="Restrict CIDR blocks to specific office/VPN or VPC IP ranges.",
                                cwe="CWE-284",
                                owasp="A05:2021-Security Misconfiguration",
                                category="Infrastructure",
                            )
                        )
                    if re.search(r'acl\s*=\s*"public-read', content, re.I):
                        findings.append(
                            self.make_finding(
                                title="Public S3 Bucket ACL in Terraform",
                                severity=Severity.CRITICAL,
                                location=rel,
                                evidence='acl = "public-read"',
                                description="S3 bucket is configured with public read access.",
                                impact="Anyone on the internet can list and download bucket contents.",
                                remediation='Set acl = "private" and enable S3 Block Public Access.',
                                cwe="CWE-284",
                                owasp="A01:2021-Broken Access Control",
                                category="Infrastructure",
                            )
                        )

                # OpenAPI / Swagger review
                if ("openapi" in name_lower or "swagger" in name_lower) and ext in {".json", ".yaml", ".yml"}:
                    if "securitySchemes" not in content and "securityDefinitions" not in content:
                        findings.append(
                            self.make_finding(
                                title="OpenAPI Spec Defines No Authentication Schemes",
                                severity=Severity.HIGH,
                                location=rel,
                                evidence="Missing components.securitySchemes",
                                description="The API specification does not declare any authentication mechanism.",
                                impact="API endpoints may be deployed without authentication or authorization checks.",
                                remediation="Define bearer/OAuth2 securitySchemes and apply global or per-operation security.",
                                owasp="API2:2023-Broken Authentication",
                                cwe="CWE-306",
                                category="API Security",
                            )
                        )
                    if re.search(r"/\{[^}]*id[^}]*\}", content, re.I):
                        findings.append(
                            self.make_finding(
                                title="Potential BOLA/IDOR Risk on Parameterized ID Endpoint",
                                severity=Severity.MEDIUM,
                                location=rel,
                                evidence="Path contains /{...id...} parameter",
                                description="Object-ID endpoints require strict server-side ownership checks to prevent BOLA/IDOR.",
                                impact="Authenticated users could access other users' records by changing the ID.",
                                remediation="Enforce object-level authorization checks on every request.",
                                owasp="API1:2023-Broken Object Level Authorization",
                                cwe="CWE-639",
                                confidence=Confidence.MEDIUM,
                                category="API Security",
                            )
                        )

                # Pure-Python YARA-style malware/backdoor rules
                for rule_name, pat, sev, cwe in YARA_STYLE_RULES:
                    m = pat.search(content)
                    if m:
                        findings.append(
                            self.make_finding(
                                title=f"Malware/Backdoor Indicator: {rule_name}",
                                severity=sev,
                                location=rel,
                                evidence=m.group(0)[:120],
                                description=f"YARA-style signature matched {rule_name}.",
                                impact="Indicates a potential backdoor, reverse shell, or unauthorized cryptominer.",
                                remediation="Inspect the file immediately, remove malicious code, and rotate host/repo credentials.",
                                cwe=cwe,
                                owasp="A08:2021-Software and Data Integrity Failures",
                                category="Threat Hunting",
                            )
                        )

        # 2. Website DNS/Email Security & Verified-Owner Safe Probing
        if target.target_url:
            parsed = urlparse(target.target_url)
            hostname = parsed.hostname or ""
            if hostname and not target.is_sample and hostname not in {"localhost", "127.0.0.1", "demo-site.local"}:
                # SPF check
                try:
                    txts = dns.resolver.resolve(hostname, "TXT", lifetime=3.0)
                    txt_vals = [str(r) for r in txts]
                    if not any("v=spf1" in t.lower() for t in txt_vals):
                        findings.append(
                            self.make_finding(
                                title="Missing SPF Record for Domain",
                                severity=Severity.LOW,
                                location=hostname,
                                description="No v=spf1 TXT record found for the domain.",
                                impact="Attackers can more easily spoof emails appearing to come from your domain.",
                                remediation="Publish an SPF TXT record specifying authorized mail senders.",
                                cwe="CWE-290",
                                owasp="A05:2021-Security Misconfiguration",
                                category="DNS & Email",
                            )
                        )
                except Exception:
                    pass

                # DMARC check
                try:
                    dmarc = dns.resolver.resolve(f"_dmarc.{hostname}", "TXT", lifetime=3.0)
                    if not any("v=dmarc1" in str(r).lower() for r in dmarc):
                        raise ValueError("No DMARC")
                except Exception:
                    findings.append(
                        self.make_finding(
                            title="Missing DMARC Record (_dmarc)",
                            severity=Severity.LOW,
                            location=f"_dmarc.{hostname}",
                            description="No DMARC policy record found at _dmarc." + hostname,
                            impact="Domain is unprotected against phishing/email spoofing.",
                            remediation="Add a _dmarc TXT record (starting with v=DMARC1; p=quarantine;).",
                            cwe="CWE-290",
                            owasp="A05:2021-Security Misconfiguration",
                            category="DNS & Email",
                        )
                    )

            # Verified-owner mode ONLY: safe light probing of common sensitive paths
            if target.verified_owner:
                origin = f"{parsed.scheme}://{parsed.netloc}"
                for sens_path in VERIFIED_SAFE_SENSITIVE_PATHS:
                    probe_url = urljoin(origin + "/", sens_path.lstrip("/"))
                    try:
                        p_resp, _ = await safe_fetch(
                            probe_url, allow_local_sample=target.is_sample, timeout=4.0
                        )
                        if p_resp.status_code == 200 and len(p_resp.text.strip()) > 0:
                            # Confirm it's not a generic SPA fallback HTML
                            if sens_path == "/.git/HEAD" and "ref:" not in p_resp.text:
                                continue
                            if "<html" in p_resp.text.lower()[:200]:
                                continue
                            findings.append(
                                self.make_finding(
                                    title=f"Exposed Sensitive File: {sens_path}",
                                    severity=Severity.CRITICAL,
                                    location=probe_url,
                                    evidence=f"HTTP 200 OK ({len(p_resp.content)} bytes)",
                                    description=f"Verified-owner check found publicly accessible {sens_path}.",
                                    impact="Exposes repository history, secrets, or backups to anyone on the internet.",
                                    remediation=f"Block public access to {sens_path} in your web server and remove it from web root.",
                                    cwe="CWE-538",
                                    owasp="A05:2021-Security Misconfiguration",
                                    category="Exposed Files",
                                )
                            )
                    except Exception:
                        continue

        return findings
