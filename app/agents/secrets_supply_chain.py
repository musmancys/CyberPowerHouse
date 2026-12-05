"""Agent 4: SecretsAndSupplyChain — Secret scanning, dependency CVEs (OSV.dev + offline), SRI, and CycloneDX SBOM."""
from __future__ import annotations

import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path

import httpx
from bs4 import BeautifulSoup

from app.agents.base import BaseAgent, iter_code_files
from app.llm import mask_secrets
from app.models import Confidence, Finding, ScanTarget, Severity

SECRET_RULES = [
    ("OpenAI / LLM API Key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), Severity.CRITICAL),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), Severity.CRITICAL),
    ("Google / Gemini API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), Severity.CRITICAL),
    ("GitHub Personal Access Token", re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"), Severity.CRITICAL),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), Severity.HIGH),
    ("Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), Severity.CRITICAL),
    (
        "Hardcoded Secret / Password Assignment",
        re.compile(r"(?i)(?:api_key|secret_key|password|passwd|jwt_secret|db_pass|access_token)\s*[:=]\s*['\"]([^'\"]{8,})['\"]"),
        Severity.HIGH,
    ),
]

# Graceful offline CVE fallback for common packages (plus OSV.dev live query when online)
KNOWN_VULN_PACKAGES = {
    ("PyPI", "flask"): ("<2.2.5", "CVE-2023-30861", Severity.HIGH, "Session cookie caching / Vary header issue"),
    ("PyPI", "pyyaml"): ("<5.4", "CVE-2020-14343", Severity.CRITICAL, "Arbitrary code execution in yaml.load"),
    ("PyPI", "requests"): ("<2.31.0", "CVE-2023-32681", Severity.MEDIUM, "Proxy-Authorization header leak on redirects"),
    ("PyPI", "django"): ("<4.2.11", "CVE-2024-27351", Severity.HIGH, "Potential ReDoS in Truncator"),
    ("PyPI", "pillow"): ("<10.2.0", "CVE-2023-50447", Severity.HIGH, "Arbitrary code execution via crafted image"),
    ("npm", "lodash"): ("<4.17.21", "CVE-2021-23337", Severity.HIGH, "Command injection & prototype pollution"),
    ("npm", "axios"): ("<1.6.0", "CVE-2023-45857", Severity.MEDIUM, "CSRF token exposure in cross-site requests"),
    ("npm", "express"): ("<4.19.2", "CVE-2024-29041", Severity.MEDIUM, "Open redirect vulnerability"),
    ("npm", "jquery"): ("<3.5.0", "CVE-2020-11022", Severity.MEDIUM, "Cross-site scripting (XSS) in htmlPrefilter"),
}

SUSPICIOUS_INSTALL_RE = re.compile(r"(curl\s|wget\s|bash\s+-c|powershell|eval\(|nc\s+-e)", re.I)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


def _version_lt(found: str, fixed_expr: str) -> bool:
    """Simple numeric tuple comparison for '<X.Y.Z'."""
    try:
        target = fixed_expr.lstrip("<").strip()
        f_parts = [int(x) for x in re.findall(r"\d+", found)[:3]]
        t_parts = [int(x) for x in re.findall(r"\d+", target)[:3]]
        while len(f_parts) < 3:
            f_parts.append(0)
        while len(t_parts) < 3:
            t_parts.append(0)
        return tuple(f_parts) < tuple(t_parts)
    except Exception:
        return False


class SecretsAndSupplyChainAgent(BaseAgent):
    name = "SecretsAndSupplyChain"
    display_name = "Secrets & Supply Chain"
    description = "Detects leaked keys, scans dependencies (OSV.dev + offline), checks SRI, and builds CycloneDX SBOM."
    supports_code = True
    supports_website = True

    async def _query_osv_batch(self, packages: list[dict[str, str]]) -> dict[str, list[str]]:
        """Query OSV.dev batch API; return {pkg_name: [cve_ids]}. Never fail if offline."""
        if not packages:
            return {}
        queries = [
            {"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]}
            for p in packages[:40]
            if p.get("version")
        ]
        if not queries:
            return {}
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(6.0)) as client:
                resp = await client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
                if resp.status_code != 200:
                    return {}
                results = resp.json().get("results", [])
                out: dict[str, list[str]] = {}
                for pkg, res in zip(packages, results):
                    vulns = res.get("vulns", [])
                    if vulns:
                        out[pkg["name"]] = [v.get("id", "OSV-VULN") for v in vulns[:3]]
                return out
        except Exception:
            return {}

    async def run(self, target: ScanTarget) -> list[Finding]:
        findings: list[Finding] = []
        sbom_components: list[dict] = []
        parsed_packages: list[dict[str, str]] = []

        # 1. Scan code files for secrets & manifests
        if target.code_dir:
            for path, rel in iter_code_files(target.code_dir):
                name_lower = path.name.lower()
                try:
                    content = path.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue

                # Check committed .env files
                if name_lower == ".env":
                    findings.append(
                        self.make_finding(
                            title="Committed .env File Containing Environment Secrets",
                            severity=Severity.CRITICAL,
                            location=rel,
                            evidence=".env file present in repository/upload",
                            description="A .env file was found in the project directory. Committing .env exposes secrets.",
                            impact="Anyone with repo/bundle access obtains API keys, DB passwords, and tokens.",
                            remediation="Remove .env from version control, add '.env' to .gitignore, and rotate all keys inside it.",
                            fix_diff="+ .env  # added to .gitignore",
                            cwe="CWE-798",
                            owasp="A07:2021-Identification and Authentication Failures",
                            category="Secrets",
                        )
                    )

                # Secret regex scan
                lines = content.splitlines()
                for idx, line in enumerate(lines, start=1):
                    # Skip obvious placeholders
                    if any(ph in line.lower() for ph in ("example", "your_key_here", "placeholder", "changeme", "xxx")):
                        if "sk-" not in line and "AKIA" not in line:
                            continue
                    for rule_name, pat, sev in SECRET_RULES:
                        m = pat.search(line)
                        if m:
                            # If generic assignment, require decent entropy
                            if "Assignment" in rule_name and _shannon_entropy(m.group(1)) < 2.6:
                                continue
                            findings.append(
                                self.make_finding(
                                    title=f"Hardcoded Secret Detected: {rule_name}",
                                    severity=sev,
                                    location=f"{rel}:{idx}",
                                    evidence=mask_secrets(line.strip()),
                                    description=f"Detected potential {rule_name} hardcoded in source/config. (Key is never tested live.)",
                                    impact="Credential compromise allows unauthorized access to cloud, AI, or database accounts.",
                                    remediation=f"1. Revoke/rotate this {rule_name} immediately.\n2. Move it to environment variables (.env) and load via os.getenv().",
                                    fix_diff="- API_KEY = 'hardcoded...'\n+ API_KEY = os.getenv('API_KEY')",
                                    cwe="CWE-798",
                                    owasp="A07:2021-Identification and Authentication Failures",
                                    category="Secrets",
                                )
                            )
                            break

                # Parse requirements.txt
                if name_lower == "requirements.txt":
                    for line in lines:
                        clean = line.split("#")[0].strip()
                        m = re.match(r"^([A-Za-z0-9_.-]+)\s*==\s*([0-9][A-Za-z0-9_.-]*)", clean)
                        if m:
                            pkg_name, ver = m.group(1).lower(), m.group(2)
                            parsed_packages.append({"ecosystem": "PyPI", "name": pkg_name, "version": ver, "file": rel})
                            sbom_components.append({"type": "library", "name": pkg_name, "version": ver, "purl": f"pkg:pypi/{pkg_name}@{ver}"})

                # Parse package.json
                if name_lower == "package.json":
                    try:
                        pkg_json = json.loads(content)
                        for dep_section in ("dependencies", "devDependencies"):
                            for dep_name, dep_ver in (pkg_json.get(dep_section) or {}).items():
                                clean_ver = re.sub(r"^[\^~>=< ]+", "", str(dep_ver))
                                parsed_packages.append({"ecosystem": "npm", "name": dep_name.lower(), "version": clean_ver, "file": rel})
                                sbom_components.append({"type": "library", "name": dep_name, "version": clean_ver, "purl": f"pkg:npm/{dep_name}@{clean_ver}"})
                        # Suspicious install scripts
                        for sc_name, sc_cmd in (pkg_json.get("scripts") or {}).items():
                            if sc_name in {"preinstall", "postinstall", "install"} and SUSPICIOUS_INSTALL_RE.search(str(sc_cmd)):
                                findings.append(
                                    self.make_finding(
                                        title=f"Suspicious npm '{sc_name}' Script",
                                        severity=Severity.HIGH,
                                        location=rel,
                                        evidence=f"{sc_name}: {str(sc_cmd)[:120]}",
                                        description="Package lifecycle script downloads or executes remote shell commands during npm install.",
                                        impact="Supply-chain malware execution on developer machines and CI runners.",
                                        remediation="Audit the script and remove remote fetch/exec commands.",
                                        cwe="CWE-506",
                                        owasp="A08:2021-Software and Data Integrity Failures",
                                        category="Supply Chain",
                                    )
                                )
                    except Exception:
                        pass

        # 2. Check live JS snippets for exposed secrets
        for snippet in target.live_js_snippets:
            js_url = snippet["url"]
            js_code = snippet["code"]
            for rule_name, pat, sev in SECRET_RULES[:5]:
                m = pat.search(js_code)
                if m:
                    findings.append(
                        self.make_finding(
                            title=f"Exposed Secret in Live Client-Side JS: {rule_name}",
                            severity=Severity.CRITICAL,
                            location=js_url,
                            evidence=mask_secrets(m.group(0)),
                            description=f"A {rule_name} is exposed in publicly served JavaScript.",
                            impact="Any visitor can extract this key from browser DevTools and abuse your account/quota.",
                            remediation="Remove the secret from frontend code, proxy calls through your backend, and rotate the key.",
                            cwe="CWE-798",
                            owasp="A07:2021-Identification and Authentication Failures",
                            category="Secrets",
                        )
                    )

        # 3. Missing SRI on third-party scripts/stylesheets in crawled pages
        for page in target.crawled_pages:
            soup = BeautifulSoup(page.get("html", ""), "html.parser")
            for sc in soup.find_all("script", src=True):
                src = sc["src"]
                if src.startswith("http") and "localhost" not in src and not sc.get("integrity"):
                    findings.append(
                        self.make_finding(
                            title="Missing Subresource Integrity (SRI) on Third-Party Script",
                            severity=Severity.MEDIUM,
                            location=page["url"],
                            evidence=f"<script src='{src[:100]}'> (no integrity attribute)",
                            description="External third-party JavaScript is loaded without an integrity= SRI hash.",
                            impact="If the external CDN is compromised, attackers can inject malicious JS into your site.",
                            remediation="Add integrity='sha384-...' and crossorigin='anonymous' to external script tags.",
                            cwe="CWE-353",
                            owasp="A08:2021-Software and Data Integrity Failures",
                            category="Supply Chain",
                        )
                    )
                    break

        # 4. Dependency CVE checks (OSV.dev + offline fallback)
        osv_hits = await self._query_osv_batch(parsed_packages)
        for pkg in parsed_packages:
            key = (pkg["ecosystem"], pkg["name"])
            if key in KNOWN_VULN_PACKAGES:
                fixed_expr, cve_id, sev, summary = KNOWN_VULN_PACKAGES[key]
                if _version_lt(pkg["version"], fixed_expr):
                    findings.append(
                        self.make_finding(
                            title=f"Vulnerable Dependency: {pkg['name']}=={pkg['version']} ({cve_id})",
                            severity=sev,
                            cve=cve_id,
                            location=pkg["file"],
                            evidence=f"{pkg['name']} {pkg['version']} (fix: {fixed_expr})",
                            description=f"Known vulnerability in {pkg['name']}: {summary}.",
                            impact="Attackers can exploit known flaws in this outdated library.",
                            remediation=f"Upgrade {pkg['name']} to a patched version ({fixed_expr.replace('<', '>=')}).",
                            cwe="CWE-1104",
                            owasp="A06:2021-Vulnerable and Outdated Components",
                            category="Supply Chain",
                        )
                    )
                    continue
            if pkg["name"] in osv_hits:
                cves = ", ".join(osv_hits[pkg["name"]])
                findings.append(
                    self.make_finding(
                        title=f"Vulnerable Dependency (OSV.dev): {pkg['name']}=={pkg['version']}",
                        severity=Severity.HIGH,
                        cve=cves,
                        location=pkg["file"],
                        evidence=f"OSV IDs: {cves}",
                        description=f"OSV.dev reports known vulnerabilities for {pkg['name']} {pkg['version']}.",
                        impact="Known security flaws in third-party dependencies.",
                        remediation=f"Upgrade {pkg['name']} to the latest patched release.",
                        cwe="CWE-1104",
                        owasp="A06:2021-Vulnerable and Outdated Components",
                        category="Supply Chain",
                    )
                )

        # 5. Outdated live JS libraries from ReconMapper tech_stack
        for tech in target.tech_stack:
            if tech.lower().startswith("jquery "):
                ver = tech.split(" ", 1)[1]
                if _version_lt(ver, "<3.5.0"):
                    findings.append(
                        self.make_finding(
                            title=f"Outdated Client-Side Library: jQuery {ver}",
                            severity=Severity.MEDIUM,
                            cve="CVE-2020-11022",
                            location=target.target_url or "Live Site",
                            evidence=tech,
                            description="Live site loads an outdated jQuery version with known XSS vulnerabilities.",
                            impact="DOM manipulation via jQuery may allow XSS.",
                            remediation="Upgrade jQuery to >= 3.7.1.",
                            cwe="CWE-79",
                            owasp="A06:2021-Vulnerable and Outdated Components",
                            category="Supply Chain",
                        )
                    )

        # 6. Build CycloneDX 1.5 SBOM
        target.sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "tools": [{"vendor": "CyberPowerHouse", "name": "SecretsAndSupplyChain", "version": "1.0.0"}],
                "component": {"type": "application", "name": target.target_label or "scanned-target"},
            },
            "components": sbom_components,
        }

        return findings
