"""Agent 1: ReconMapper — Attack surface mapping, fingerprinting, and passive crawl."""
from __future__ import annotations

import asyncio
import re
from collections import deque
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

from bs4 import BeautifulSoup, Comment

from app.agents.base import BaseAgent
from app.config import get_settings
from app.models import Confidence, Finding, ScanTarget, Severity
from app.safety.ssrf import safe_fetch

JS_LIB_PATTERNS = {
    "jQuery": re.compile(r"jquery[.-]?(\d+\.\d+(?:\.\d+)?)", re.I),
    "Bootstrap": re.compile(r"bootstrap[.-]?(\d+\.\d+(?:\.\d+)?)", re.I),
    "React": re.compile(r"react(?:-dom)?[.-]?(\d+\.\d+(?:\.\d+)?)", re.I),
    "Vue.js": re.compile(r"vue[.-]?(\d+\.\d+(?:\.\d+)?)", re.I),
    "Angular": re.compile(r"angular[.-]?(\d+\.\d+(?:\.\d+)?)", re.I),
    "Lodash": re.compile(r"lodash[.-]?(\d+\.\d+(?:\.\d+)?)", re.I),
}

VERBOSE_ERROR_RE = re.compile(
    r"(Traceback \(most recent call last\)|SQLSTATE\[|SyntaxError:|Fatal error:|"
    r"NullReferenceException|UnhandledPromiseRejection|at Object\.<anonymous>)",
    re.I,
)

SENSITIVE_COMMENT_RE = re.compile(
    r"(TODO|FIXME|HACK|password|secret|token|api[_-]?key|admin|internal|debug)",
    re.I,
)


class ReconMapperAgent(BaseAgent):
    name = "ReconMapper"
    display_name = "Recon Mapper"
    description = "Maps attack surface, tech stack, forms, scripts, source maps, and info disclosure."
    supports_code = False
    supports_website = True

    async def _try_playwright_render(self, url: str) -> str | None:
        """Optionally render JS-heavy pages if Playwright is installed; never fail if missing."""
        try:
            from playwright.async_api import async_playwright  # type: ignore
        except ImportError:
            return None
        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                page = await browser.new_page(user_agent=get_settings().user_agent)
                await page.goto(url, wait_until="domcontentloaded", timeout=8000)
                html = await page.content()
                await browser.close()
                return html
        except Exception:
            return None

    async def run(self, target: ScanTarget) -> list[Finding]:
        if not target.target_url:
            return []

        settings = get_settings()
        findings: list[Finding] = []
        base_url = target.target_url
        parsed_base = urlparse(base_url)
        origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
        allow_local = target.is_sample

        # 1. Fetch robots.txt & respect Disallow
        rp = RobotFileParser()
        robots_url = urljoin(origin + "/", "robots.txt")
        robots_found = False
        try:
            r_resp, _ = await safe_fetch(robots_url, allow_local_sample=allow_local, timeout=5.0)
            if r_resp.status_code == 200 and "text" in r_resp.headers.get("content-type", "text"):
                robots_found = True
                rp.parse(r_resp.text.splitlines())
        except Exception:
            pass

        if not robots_found:
            rp.parse([])

        # 2. Check security.txt
        sec_txt_found = False
        for sec_path in (".well-known/security.txt", "security.txt"):
            try:
                s_resp, _ = await safe_fetch(
                    urljoin(origin + "/", sec_path), allow_local_sample=allow_local, timeout=5.0
                )
                if s_resp.status_code == 200 and "Contact:" in s_resp.text:
                    sec_txt_found = True
                    break
            except Exception:
                continue

        if not sec_txt_found:
            findings.append(
                self.make_finding(
                    title="Missing security.txt Disclosure Policy",
                    severity=Severity.INFO,
                    location=urljoin(origin + "/", ".well-known/security.txt"),
                    description="No /.well-known/security.txt file was found to guide security researchers.",
                    impact="Researchers have no standardized contact channel to report vulnerabilities responsibly.",
                    remediation="Add a /.well-known/security.txt file with Contact, Expires, and Preferred-Languages fields.",
                    owasp="A05:2021-Security Misconfiguration",
                    cwe="CWE-1059",
                    category="Attack Surface",
                )
            )

        # 3. Limited same-origin crawl (max 15 pages, depth 2)
        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(base_url, 0)])
        tech_set: set[str] = set()
        source_maps_checked: set[str] = set()

        while queue and len(visited) < settings.max_crawl_pages:
            current_url, depth = queue.popleft()
            if current_url in visited:
                continue
            if robots_found and not rp.can_fetch(settings.user_agent, current_url):
                continue

            visited.add(current_url)
            try:
                resp, chain = await safe_fetch(current_url, allow_local_sample=allow_local)
            except Exception:
                continue

            # Optional Playwright render on root page only for JS-rendered DOM
            html_text = resp.text
            if depth == 0 and not target.is_sample:
                rendered = await self._try_playwright_render(current_url)
                if rendered and len(rendered) > len(html_text):
                    html_text = rendered

            # Fingerprinting headers
            server_hdr = resp.headers.get("server", "")
            powered_by = resp.headers.get("x-powered-by", "")
            for banner_name, banner_val in [("Server", server_hdr), ("X-Powered-By", powered_by)]:
                if banner_val:
                    tech_set.add(f"{banner_name}: {banner_val}")
                    if re.search(r"\d+\.\d+", banner_val):
                        findings.append(
                            self.make_finding(
                                title=f"Version Banner Exposed in {banner_name} Header",
                                severity=Severity.LOW,
                                location=current_url,
                                evidence=f"{banner_name}: {banner_val}",
                                description=f"The {banner_name} response header reveals exact software/version details.",
                                impact="Helps attackers quickly match known CVEs for the disclosed server version.",
                                remediation=f"Suppress or generalize the {banner_name} header in your web server or reverse proxy config.",
                                fix_diff=f"- {banner_name}: {banner_val}\n+ {banner_name}: (omitted)",
                                cwe="CWE-200",
                                owasp="A05:2021-Security Misconfiguration",
                                category="Information Disclosure",
                            )
                        )

            soup = BeautifulSoup(html_text, "html.parser")

            # Collect inline scripts for downstream CodeInspector & Secrets agents
            for idx, sc in enumerate(soup.find_all("script")):
                src = sc.get("src")
                if src:
                    abs_src = urljoin(current_url, src)
                    for lib_name, pat in JS_LIB_PATTERNS.items():
                        m = pat.search(abs_src)
                        if m:
                            tech_set.add(f"{lib_name} {m.group(1)}")
                    # Check exposed JS source maps passively
                    if abs_src.startswith(origin) and abs_src.endswith(".js") and abs_src not in source_maps_checked:
                        source_maps_checked.add(abs_src)
                        try:
                            js_resp, _ = await safe_fetch(abs_src, allow_local_sample=allow_local, timeout=5.0)
                            if js_resp.status_code == 200:
                                target.live_js_snippets.append({"url": abs_src, "code": js_resp.text[:50000]})
                                if "sourceMappingURL=" in js_resp.text:
                                    map_url = abs_src + ".map"
                                    m_resp, _ = await safe_fetch(map_url, allow_local_sample=allow_local, timeout=5.0)
                                    if m_resp.status_code == 200:
                                        findings.append(
                                            self.make_finding(
                                                title="Exposed JavaScript Source Map (.js.map)",
                                                severity=Severity.MEDIUM,
                                                location=map_url,
                                                evidence=f"HTTP 200 OK ({len(m_resp.text)} bytes) for {map_url}",
                                                description="Production JavaScript serves a public .map file exposing original unminified source code.",
                                                impact="Attackers can read original source code, internal routes, comments, and client logic.",
                                                remediation="Disable public source map generation in production builds or restrict .map access.",
                                                fix_diff="- devtool: 'source-map'\n+ devtool: false",
                                                cwe="CWE-540",
                                                owasp="A05:2021-Security Misconfiguration",
                                                category="Information Disclosure",
                                            )
                                        )
                        except Exception:
                            pass
                elif sc.string:
                    target.live_js_snippets.append({"url": f"{current_url}#inline-{idx}", "code": sc.string[:30000]})

            # Check HTML comments for sensitive hints
            for comment in soup.find_all(string=lambda t: isinstance(t, Comment)):
                c_text = str(comment).strip()
                if len(c_text) > 4 and SENSITIVE_COMMENT_RE.search(c_text):
                    findings.append(
                        self.make_finding(
                            title="Sensitive Hint in HTML Comment",
                            severity=Severity.LOW,
                            location=current_url,
                            evidence=f"<!-- {c_text[:140]} -->",
                            description="An HTML comment contains keywords such as TODO, password, token, debug, or internal.",
                            impact="Developer comments can leak internal endpoints, credentials, or unfinished security controls.",
                            remediation="Strip HTML comments in production templates and builds.",
                            cwe="CWE-615",
                            owasp="A05:2021-Security Misconfiguration",
                            category="Information Disclosure",
                        )
                    )
                    break

            # Verbose stack trace check
            err_match = VERBOSE_ERROR_RE.search(html_text)
            if err_match:
                findings.append(
                    self.make_finding(
                        title="Verbose Stack Trace / Debug Error Exposed",
                        severity=Severity.MEDIUM,
                        location=current_url,
                        evidence=err_match.group(0),
                        description="The page returned a raw stack trace or database/runtime error message.",
                        impact="Discloses file paths, framework internals, and query structure.",
                        remediation="Disable debug mode in production and return generic error pages.",
                        cwe="CWE-209",
                        owasp="A05:2021-Security Misconfiguration",
                        category="Information Disclosure",
                    )
                )

            # Record page summary for downstream agents
            forms = []
            for form in soup.find_all("form"):
                inputs = [
                    {
                        "name": inp.get("name", ""),
                        "type": inp.get("type", "text"),
                        "autocomplete": inp.get("autocomplete", ""),
                    }
                    for inp in form.find_all(["input", "textarea", "select"])
                ]
                forms.append(
                    {
                        "action": urljoin(current_url, form.get("action", "")),
                        "method": (form.get("method") or "GET").upper(),
                        "inputs": inputs,
                    }
                )

            target.crawled_pages.append(
                {
                    "url": current_url,
                    "status": resp.status_code,
                    "headers": dict(resp.headers),
                    "html": html_text[:100000],
                    "forms": forms,
                    "scripts": [urljoin(current_url, s.get("src")) for s in soup.find_all("script") if s.get("src")],
                    "iframes": [urljoin(current_url, f.get("src")) for f in soup.find_all("iframe") if f.get("src")],
                }
            )

            # Enqueue same-origin links up to depth 2
            if depth < settings.max_crawl_depth:
                for a in soup.find_all("a", href=True):
                    next_u = urljoin(current_url, a["href"]).split("#")[0]
                    p_next = urlparse(next_u)
                    if (
                        p_next.scheme in {"http", "https"}
                        and f"{p_next.scheme}://{p_next.netloc}" == origin
                        and next_u not in visited
                    ):
                        queue.append((next_u, depth + 1))

            await asyncio.sleep(0.05)

        target.tech_stack = sorted(tech_set)
        return findings
