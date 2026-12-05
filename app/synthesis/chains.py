"""Attack chain correlation for Attack Chains graph and Attack Simulation Replay."""
from __future__ import annotations

from app.models import AttackChain, AttackChainStep, Finding, Severity


def build_attack_chains(findings: list[Finding]) -> list[AttackChain]:
    """Correlate findings into realistic Entry -> Foothold -> Pivot -> Impact attack chains."""
    chains: list[AttackChain] = []
    active = [f for f in findings if not f.fixed]

    secrets = [f for f in active if f.category == "Secrets"]
    xss_or_csp = [f for f in active if "XSS" in f.title or "CSP" in f.title or "Source Map" in f.title]
    cookies = [f for f in active if f.category == "Cookies & Sessions"]
    injections = [f for f in active if "SQL Injection" in f.title or "Command Injection" in f.title or "eval(" in f.title]
    llm_flaws = [f for f in active if f.category == "AI/LLM Security"]
    infra_flaws = [f for f in active if f.category in {"Infrastructure", "Exposed Files", "Threat Hunting"}]

    # Chain 1: Session Hijack via XSS/CSP + Insecure Cookie
    if cookies and (xss_or_csp or any("HttpOnly" in c.evidence for c in cookies)):
        f_ids = [f.id for f in (xss_or_csp[:2] + cookies[:2])]
        chains.append(
            AttackChain(
                id="CHAIN-SESSION-HIJACK",
                title="Account Takeover via Client-Side Script & Unprotected Session Cookie",
                severity=Severity.HIGH,
                narrative=(
                    "Missing CSP or DOM-XSS allows script execution in the victim's browser; "
                    "because the session cookie lacks HttpOnly/Secure, the script can read or intercept the session token."
                ),
                finding_ids=f_ids,
                steps=[
                    AttackChainStep(
                        step=1,
                        phase="Entry",
                        title="Client-Side Script Injection Surface",
                        detail=xss_or_csp[0].title if xss_or_csp else "Weak/missing CSP allows script execution.",
                        finding_ids=[xss_or_csp[0].id] if xss_or_csp else [],
                    ),
                    AttackChainStep(
                        step=2,
                        phase="Foothold",
                        title="Cookie Readable by JavaScript / Network",
                        detail=cookies[0].title,
                        finding_ids=[cookies[0].id],
                    ),
                    AttackChainStep(
                        step=3,
                        phase="Impact",
                        title="Full User Session Hijacking",
                        detail="Attacker replays stolen session/JWT cookie to impersonate the user without their password.",
                        finding_ids=f_ids,
                    ),
                ],
            )
        )

    # Chain 2: Leaked Key -> Cloud / AI Quota & Data Compromise
    if secrets:
        f_ids = [f.id for f in secrets[:3]]
        chains.append(
            AttackChain(
                id="CHAIN-SECRET-COMPROMISE",
                title="Credential Compromise from Hardcoded / Exposed Secrets",
                severity=Severity.CRITICAL,
                narrative=(
                    "A hardcoded API key or credential in source code or client-side JS can be harvested "
                    "by automated bots within minutes and used to access backend services or rack up AI/cloud bills."
                ),
                finding_ids=f_ids,
                steps=[
                    AttackChainStep(
                        step=1,
                        phase="Entry",
                        title="Secret Exposed in Code or Bundle",
                        detail=f"{secrets[0].title} at {secrets[0].location}",
                        finding_ids=[secrets[0].id],
                    ),
                    AttackChainStep(
                        step=2,
                        phase="Foothold",
                        title="Automated Key Harvesting",
                        detail="Public repo/JS scrapers extract the masked credential pattern.",
                        finding_ids=f_ids,
                    ),
                    AttackChainStep(
                        step=3,
                        phase="Impact",
                        title="Unauthorized API / Cloud Access",
                        detail="External actor uses leaked key for unauthorized data access or financial quota abuse.",
                        finding_ids=f_ids,
                    ),
                ],
            )
        )

    # Chain 3: Injection / AI Prompt Injection -> Server RCE / Data Exfiltration
    if injections or llm_flaws:
        combined = (injections + llm_flaws)[:3]
        f_ids = [f.id for f in combined]
        chains.append(
            AttackChain(
                id="CHAIN-INJECTION-RCE",
                title="Server / AI Pipeline Compromise via Injection Flaw",
                severity=Severity.CRITICAL,
                narrative=(
                    "Unsanitized user input reaches a SQL query, OS command, eval(), or LLM prompt, "
                    "allowing an attacker to manipulate data, override AI instructions, or execute code."
                ),
                finding_ids=f_ids,
                steps=[
                    AttackChainStep(
                        step=1,
                        phase="Entry",
                        title="Untrusted User Input Accepted",
                        detail=combined[0].title,
                        finding_ids=[combined[0].id],
                    ),
                    AttackChainStep(
                        step=2,
                        phase="Pivot",
                        title="Interpreter / Model Instruction Boundary Crossed",
                        detail="Payload alters query structure, shell command, or LLM system behavior.",
                        finding_ids=f_ids,
                    ),
                    AttackChainStep(
                        step=3,
                        phase="Impact",
                        title="Database Exfiltration or Code Execution",
                        detail="Attacker extracts sensitive records or gains server execution.",
                        finding_ids=f_ids,
                    ),
                ],
            )
        )

    # Chain 4: Infra / Exposed files
    if infra_flaws and not chains:
        f_ids = [f.id for f in infra_flaws[:2]]
        chains.append(
            AttackChain(
                id="CHAIN-INFRA-EXPOSURE",
                title="Infrastructure & Configuration Exposure",
                severity=infra_flaws[0].severity,
                narrative="Misconfigured containers, cloud ACLs, or exposed files weaken host isolation.",
                finding_ids=f_ids,
                steps=[
                    AttackChainStep(
                        step=1,
                        phase="Entry",
                        title="Exposed Config or Weak Container Boundary",
                        detail=infra_flaws[0].title,
                        finding_ids=[infra_flaws[0].id],
                    ),
                    AttackChainStep(
                        step=2,
                        phase="Impact",
                        title="Privilege Escalation or Data Exposure",
                        detail=infra_flaws[0].impact,
                        finding_ids=f_ids,
                    ),
                ],
            )
        )

    return chains
