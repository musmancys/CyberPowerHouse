"""Agent 3: CodeInspector — Python AST + multi-language SAST + Client-side DOM-XSS + LLM/AI-app security checks."""
from __future__ import annotations

import ast
import re
from pathlib import Path

from app.agents.base import BaseAgent, iter_code_files
from app.models import Confidence, Finding, ScanTarget, Severity

CODE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".php", ".java", ".cs", ".go", ".html"}

# Multi-language regex rules (JS/TS/PHP/Java/C#/Go/HTML)
MULTI_LANG_RULES = [
    {
        "title": "Potential DOM-Based XSS Sink (innerHTML / document.write)",
        "pattern": re.compile(r"(\.innerHTML\s*=|\.outerHTML\s*=|document\.write\(|dangerouslySetInnerHTML)", re.I),
        "exts": {".js", ".ts", ".jsx", ".tsx", ".html"},
        "severity": Severity.HIGH,
        "cwe": "CWE-79",
        "owasp": "A03:2021-Injection",
        "desc": "Untrusted data assigned to an HTML sink can execute arbitrary JavaScript.",
        "fix": "Use textContent instead of innerHTML, or sanitize with DOMPurify.",
        "diff": "- element.innerHTML = userInput;\n+ element.textContent = userInput;",
    },
    {
        "title": "Unsafe JavaScript eval() / new Function() Execution",
        "pattern": re.compile(r"\b(eval|Function)\s*\(", re.I),
        "exts": {".js", ".ts", ".jsx", ".tsx"},
        "severity": Severity.HIGH,
        "cwe": "CWE-95",
        "owasp": "A03:2021-Injection",
        "desc": "Dynamic code evaluation with eval() or new Function() enables code injection.",
        "fix": "Replace eval() with JSON.parse() or a safe lookup table.",
        "diff": "- const data = eval('(' + raw + ')');\n+ const data = JSON.parse(raw);",
    },
    {
        "title": "Insecure postMessage Origin Handling",
        "pattern": re.compile(r"(postMessage\s*\([^)]*,\s*['\"]\*['\"]|addEventListener\s*\(\s*['\"]message['\"])", re.I),
        "exts": {".js", ".ts", ".jsx", ".tsx", ".html"},
        "severity": Severity.MEDIUM,
        "cwe": "CWE-346",
        "owasp": "A01:2021-Broken Access Control",
        "desc": "postMessage wildcard targetOrigin '*' or message listener without origin verification.",
        "fix": "Always specify an exact targetOrigin and validate event.origin in message listeners.",
        "diff": "- window.postMessage(data, '*');\n+ window.postMessage(data, 'https://app.example.com');",
    },
    {
        "title": "Potential SQL Injection via String Concatenation",
        "pattern": re.compile(r"(SELECT|INSERT|UPDATE|DELETE)\b.*(\+|\$\{|\.format\(|%s)", re.I),
        "exts": {".js", ".ts", ".php", ".java", ".cs", ".go"},
        "severity": Severity.CRITICAL,
        "cwe": "CWE-89",
        "owasp": "A03:2021-Injection",
        "desc": "SQL query appears constructed via string concatenation or interpolation.",
        "fix": "Use parameterized / prepared statements with bound parameters.",
        "diff": "- db.query(\"SELECT * FROM users WHERE id = \" + id);\n+ db.query(\"SELECT * FROM users WHERE id = ?\", [id]);",
    },
    {
        "title": "Command Injection Risk (child_process.exec / shell_exec)",
        "pattern": re.compile(r"(child_process\.exec\(|shell_exec\(|Runtime\.getRuntime\(\)\.exec\()", re.I),
        "exts": {".js", ".ts", ".php", ".java"},
        "severity": Severity.CRITICAL,
        "cwe": "CWE-78",
        "owasp": "A03:2021-Injection",
        "desc": "Spawning a shell with potentially user-controlled input risks OS command injection.",
        "fix": "Use execFile/spawn with an argument array and shell: false.",
        "diff": "- exec('ping ' + host);\n+ execFile('ping', ['-c', '1', host]);",
    },
    {
        "title": "Open Redirect Risk",
        "pattern": re.compile(r"(res\.redirect\s*\(\s*req\.(query|body|params)|window\.location\s*=\s*(params|url|next))", re.I),
        "exts": {".js", ".ts", ".php"},
        "severity": Severity.MEDIUM,
        "cwe": "CWE-601",
        "owasp": "A01:2021-Broken Access Control",
        "desc": "Redirect destination appears derived from user input without allowlist validation.",
        "fix": "Validate redirect URLs against an allowlist of relative paths or trusted domains.",
    },
    {
        "title": "LLM Prompt Injection: Unsanitized User Input Concatenated into Prompt",
        "pattern": re.compile(r"(system_prompt|prompt|messages)\s*.*(\+\s*(req\.|user|input|query)|f['\"].*\{.*(user|input|query|msg))", re.I),
        "exts": {".py", ".js", ".ts"},
        "severity": Severity.HIGH,
        "cwe": "CWE-77",
        "owasp": "LLM01:2025-Prompt Injection",
        "desc": "User-controlled input is directly concatenated or interpolated into an LLM prompt.",
        "fix": "Separate system instructions from user data using structured delimiters and input validation.",
        "diff": "- prompt = f\"You are an admin assistant. Answer: {user_input}\"\n+ messages = [{'role': 'system', 'content': SYSTEM_RULES}, {'role': 'user', 'content': sanitize(user_input)}]",
    },
]


class _PythonASTVisitor(ast.NodeVisitor):
    """AST-based static analyzer for Python files."""

    def __init__(self, rel_path: str, lines: list[str], agent: BaseAgent) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.agent = agent
        self.findings: list[Finding] = []

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()
        return ""

    def _add(
        self,
        *,
        lineno: int,
        title: str,
        severity: Severity,
        cwe: str,
        owasp: str,
        desc: str,
        impact: str,
        remediation: str,
        fix_diff: str = "",
        category: str = "Code Security",
    ) -> None:
        self.findings.append(
            self.agent.make_finding(
                title=title,
                severity=severity,
                location=f"{self.rel_path}:{lineno}",
                evidence=self._snippet(lineno),
                description=desc,
                impact=impact,
                remediation=remediation,
                fix_diff=fix_diff,
                cwe=cwe,
                owasp=owasp,
                category=category,
            )
        )

    def visit_Call(self, node: ast.Call) -> None:
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            parent = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
            func_name = f"{parent}.{node.func.attr}" if parent else node.func.attr

        lineno = getattr(node, "lineno", 1)

        # 1. eval / exec
        if func_name in {"eval", "exec"}:
            self._add(
                lineno=lineno,
                title=f"Unsafe Dynamic Code Execution ({func_name}())",
                severity=Severity.CRITICAL,
                cwe="CWE-95",
                owasp="A03:2021-Injection",
                desc=f"Calling {func_name}() on dynamic or LLM-generated strings allows arbitrary Python execution.",
                impact="Full remote code execution (RCE) on the server.",
                remediation=f"Remove {func_name}(); use ast.literal_eval() for literals or json.loads() for JSON.",
                fix_diff=f"- result = {func_name}(expr)\n+ result = json.loads(expr)",
            )

        # 2. Command injection
        if func_name in {"os.system", "os.popen"} or (
            func_name.startswith("subprocess.")
            and any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
        ):
            self._add(
                lineno=lineno,
                title=f"OS Command Injection Risk ({func_name})",
                severity=Severity.CRITICAL,
                cwe="CWE-78",
                owasp="A03:2021-Injection",
                desc=f"{func_name} invokes a system shell, allowing command injection if any argument is user-controlled.",
                impact="Attackers can execute arbitrary OS commands on the host.",
                remediation="Use subprocess.run([...], shell=False) with a validated argument list.",
                fix_diff="- subprocess.run(cmd, shell=True)\n+ subprocess.run(['tool', validated_arg], shell=False)",
            )

        # 3. SQL injection in .execute()
        if func_name.endswith(".execute") or func_name == "execute":
            if node.args:
                arg0 = node.args[0]
                is_dynamic = isinstance(arg0, (ast.JoinedStr, ast.BinOp)) or (
                    isinstance(arg0, ast.Call)
                    and isinstance(arg0.func, ast.Attribute)
                    and arg0.func.attr == "format"
                )
                if is_dynamic:
                    self._add(
                        lineno=lineno,
                        title="SQL Injection via Dynamic Query Formatting",
                        severity=Severity.CRITICAL,
                        cwe="CWE-89",
                        owasp="A03:2021-Injection",
                        desc="SQL query is built using f-strings, concatenation, or .format() inside execute().",
                        impact="Attackers can read, modify, or delete the entire database.",
                        remediation="Use parameterized queries: cursor.execute('SELECT ... WHERE id = ?', (user_id,)).",
                        fix_diff="- cursor.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n+ cursor.execute(\"SELECT * FROM users WHERE name = ?\", (name,))",
                    )

        # 4. Insecure deserialization
        if func_name in {"pickle.loads", "pickle.load", "marshal.loads"}:
            self._add(
                lineno=lineno,
                title=f"Insecure Deserialization ({func_name})",
                severity=Severity.CRITICAL,
                cwe="CWE-502",
                owasp="A08:2021-Software and Data Integrity Failures",
                desc=f"{func_name} can execute arbitrary code when deserializing untrusted data.",
                impact="Remote code execution if attacker controls serialized bytes.",
                remediation="Use JSON (json.loads) or Pydantic schemas instead of pickle.",
                fix_diff="- obj = pickle.loads(data)\n+ obj = json.loads(data)",
            )
        if func_name == "yaml.load":
            has_safe = any(
                kw.arg == "Loader" and "Safe" in ast.dump(kw.value) for kw in node.keywords
            )
            if not has_safe:
                self._add(
                    lineno=lineno,
                    title="Unsafe yaml.load() Without SafeLoader",
                    severity=Severity.HIGH,
                    cwe="CWE-502",
                    owasp="A08:2021-Software and Data Integrity Failures",
                    desc="yaml.load() without SafeLoader can instantiate arbitrary Python objects.",
                    impact="Code execution via crafted YAML input.",
                    remediation="Use yaml.safe_load() instead of yaml.load().",
                    fix_diff="- data = yaml.load(raw)\n+ data = yaml.safe_load(raw)",
                )

        # 5. Weak crypto
        if func_name in {"hashlib.md5", "hashlib.sha1"}:
            self._add(
                lineno=lineno,
                title=f"Weak Cryptographic Hash ({func_name})",
                severity=Severity.MEDIUM,
                cwe="CWE-328",
                owasp="A02:2021-Cryptographic Failures",
                desc=f"{func_name} is cryptographically broken and unsuitable for passwords or integrity checks.",
                impact="Attackers can crack hashes or forge collisions.",
                remediation="Use Argon2/bcrypt for passwords or SHA-256/SHA-3 for general hashing.",
                fix_diff=f"- h = {func_name}(val.encode()).hexdigest()\n+ h = hashlib.sha256(val.encode()).hexdigest()",
            )

        # 6. XXE
        if func_name in {"ET.fromstring", "ElementTree.fromstring", "xml.etree.ElementTree.fromstring"}:
            self._add(
                lineno=lineno,
                title="Potential XML External Entity (XXE) Risk",
                severity=Severity.MEDIUM,
                cwe="CWE-611",
                owasp="A05:2021-Security Misconfiguration",
                desc="Standard library XML parsers may be vulnerable to entity expansion/XXE.",
                impact="Denial of service (billion laughs) or local file disclosure.",
                remediation="Use defusedxml.ElementTree instead of xml.etree.ElementTree.",
            )

        # 7. SSRF via dynamic URL in requests/httpx/urllib
        if func_name in {"requests.get", "requests.post", "httpx.get", "urllib.request.urlopen", "urlopen"}:
            if node.args and not isinstance(node.args[0], ast.Constant):
                self._add(
                    lineno=lineno,
                    title=f"Potential Server-Side Request Forgery (SSRF) in {func_name}",
                    severity=Severity.HIGH,
                    cwe="CWE-918",
                    owasp="A10:2021-Server-Side Request Forgery",
                    desc=f"Outbound HTTP request via {func_name} uses a dynamic URL.",
                    impact="Attackers could force the server to access internal services or cloud metadata.",
                    remediation="Validate scheme (https only), resolve DNS, and block private/loopback/metadata IPs.",
                )

        # 8. Flask / app.run(debug=True)
        if func_name.endswith(".run"):
            for kw in node.keywords:
                if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        lineno=lineno,
                        title="Debug Mode Enabled in Web Server (debug=True)",
                        severity=Severity.HIGH,
                        cwe="CWE-489",
                        owasp="A05:2021-Security Misconfiguration",
                        desc="Running with debug=True exposes interactive debuggers and stack traces.",
                        impact="Interactive Werkzeug debugger allows arbitrary code execution if exposed.",
                        remediation="Disable debug=True in production and use an environment variable.",
                        fix_diff="- app.run(debug=True)\n+ app.run(debug=False)",
                    )

        self.generic_visit(node)


class CodeInspectorAgent(BaseAgent):
    name = "CodeInspector"
    display_name = "Code Inspector"
    description = "Performs AST & multi-language static analysis, DOM-XSS checks, and LLM/AI-app security audits."
    supports_code = True
    supports_website = True

    async def run(self, target: ScanTarget) -> list[Finding]:
        findings: list[Finding] = []

        # 1. Static analysis on uploaded/repo code
        if target.code_dir:
            for path, rel in iter_code_files(target.code_dir):
                ext = path.suffix.lower()
                if ext not in CODE_EXTENSIONS:
                    continue
                try:
                    content = path.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue

                lines = content.splitlines()

                # Python AST
                if ext == ".py":
                    try:
                        tree = ast.parse(content, filename=rel)
                        visitor = _PythonASTVisitor(rel, lines, self)
                        visitor.visit(tree)
                        findings.extend(visitor.findings)
                    except SyntaxError:
                        pass

                # Multi-language & AI-app regex rules
                for rule in MULTI_LANG_RULES:
                    if ext not in rule["exts"]:
                        continue
                    for idx, line in enumerate(lines, start=1):
                        if rule["pattern"].search(line):
                            findings.append(
                                self.make_finding(
                                    title=rule["title"],
                                    severity=rule["severity"],
                                    location=f"{rel}:{idx}",
                                    evidence=line.strip(),
                                    description=rule["desc"],
                                    impact="May allow attackers to inject code, steal data, or hijack AI behavior.",
                                    remediation=rule["fix"],
                                    fix_diff=rule.get("diff", ""),
                                    cwe=rule["cwe"],
                                    owasp=rule["owasp"],
                                    category="AI/LLM Security" if "LLM" in rule["title"] else "Code Security",
                                )
                            )
                            break  # one per rule per file to keep noise low

        # 2. Client-side JS analysis on live crawled pages
        for snippet in target.live_js_snippets[:20]:
            js_url = snippet["url"]
            js_code = snippet["code"]
            for rule in MULTI_LANG_RULES:
                if ".js" not in rule["exts"]:
                    continue
                m = rule["pattern"].search(js_code)
                if m:
                    findings.append(
                        self.make_finding(
                            title=f"Client-Side {rule['title']}",
                            severity=rule["severity"],
                            location=js_url,
                            evidence=m.group(0),
                            description=rule["desc"],
                            impact="Client-side script vulnerability exploitable in users' browsers.",
                            remediation=rule["fix"],
                            cwe=rule["cwe"],
                            owasp=rule["owasp"],
                            confidence=Confidence.MEDIUM,
                            category="Client-Side JS",
                        )
                    )

        return findings
