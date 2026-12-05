<div align="center">

# CyberPowerHouse

**An AI security team in your browser.**
Give it code, a project, a GitHub repo or a website. Six specialist reviewers find the problems, then explain them twice: once for experts, once for everyone else.

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Hackathon](https://img.shields.io/badge/Global%20AI%20Hackathon-2026-0F6B63)

</div>

---

## Contents

- [The problem](#the-problem)
- [What it does](#what-it-does)
- [The six reviewers](#the-six-reviewers)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Using the app](#using-the-app)
- [CLI and CI](#cli-and-ci)
- [Security design](#security-design)
- [Responsible use](#responsible-use)
- [Testing and accuracy](#testing-and-accuracy)
- [Deployment](#deployment)
- [Project structure](#project-structure)
- [Limitations](#limitations)
- [Team](#team)
- [License](#license)

---

## The problem

Students, freelancers and small businesses ship code and websites with leaked API keys, unsafe cookies, missing security headers and known-vulnerable libraries. A real security review costs money and needs expertise they don't have, and the reports that free scanners produce are written for specialists.

## What it does

You provide a target. CyberPowerHouse checks it, scores it, and helps you fix it.

- **Four scan modes:** Code (`.zip`, files, pasted code or a public GitHub repo), Website (passive by default), Code + Website (cross-checks the two), and Verified-owner mode (safe light checks after you prove you own the site).
- **Two reports from one scan:**
  - the **Simple report** gives an A-F grade, a 0-100 score, plain-language explanations (English and Urdu), a rough business-impact estimate and your top actions;
  - the **Expert report** gives severity, CWE/CVE and OWASP mapping, exact file and line or URL, masked evidence, an exploit scenario and fix code.
- **Ask the analyst:** a built-in AI chat that knows your scan. Click **Ask about this** on any finding to get a plain explanation, a fix diff or a pull-request description, with streaming answers, copy buttons and voice input.
- **Re-scan and compare:** mark issues fixed, scan again and watch the score improve.
- **Deeper views:** per-cookie and JWT analysis, a security-headers scorecard, attack chains and an attack replay, a threat model, an OWASP/CWE view and an SBOM.
- **Exports:** PDF (simple and expert), JSON, Markdown, SARIF 2.1.0, CycloneDX 1.5 SBOM, and an embeddable README badge.

## The six reviewers

| Reviewer | What it checks |
|---|---|
| **Surface mapper** | Technology fingerprints, forms, scripts, third-party resources, `robots.txt` and `security.txt`, source maps, version banners, information leaks |
| **Cookie and TLS reviewer** | Certificates and protocols, HSTS, CSP and other headers (A-F scorecard), CORS, mixed content, per-cookie flags and JWT weaknesses |
| **Code reviewer** | Python AST plus multi-language static rules: SQL/command injection, XSS, SSRF, path traversal, unsafe deserialization, weak crypto, client-side DOM XSS and `postMessage` misuse, and AI-app flaws such as prompt injection and model output passed to `eval` |
| **Secrets and dependencies** | Leaked keys and tokens (regex and entropy, always masked), vulnerable packages via OSV.dev with an offline fallback, missing SRI, SBOM generation |
| **Infrastructure and malware** | Dockerfile, Compose, GitHub Actions, Terraform and Kubernetes misconfigurations, OpenAPI risks, SPF/DMARC, YARA-style malware and backdoor patterns |
| **Login and privacy reviewer** | Login, CSRF and password handling, JWT use, PII in logs, cookie consent, mapping to OWASP Top 10, CWE and ASVS |

A **Lead analyst** merges the results, removes duplicates, correlates findings into attack chains, and produces the score and both reports. Deterministic scanners do the detecting; the AI explains, prioritizes and chats.

## How it works

```mermaid
flowchart LR
  User[Browser or CLI] --> Safety[Safety layer<br/>consent, rate limit, SSRF, upload checks]
  Safety --> Orch[Async orchestrator + live events]
  Orch --> R[6 parallel reviewers]
  R --> Lead[Lead analyst<br/>dedupe, chains, score, threat model]
  Lead --> Reports[Simple / Expert / PDF / SARIF / SBOM / badge]
  Lead --> Chat[Ask the analyst<br/>streaming chat]
```

More detail is in [`docs/architecture.md`](docs/architecture.md) and the endpoint list in [`docs/API_ENDPOINTS.md`](docs/API_ENDPOINTS.md).

## Quick start

**Requirements:** Python 3.11 or newer, and an AI provider API key (Google Gemini has a free tier).

```bash
# 1. Create and activate a virtual environment
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Add your AI key
cp .env.example .env        # Windows: copy .env.example .env
# edit .env and set LLM_PROVIDER, LLM_API_KEY and LLM_MODEL

# 4. Run
python run.py
```

Open **http://localhost:8000**. If the key is missing or invalid, the app shows a setup screen and scanning stays disabled until it is fixed.

Try it straight away with the **Try a sample project** and **Try the sample website** buttons. They scan the intentionally insecure targets in [`samples/`](samples/).

## Configuration

Everything is set through environment variables (copy `.env.example` to `.env`). Never commit `.env`.

| Variable | Purpose | Default |
|---|---|---|
| `LLM_PROVIDER` | `gemini`, `openai` (also for OpenAI-compatible services such as Groq) or `anthropic` | **required** |
| `LLM_API_KEY` | Provider key. Stays on the server and is never sent to the browser | **required** |
| `LLM_MODEL` | Main model name | **required** |
| `LLM_MODEL_FAST` | Cheaper model for triage and summaries | optional |
| `LLM_BASE_URL` | Base URL for OpenAI-compatible providers | optional |
| `LLM_FALLBACK_MODEL` | Same-provider fallback model | optional |
| `LLM_FALLBACK_PROVIDER`, `LLM_FALLBACK_API_KEY`, `LLM_FALLBACK_BASE_URL`, `LLM_FALLBACK_MODEL_NAME` | Optional second provider used if the first fails | optional |
| `LLM_MAX_CONCURRENCY` | Simultaneous AI calls | `2` |
| `LLM_SCAN_TOKEN_BUDGET` / `LLM_SESSION_TOKEN_BUDGET` | Token caps per scan and per session | `25000` / `100000` |
| `PORT` | Server port | `8000` |
| `MAX_UPLOAD_MB` / `MAX_UPLOAD_FILES` | Upload limits | `10` / `200` |
| `SCAN_COOLDOWN_SECONDS` | Cooldown per target | `60` |
| `RATE_LIMIT_PER_IP_DAILY` | Daily scans per IP | `50` |
| `SCAN_HISTORY_TTL_HOURS` | How long scan metadata is kept | `24` |
| `AGENT_TIMEOUT_SECONDS` | Timeout per reviewer | `25` |

**Example: Google Gemini (free tier)**

```env
LLM_PROVIDER=gemini
LLM_API_KEY=your_key_from_aistudio
LLM_MODEL=gemini-3.8-flash
```

Use the newest Flash model listed in Google AI Studio if this name has changed.

**Example: Groq (OpenAI-compatible)**

```env
LLM_PROVIDER=openai
LLM_API_KEY=gsk_...
LLM_MODEL=llama-3.3-70b-versatile
LLM_BASE_URL=https://api.groq.com/openai/v1
```

**Token use:** a typical scan uses roughly 900-1,300 AI tokens. Scanners run first, the AI is called at most twice per scan, and per-finding explanations are generated on demand and cached. If a budget or rate limit is hit, you keep all scanner findings and see a clear notice with a Retry button. Measurements are in [`docs/TOKEN_BUDGET.md`](docs/TOKEN_BUDGET.md).

## Using the app

1. Choose **Website**, **GitHub**, **Upload** or **Paste code**.
2. Tick the consent box: *"I own this target or have permission to test it."*
3. Watch the six reviewers work live, then open the results.
4. Read the Simple report, or switch to the Expert report, Cookies, Headers, Attack chains, Threat model and SBOM tabs.
5. Ask the analyst about any finding, apply the fixes, and re-scan.

**Shortcuts:** `/` opens the chat, `N` starts a new scan, `G` then `R` opens Reports.

## CLI and CI

```bash
python -m cyberpowerhouse scan samples/vulnerable_app
python -m cyberpowerhouse scan . --fail-on High
```

The command prints a summary and exits with a non-zero code if it finds issues at or above `--fail-on` (default `High`; choices `Critical`, `High`, `Medium`, `Low`). A ready GitHub Actions example is in [`docs/github-action-ci.yml`](docs/github-action-ci.yml).

## Security design

The tool is built to be safe to run publicly.

| Area | Protection |
|---|---|
| Uploaded code | Never executed. Static analysis only |
| Uploads | Size and file-count limits, extension allowlist, zip-slip, zip-bomb and symlink blocking, temp folders deleted after the scan |
| URLs (SSRF) | `http`/`https` only; DNS is resolved and loopback, private, link-local, CGNAT and cloud-metadata addresses are blocked, including across redirects |
| Websites | Passive checks only unless ownership is proven (meta tag, `/.well-known` file or DNS TXT). No exploit payloads, fuzzing, brute force or port scanning, ever |
| Consent | Every scan requires an explicit permission confirmation, enforced on the server |
| Secrets | API keys live in environment variables only. Leaked keys found in scans are masked everywhere and never tested against external services |
| Storage | No source code is stored. A short-lived SQLite database keeps sanitized metadata and is purged automatically |
| Abuse limits | Per-IP daily cap, per-target cooldown, request size limits |
| Prompt injection | Scanned content is treated as untrusted data and never obeyed; AI output cannot trigger actions |
| Web hardening | CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, strict CORS, output escaping, safe error messages, `HttpOnly` session cookie |

The in-app **Security and ethics** page (`/security`) shows the same information to users.

## Responsible use

Only scan code and websites you own or have written permission to test. The built-in samples are intentionally insecure and contain **fake** credentials. Never deploy them. Business-impact figures are rough educational estimates, not financial advice.

## Testing and accuracy

```bash
pytest -v
```

The suite covers each reviewer, report generation, upload and SSRF protections, the consent gate, session handling and token budgeting.

Results on the built-in samples:

| Target | Findings | Result |
|---|---|---|
| `samples/vulnerable_app` | 33 (13 Critical, 12 High, 7 Medium, 1 Low) | Grade F, 16/100 |
| `samples/vulnerable_site` | 21 | Grade F |

The planted-issue list lives in the test suite, and the sample project covers injection flaws, leaked keys, vulnerable dependencies, weak authentication, bad Docker/Compose/OpenAPI configuration and AI-app flaws.

## Deployment

**Replit:** import the repository, add `LLM_PROVIDER`, `LLM_API_KEY` and `LLM_MODEL` in **Secrets**, then click **Run**. The included `.replit` runs `python run.py`, and the app works without Playwright.

**Docker:**

```bash
docker build -t cyberpowerhouse .
docker run -p 8000:8000 --env-file .env cyberpowerhouse
```

The image runs as a non-root user. A `Procfile` is included for platforms that use one. When serving over HTTPS, set a spending cap with your AI provider and keep the rate limits enabled.

## Project structure

```
app/
  agents/        the six reviewers
  safety/        consent, ownership, rate limit, SSRF, upload checks
  synthesis/     dedupe, attack chains, scoring, threat model, business impact
  guide/         "Ask the analyst" chat
  reports/       simple, expert, PDF, SARIF, SBOM, badge
  main.py, orchestrator.py, llm.py, config.py, db.py, sse.py
static/          frontend (HTML, CSS, vanilla JS)
cli/, cyberpowerhouse/   command-line scanner
samples/         intentionally insecure demo targets
tests/           pytest suite
docs/            architecture, API, token budget, design plan, CI example
run.py           entry point
```

## Limitations

- Static analysis uses AST and pattern rules, not full cross-file taint tracking, so some issues can be missed and some findings may be false positives.
- Website mode on unverified sites is passive by design and will not find issues that need active testing.
- Browser rendering with Playwright is optional. Without it the scanner reads pages with `httpx` and BeautifulSoup, which may miss content built by JavaScript.
- AI explanations depend on your provider's limits and availability.

## Team

- **Project owner:** FTPirateTokken
- **Team leader:** Muhammad Usman
- **Team members:** Muhammad Ali Imran, Abdullah Babar

Built for the **Global AI Hackathon 2026**, organized by BVDAS in collaboration with DevNexus.

## License

Released under the [MIT License](LICENSE).
