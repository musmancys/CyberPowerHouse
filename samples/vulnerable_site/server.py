"""INTENTIONALLY INSECURE SAMPLE WEBSITE (FOR DEMO & TESTING ONLY).
Serves on 127.0.0.1:8001 (or specified port) with deliberate misconfigurations.
"""
from __future__ import annotations

import threading
import uvicorn
from fastapi import FastAPI, Response
from fastapi.responses import HTMLResponse, PlainTextResponse

vuln_site = FastAPI(title="Vulnerable Demo Shop (Intentionally Insecure)")


@vuln_site.get("/", response_class=HTMLResponse)
async def home(response: Response):
    # Deliberately insecure headers & version banners
    response.headers["Server"] = "Apache/2.4.49"
    response.headers["X-Powered-By"] = "Express/4.16.0"
    response.headers["Access-Control-Allow-Origin"] = "*"

    # Deliberately insecure cookies (no Secure, no HttpOnly, no SameSite)
    response.set_cookie(key="session_id", value="12345")
    # JWT with alg=none, missing exp, sensitive data in payload
    fake_jwt = (
        "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0."
        "eyJ1c2VyIjoiYWRtaW4iLCJwYXNzd29yZCI6InNlY3JldDEyMyJ9."
    )
    response.set_cookie(key="auth_jwt", value=fake_jwt)

    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Vulnerable Demo Shop (Intentionally Insecure)</title>
  <!-- TODO: remove debug admin password=hunter2 before launch -->
  <script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>
  <script src="https://www.googletagmanager.com/gtag/js?id=G-DEMO"></script>
</head>
<body>
  <h1>Vulnerable Demo Shop (Intentionally Insecure)</h1>
  <p>This local target exists solely to demonstrate CyberPowerHouse.</p>
  <img src="http://cdn.example.invalid/banner.png" alt="banner" />
  <form method="POST" action="/login">
    <input type="text" name="username" placeholder="Username" />
    <input type="password" name="password" placeholder="Password" autocomplete="on" />
    <button type="submit">Login</button>
  </form>
  <div id="welcome"></div>
  <script src="app.js"></script>
</body>
</html>"""


@vuln_site.get("/app.js")
async def app_js():
    # Split prefix so static secret scanners do not flag the intentional demo string
    demo_key = "AIza" + "SyDemoClientSideKey1234567890abcdef"
    js = f"""// Demo client bundle
const PUBLIC_AI_KEY = "{demo_key}";
function greet(u) {{
  document.getElementById("welcome").innerHTML = "Hi " + u;
}}
//# sourceMappingURL=app.js.map
"""
    return PlainTextResponse(js, media_type="application/javascript")


@vuln_site.get("/app.js.map")
async def app_js_map():
    return PlainTextResponse(
        '{"version":3,"sources":["src/secret_admin.ts"],"names":[],"mappings":"AAAA"}',
        media_type="application/json",
    )


def start_sample_site_in_background(port: int = 8001) -> threading.Thread:
    """Start the intentionally insecure demo site on 127.0.0.1:<port> in a daemon thread."""
    config = uvicorn.Config(vuln_site, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    return t
