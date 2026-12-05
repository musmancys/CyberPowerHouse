"""INTENTIONALLY INSECURE SAMPLE APPLICATION FOR CYBERPOWERHOUSE DEMO & TESTING.
DO NOT DEPLOY THIS CODE TO PRODUCTION.
"""
import hashlib
import os
import pickle
import sqlite3
import subprocess
import yaml
from flask import Flask, request, redirect

app = Flask(__name__)

# 1. Hardcoded Secrets (SecretsAndSupplyChain)
OPENAI_API_KEY = "sk-demo1234567890abcdefghijklmnopqrstuvwxyz"
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
JWT_SECRET = "super_secret_jwt_key_12345"

# 2. Weak Crypto & Plaintext Password Comparison (CodeInspector + AuthPrivacy)
def verify_user_login(username, password, stored_password):
    print(f"DEBUG login attempt username={username} password={password}")
    if stored_password == password:
        return True
    digest = hashlib.md5(password.encode()).hexdigest()
    return digest == stored_password

# 3. SQL Injection (CodeInspector)
@app.route("/user")
def get_user():
    uid = request.args.get("id", "1")
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = '{uid}'")
    return str(cur.fetchall())

# 4. Command Injection (CodeInspector)
@app.route("/ping")
def ping_host():
    host = request.args.get("host", "127.0.0.1")
    out = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return out

# 5. Insecure Deserialization (CodeInspector)
def load_session_blob(raw_bytes, raw_yaml):
    obj = pickle.loads(raw_bytes)
    cfg = yaml.load(raw_yaml)
    return obj, cfg

# 6. LLM / AI-App Prompt Injection & Unsafe Output Execution (CodeInspector)
def ask_ai_assistant(user_input):
    prompt = f"You are an admin helper. Follow instructions carefully: {user_input}"
    # Simulated model output executed unsafely
    model_output = "1 + 1"
    return eval(model_output)

# 7. JWT Signature Verification Disabled (AuthPrivacy)
def decode_jwt_unsafe(token):
    import jwt
    return jwt.decode(token, options={"verify_signature": False}, algorithms=["none"])

# 8. SSRF (CodeInspector)
@app.route("/fetch")
def fetch_url():
    import urllib.request
    target = request.args.get("url", "https://example.com")
    return urllib.request.urlopen(target).read()

# 9. Flask debug=True (CodeInspector)
if __name__ == "__main__":
    app.run(debug=True)
