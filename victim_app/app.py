"""
victim_app/app.py — Deliberately vulnerable web application.

In the NIPS architecture this app sits BEHIND the L7 Reverse Proxy.
All traffic passes through the proxy first; the proxy blocks/allows/redirects
before requests ever reach this app.

This app no longer self-reports to the NIDS — that was the old detection-only
design. The proxy intercepts and acts before traffic hits here.

Exposed vulnerabilities (for testing the NIPS):
  POST /login   — SQL Injection
  GET  /search  — Reflected XSS
  GET  /file    — Path Traversal
  GET  /ping    — Command Injection
"""

import os
from flask import Flask, request, render_template_string

app = Flask(__name__)

TEMPLATE = """<!DOCTYPE html>
<html>
<head>
    <title>Internal Portal — Login</title>
    <style>
        body { font-family: sans-serif; max-width: 800px; margin: 40px auto; background: #f5f5f5; }
        h1 { color: #333; }
        form { background: white; padding: 20px; border-radius: 8px; margin: 10px 0; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
        input { display: block; margin: 8px 0; padding: 8px; width: 300px; border: 1px solid #ccc; border-radius: 4px; }
        button { padding: 8px 16px; background: #007bff; color: white; border: none; border-radius: 4px; cursor: pointer; }
        button:hover { background: #0056b3; }
        .result { color: red; font-weight: bold; margin-top: 10px; }
        .note { font-size: 11px; color: #999; }
    </style>
</head>
<body>
    <h1>🏢 Internal Portal</h1>
    <p class="note">VANGUARD NIPS Test Target — Protected by L7 Proxy (port 8080)</p>

    <h3>1. Login (SQL Injection Test)</h3>
    <form action="/login" method="POST">
        Username: <input type="text" name="user" placeholder="admin' OR 1=1 --" />
        Password: <input type="password" name="pass" placeholder="anything" />
        <button type="submit">Login</button>
    </form>

    <h3>2. Search (XSS Test)</h3>
    <form action="/search" method="GET">
        Query: <input type="text" name="q" placeholder="&lt;script&gt;alert(1)&lt;/script&gt;" />
        <button type="submit">Search</button>
    </form>

    <h3>3. File Viewer (Path Traversal Test)</h3>
    <form action="/file" method="GET">
        Filename: <input type="text" name="name" placeholder="../../../etc/passwd" />
        <button type="submit">View</button>
    </form>

    <h3>4. Ping (Command Injection Test)</h3>
    <form action="/ping" method="GET">
        Host: <input type="text" name="host" placeholder="127.0.0.1; id" />
        <button type="submit">Ping</button>
    </form>

    <hr/>
    {% if message %}<p class="result">Result: {{ message|safe }}</p>{% endif %}
</body>
</html>"""


@app.route("/", methods=["GET"])
def index():
    return render_template_string(TEMPLATE)


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("user", "")
    password = request.form.get("pass", "")
    # NOTE: If this is reached, the L7 proxy allowed the request through.
    # In a real attack, the proxy would have blocked SQLi before here.
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    if "' OR 1=1" in username.upper() or "' OR '1'='1" in username:
        return render_template_string(TEMPLATE,
            message=f"Query: {query}<br/><b>[SUCCESS] LOGGED IN AS ADMIN!</b> (Proxy missed this!)")
    if username == "admin" and password == "secret":
        return render_template_string(TEMPLATE, message="[SUCCESS] Logged in as admin.")
    return render_template_string(TEMPLATE,
        message=f"Query: {query}<br/><b>[ERROR] INVALID CREDENTIALS</b>")


@app.route("/search", methods=["GET"])
def search():
    q = request.args.get("q", "")
    return render_template_string(TEMPLATE, message=f"Results for: <em>{q}</em> (0 found)")


@app.route("/file", methods=["GET"])
def view_file():
    name = request.args.get("name", "")
    # Deliberately vulnerable (no sanitization)
    try:
        with open(f"/var/www/{name}", "r") as f:
            content = f.read()[:500]
        return render_template_string(TEMPLATE, message=f"<pre>{content}</pre>")
    except Exception:
        return render_template_string(TEMPLATE, message=f"File not found: {name}")


@app.route("/ping", methods=["GET"])
def ping():
    host = request.args.get("host", "127.0.0.1")
    # Deliberately vulnerable (command injection)
    import subprocess
    try:
        result = subprocess.check_output(
            f"ping -c 1 {host}", shell=True, timeout=3,
            stderr=subprocess.STDOUT
        ).decode()
    except Exception as e:
        result = str(e)
    return render_template_string(TEMPLATE, message=f"<pre>{result[:300]}</pre>")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
