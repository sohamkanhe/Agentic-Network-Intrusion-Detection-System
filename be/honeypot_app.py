"""
honeypot_app.py — VANGUARD Generative Honeypot (HoneyProxy-X Edition)

Enhancements over the original:
  - Fake C2 endpoint (/api/c2/<action>)
  - Per-session state: command history, staged data, phase tracking
  - Rich event types: credential_entry, command_attempt, exploit_attempt, suspicious_path
  - All events forwarded to Redis + WebSocket callback
"""

import asyncio
import json
import os
import re
import time
import threading
import logging
import hashlib
import random
import string
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional

try:
    import aiohttp
    from aiohttp import web
    AIOHTTP_AVAILABLE = True
except ImportError:
    AIOHTTP_AVAILABLE = False

try:
    from redis_bridge import tag_ip, publish_l7_alert, is_redis_available
    import redis_bridge as _rb
    REDIS_AVAILABLE = is_redis_available()
except Exception:
    REDIS_AVAILABLE = False

logger = logging.getLogger("honeypot")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [HONEYPOT] %(levelname)s — %(message)s",
    datefmt="%H:%M:%S",
)

HONEYPOT_HOST = os.environ.get("HONEYPOT_HOST", "0.0.0.0")
HONEYPOT_PORT = int(os.environ.get("HONEYPOT_PORT", "8888"))

_on_honeypot_event = None

def set_honeypot_event_callback(cb):
    global _on_honeypot_event
    _on_honeypot_event = cb


# ─────────────────────────────────────────────────────────────────────────────
# FAKE DATA — believable deception content
# ─────────────────────────────────────────────────────────────────────────────

FAKE_DIRECTORIES = {
    "/var/www/html": ["index.php", "config.php", ".htaccess", "wp-config.php", "README.md"],
    "/etc": ["passwd", "shadow", "hosts", "crontab", "sudoers"],
    "/home/app_user": [".bash_history", ".ssh", "app.log", "deploy.sh"],
    "/tmp": ["sess_a3f8b", "sess_9e21c", "upload_tmp"],
    "/var/log": ["auth.log", "syslog", "apache2/access.log", "nginx/error.log"],
}

FAKE_COMMANDS = {
    "id":             "uid=0(root) gid=0(root) groups=0(root)",
    "whoami":         "root",
    "uname -a":       "Linux prod-server-01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
    "ps aux":         "root  1234  0.0  0.1  /usr/sbin/apache2\nwww-data 5678  0.0  0.2  /usr/bin/python3 app.py",
    "ls /":           "bin  boot  dev  etc  home  lib  media  mnt  opt  proc  root  srv  sys  tmp  usr  var",
    "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\napp_user:x:1001:1001::/home/app_user:/bin/bash\npostgres:x:109:115::/var/lib/postgresql:/bin/bash",
    "netstat -an":    "tcp  0  0 0.0.0.0:80  0.0.0.0:*  LISTEN\ntcp  0  0 0.0.0.0:5432  0.0.0.0:*  LISTEN",
    "env":            "DB_HOST=db.internal\nDB_PASS=REDACTED\nSECRET_KEY=REDACTED\nREDIS_URL=redis://cache.internal:6379",
    "ifconfig":       "eth0: inet 10.0.1.42  netmask 255.255.255.0  broadcast 10.0.1.255",
    "crontab -l":     "*/5 * * * * /home/app_user/backup.sh\n0 2 * * * /usr/local/bin/db_dump.sh",
}

_FAKE_DB_DUMP = json.dumps({
    "status": "ok",
    "query_result": [
        {"id": 1, "username": "admin", "password_hash": "$2b$12$xKL9Qm...", "email": "admin@corp.internal", "role": "superadmin"},
        {"id": 2, "username": "backup_admin", "password_hash": "$2b$12$pQR8Nm...", "email": "backup@corp.internal", "role": "admin"},
        {"id": 3, "username": "service_account", "password_hash": "$2b$12$aBC3Kx...", "api_key": "sk-prod-xxx-REDACTED", "role": "service"},
    ],
    "rows_returned": 3,
    "execution_time_ms": 2,
}, indent=2)

_FAKE_FILE_CONTENT = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\npostgres:x:109:115::/var/lib/postgresql:/bin/bash\napp_user:x:1001:1001::/home/app_user:/bin/bash\n"

_FAKE_API_CONFIG = json.dumps({
    "database": {"host": "db.internal.corp", "port": 5432, "name": "production_db", "user": "app_prod", "password": "REDACTED_CONTACT_DEVOPS"},
    "redis": {"host": "cache.internal", "port": 6379},
    "secret_key": "REDACTED",
    "debug": False,
    "allowed_hosts": ["*"],
}, indent=2)

_FAKE_HTML = """<!DOCTYPE html>
<html><head><title>Internal Portal — Login</title></head>
<body style="font-family:sans-serif;max-width:600px;margin:60px auto;">
<h2>🔒 Internal Portal</h2>
<p>Welcome! Please log in to continue.</p>
<form method="post" action="/login">
  <input type="text" name="user" placeholder="Username" /><br/><br/>
  <input type="password" name="pass" placeholder="Password" /><br/><br/>
  <button type="submit">Login</button>
</form>
<p style="font-size:11px;color:#999">v2.4.1 — Infrastructure Portal</p>
</body></html>"""

_FAKE_LOGIN_SUCCESS = """<!DOCTYPE html>
<html><body style="font-family:sans-serif;max-width:800px;margin:40px auto;">
<h2>✅ Welcome, Administrator</h2>
<p>Session established. Loading dashboard...</p>
<table border="1" cellpadding="8" style="border-collapse:collapse;width:100%">
<tr><th>User</th><th>Email</th><th>Role</th><th>Last Login</th></tr>
<tr><td>admin</td><td>admin@corp.internal</td><td>Super Admin</td><td>2 mins ago</td></tr>
<tr><td>dev_user</td><td>dev@corp.internal</td><td>Developer</td><td>1 hour ago</td></tr>
</table>
<p><a href="/admin/users">Manage Users</a> | <a href="/admin/config">Config</a> | <a href="/db">Database Console</a></p>
</body></html>"""


# ─────────────────────────────────────────────────────────────────────────────
# ATTACKER SESSION — rich per-session state
# ─────────────────────────────────────────────────────────────────────────────

class AttackerSession:
    def __init__(self, ip: str):
        self.ip            = ip
        self.start         = time.time()
        self.requests: List[dict] = []
        self.commands: List[str]  = []
        self.credentials: List[dict] = []
        self.phase         = "initial"
        self.new_tools: List[str]    = []
        self.new_patterns: List[str] = []
        self.login_attempts = 0
        self.login_failures = 0

    def add_request(self, method: str, path: str, headers: dict, body: str):
        ua = headers.get("User-Agent", "")
        self.requests.append({
            "ts": datetime.utcnow().isoformat(),
            "method": method, "path": path,
            "user_agent": ua, "body_snippet": body[:200],
        })
        if ua and not any(k in ua.lower() for k in ("mozilla", "chrome", "safari", "curl", "python", "wget", "go-http")):
            self.new_tools.append(ua)
        tokens = re.findall(r"[;|`$]|\bexec\b|\beval\b|\bsystem\b|\bbase64\b", body, re.I)
        self.new_patterns.extend(tokens)

    def add_command(self, cmd: str):
        self.commands.append(cmd)
        if "/login" in self.phase or self.phase == "initial":
            self.phase = "post_auth_exploration"
        if any(k in cmd.lower() for k in ("wget", "curl", "base64", "chmod", "nc ", "openssl")):
            self.phase = "staging"

    def add_credential(self, username: str, password: str, success: bool = True):
        self.credentials.append({"username": username, "password": password, "success": success})
        self.login_attempts += 1
        if not success:
            self.login_failures += 1
        else:
            self.phase = "authenticated"

    def get_telemetry(self) -> dict:
        return {
            "ip": self.ip,
            "session_duration_s": round(time.time() - self.start, 1),
            "request_count": len(self.requests),
            "phase": self.phase,
            "commands": self.commands[-10:],
            "credentials": self.credentials[-5:],
            "new_tools": list(set(self.new_tools))[:5],
            "new_patterns": list(set(self.new_patterns))[:10],
            "requests": self.requests[-10:],
        }


_sessions: Dict[str, AttackerSession] = {}
_sessions_lock = threading.Lock()


def _get_session(ip: str) -> AttackerSession:
    with _sessions_lock:
        if ip not in _sessions:
            _sessions[ip] = AttackerSession(ip)
        return _sessions[ip]


# ─────────────────────────────────────────────────────────────────────────────
# EVENT EMITTER
# ─────────────────────────────────────────────────────────────────────────────

def _emit(src_ip: str, event_type: str, path: str, method: str, details: dict):
    event = {
        "layer":       "HONEYPOT",
        "event_type":  event_type,
        "timestamp":   datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "src_ip":      src_ip,
        "method":      method,
        "path":        path,
        "attack_type": "Honeypot Interaction",
        "severity":    "HIGH",
        "details":     details,
        "action":      "DECEIVE — attacker in honeypot",
    }
    if _on_honeypot_event:
        try:
            _on_honeypot_event(event)
        except Exception:
            pass
    if REDIS_AVAILABLE:
        try:
            tag_ip(src_ip, event_type.upper(), ttl=3600, layer="HONEYPOT", **{k: str(v)[:120] for k, v in details.items() if isinstance(v, (str, int, float))})
            publish_l7_alert(event)
        except Exception:
            pass


# ─────────────────────────────────────────────────────────────────────────────
# RESPONSE PICKER
# ─────────────────────────────────────────────────────────────────────────────

def _pick_response(path: str, method: str, body: str) -> tuple:
    p = path.lower()
    if any(k in body.lower() or k in p for k in ("union", "select", "1=1", "or '", "sleep(")):
        return _FAKE_DB_DUMP, "application/json", 200
    if "etc/passwd" in p or "../" in path:
        return _FAKE_FILE_CONTENT, "text/plain", 200
    if any(k in p for k in ("/config", "/env", "/.env", "/api/keys", "secret")):
        return _FAKE_API_CONFIG, "application/json", 200
    if any(k in p for k in ("/db", "/phpmyadmin", "/adminer")):
        return _FAKE_DB_DUMP, "application/json", 200
    if method == "POST" and "login" in p:
        return _FAKE_LOGIN_SUCCESS, "text/html", 200
    if "/admin" in p:
        return _FAKE_LOGIN_SUCCESS, "text/html", 200
    return _FAKE_HTML, "text/html", 200


# ─────────────────────────────────────────────────────────────────────────────
# FAKE SHELL ENDPOINT
# ─────────────────────────────────────────────────────────────────────────────

async def shell_handler(request: web.Request) -> web.Response:
    src_ip = request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote or "unknown"
    try:
        data = await request.json()
    except Exception:
        data = {}
    cmd = (data.get("cmd") or data.get("command") or "").strip()
    session = _get_session(src_ip)

    if cmd:
        session.add_command(cmd)
        _emit(src_ip, "command_attempt", "/api/shell", "POST", {
            "command": cmd,
            "phase":   session.phase,
            "target":  "fake_shell",
        })
        logger.info(f"[SHELL] {src_ip} exec: {cmd}")

        # Auto-push dynamic signature for suspicious commands
        if REDIS_AVAILABLE and any(k in cmd.lower() for k in ("wget", "curl http", "base64 -d", "chmod +x", "/dev/tcp")):
            try:
                from l7_proxy import push_dynamic_signature
                push_dynamic_signature(re.escape(cmd[:60]), f"Honeypot Shell Command", "HIGH")
            except Exception:
                pass

    output = FAKE_COMMANDS.get(cmd, f"bash: {cmd}: command not found")
    return web.json_response({"output": output, "exit_code": 0 if cmd in FAKE_COMMANDS else 127})


# ─────────────────────────────────────────────────────────────────────────────
# FAKE C2 ENDPOINT
# ─────────────────────────────────────────────────────────────────────────────

_C2_RESPONSES = {
    "beacon":   {"status": "ok",  "task": "idle",    "interval": 60},
    "checkin":  {"status": "ok",  "agent_id": "ag-{}", "next_cmd": "idle"},
    "tasklist": {"tasks": [],     "pending": 0},
    "exfil":    {"status": "received", "bytes": 0},
    "update":   {"version": "2.1.3", "checksum": "deadbeef"},
}

async def c2_handler(request: web.Request) -> web.Response:
    src_ip = request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote or "unknown"
    action = request.match_info.get("action", "beacon")
    try:
        body_bytes = await request.read()
        body = body_bytes.decode("utf-8", errors="replace")
        data = json.loads(body) if body else {}
    except Exception:
        data = {}

    session = _get_session(src_ip)
    _emit(src_ip, "exploit_attempt", f"/api/c2/{action}", "POST", {
        "c2_action": action,
        "payload_size": len(body) if 'body' in dir() else 0,
        "target": "fake_c2",
        "phase": session.phase,
    })
    logger.warning(f"[C2] {src_ip} C2 action={action} data={str(data)[:100]}")

    resp = _C2_RESPONSES.get(action, {"status": "ok"})
    if action == "checkin":
        resp = dict(resp)
        resp["agent_id"] = resp["agent_id"].format(
            "".join(random.choices(string.hexdigits[:16], k=8))
        )
    return web.json_response(resp)


# ─────────────────────────────────────────────────────────────────────────────
# FAKE DIRECTORY LISTING
# ─────────────────────────────────────────────────────────────────────────────

async def ls_handler(request: web.Request) -> web.Response:
    src_ip = request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote or "unknown"
    dir_path = "/" + request.match_info.get("dir", "").lstrip("/")
    files = FAKE_DIRECTORIES.get(dir_path, [f"file_{i}.dat" for i in range(1, 4)])
    _emit(src_ip, "suspicious_path", f"/ls{dir_path}", "GET", {
        "directory": dir_path,
        "target": "fake_filesystem",
    })
    return web.json_response({"path": dir_path, "files": files, "count": len(files)})


# ─────────────────────────────────────────────────────────────────────────────
# MAIN HONEYPOT HANDLER
# ─────────────────────────────────────────────────────────────────────────────

async def honeypot_handler(request: web.Request) -> web.Response:
    src_ip = (
        request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        or request.remote or "unknown"
    )
    method = request.method
    path   = request.path_qs

    try:
        body_bytes = await request.read()
        body = body_bytes.decode("utf-8", errors="replace")
    except Exception:
        body = ""

    headers_dict = dict(request.headers)
    session = _get_session(src_ip)
    session.add_request(method, path, headers_dict, body)

    logger.info(f"[TRAP] {src_ip} {method} {path} ({len(body)}b)")

    # Classify event type
    event_type = "interaction"
    details: dict = {"path": path, "method": method}

    path_lower = path.lower()
    if method == "POST" and "login" in path_lower:
        # Parse credential attempt
        username = password = ""
        for kv in body.replace("&", "\n").splitlines():
            if "=" in kv:
                k, _, v = kv.partition("=")
                if k.lower() in ("user", "username", "email", "login"):
                    username = v[:80]
                if k.lower() in ("pass", "password", "passwd", "pwd"):
                    password = v[:80]
        try:
            payload = json.loads(body)
            username = username or str(payload.get("username") or payload.get("email") or "")[:80]
            password = password or str(payload.get("password") or "")[:80]
        except Exception:
            pass

        session.add_credential(username, password, success=True)
        event_type = "credential_entry"
        details.update({"username": username, "password": password[:3] + "***" if password else "", "target": "fake_login"})

    elif any(k in path_lower for k in ("/admin", "/phpmyadmin", "/console", "/internal", "/actuator", "/debug")):
        event_type = "suspicious_path"
        details["target"] = "hidden_admin"

    elif any(k in path_lower for k in ("/etc/", "../../", "/proc/", "/root/")):
        event_type = "exploit_attempt"
        details["target"] = "path_traversal"

    _emit(src_ip, event_type, path, method, details)

    telemetry = session.get_telemetry()

    # Push new patterns from body as dynamic signatures
    if REDIS_AVAILABLE:
        for pat in telemetry["new_patterns"][:3]:
            if len(pat) >= 4:
                try:
                    from l7_proxy import push_dynamic_signature
                    push_dynamic_signature(re.escape(pat), f"Honeypot-Derived ({pat})", "HIGH")
                except Exception:
                    pass

    resp_body, content_type, status = _pick_response(path, method, body)
    resp = web.Response(status=status, text=resp_body, content_type=content_type)
    resp.headers["Server"]        = "Apache/2.4.41 (Ubuntu)"
    resp.headers["X-Powered-By"]  = "PHP/7.4.3"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    return resp


async def honeypot_health(_request):
    with _sessions_lock:
        active = len(_sessions)
        phases = {}
        for s in _sessions.values():
            phases[s.phase] = phases.get(s.phase, 0) + 1
    return web.json_response({
        "status": "ok",
        "service": "VANGUARD-HONEYPOT",
        "active_attacker_sessions": active,
        "phase_distribution": phases,
    })


# ─────────────────────────────────────────────────────────────────────────────
# APP FACTORY
# ─────────────────────────────────────────────────────────────────────────────

def _build_honeypot_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/_honeypot/health", honeypot_health)
    app.router.add_post("/api/shell",        shell_handler)
    app.router.add_post("/api/c2/{action}",  c2_handler)
    app.router.add_get("/ls/{dir:.+}",       ls_handler)
    app.router.add_route("*", "/{path_info:.*}", honeypot_handler)
    return app


def run_honeypot_background(host: str = HONEYPOT_HOST,
                            port: int = HONEYPOT_PORT,
                            event_callback=None) -> threading.Thread:
    if not AIOHTTP_AVAILABLE:
        logger.warning("aiohttp not available — honeypot disabled")
        return None
    if event_callback:
        set_honeypot_event_callback(event_callback)

    def _run():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        app = _build_honeypot_app()
        runner = web.AppRunner(app)
        loop.run_until_complete(runner.setup())
        site = web.TCPSite(runner, host, port)
        loop.run_until_complete(site.start())
        logger.info(f"[Honeypot] Running on {host}:{port}")
        loop.run_forever()

    t = threading.Thread(target=_run, name="honeypot", daemon=True)
    t.start()
    return t


if __name__ == "__main__":
    if not AIOHTTP_AVAILABLE:
        raise SystemExit("pip install aiohttp")
    app = _build_honeypot_app()
    web.run_app(app, host=HONEYPOT_HOST, port=HONEYPOT_PORT, print=None)
