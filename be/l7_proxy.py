"""
l7_proxy.py — VANGUARD Layer 7 Intrusion PREVENTION Proxy (HoneyProxy-X Edition)

A fully-async reverse proxy (aiohttp) with multi-layer detection:

  1. Fast Path: Known regex signatures → instant 403 block
  2. Behavioral Engine: 16-feature adaptive scoring → graduated routing
  3. Session State Machine: streak tracking → honeypot redirect or block
  4. Entropy / Grey Zone: flagged for AI Agent
  5. Agent Verdicts: VERDICT_BLOCK / VERDICT_DECEIVE from Redis

Graduated Response Model:
  score < 40  → normal  → forward to real backend
  score 40-69 → suspicious → forward + monitor
  score 70+   → hostile  → redirect to honeypot
  repeated    → blocked  → 403

Run standalone:
    python l7_proxy.py --listen 0.0.0.0:8080 --backend http://localhost:5000

Or imported by api.py and started in a background thread.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import math
import time
import threading
import logging
import argparse
from collections import defaultdict, deque
from datetime import datetime
from typing import Optional, Dict

# ── Optional deps ─────────────────────────────────────────────────────────────
try:
    import aiohttp
    from aiohttp import web, ClientSession, ClientTimeout
    AIOHTTP_AVAILABLE = True
except ImportError:
    AIOHTTP_AVAILABLE = False

try:
    from redis_bridge import (
        tag_ip, get_ip_tags, publish_l7_alert,
        incr_request_rate, is_redis_available
    )
    import redis_bridge as _rb
    REDIS_AVAILABLE = True
except Exception:
    REDIS_AVAILABLE = False

# ── Behavioral Intelligence Engine (HoneyProxy-X) ─────────────────────────────
try:
    from l7_behavior import behavior_engine, session_tracker, AdaptiveBehaviorEngine
    BEHAVIOR_ENGINE_AVAILABLE = True
except Exception as _be_err:
    BEHAVIOR_ENGINE_AVAILABLE = False
    logger = logging.getLogger("l7_proxy")
    logging.getLogger("l7_proxy").warning(f"Behavior engine unavailable: {_be_err}")

# ── Logging ───────────────────────────────────────────────────────────────────
logger = logging.getLogger("l7_proxy")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [PROXY] %(levelname)s — %(message)s",
    datefmt="%H:%M:%S",
)

# ─────────────────────────────────────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────────────────────────────────────
LISTEN_HOST         = os.environ.get("PROXY_HOST",    "0.0.0.0")
LISTEN_PORT         = int(os.environ.get("PROXY_PORT", "8080"))
BACKEND_URL         = os.environ.get("BACKEND_URL",   "http://localhost:5000")
HONEYPOT_URL        = os.environ.get("HONEYPOT_URL",  "http://localhost:8888")

HTTP_FLOOD_THRESHOLD = int(os.environ.get("HTTP_FLOOD_THRESHOLD", "50"))
SIGNATURE_RELOAD_S   = int(os.environ.get("SIGNATURE_RELOAD_S",   "30"))

# ── Behavioral block cache (reloaded alongside signatures) ────────────────────
# Written by the agent's behavioral_block tool; read here on every request.
_behavioral_blocks = []      # list of {type, pattern, compiled_re, description}
_bblock_lock = threading.Lock()
_last_bblock_reload = 0.0


def _reload_behavioral_blocks():
    """Pull agent-issued behavioral block rules from Redis."""
    global _last_bblock_reload
    if not REDIS_AVAILABLE:
        return
    try:
        raw = _rb._get_client().get("behavioral_blocks")
        if not raw:
            with _bblock_lock:
                _behavioral_blocks.clear()
            return
        rules = json.loads(raw)
        now = time.time()
        compiled = []
        for r in rules:
            # Skip expired rules
            exp = r.get("expires_at")
            if exp and now > exp:
                continue
            try:
                pat = re.compile(r["pattern"], re.I)
                compiled.append({
                    "type":        r.get("type", "user_agent"),
                    "pattern":     r["pattern"],
                    "compiled_re": pat,
                    "description": r.get("description", ""),
                })
            except re.error:
                pass
        with _bblock_lock:
            _behavioral_blocks.clear()
            _behavioral_blocks.extend(compiled)
        _last_bblock_reload = now
    except Exception as e:
        logger.debug(f"Behavioral block reload failed: {e}")


def _check_behavioral_blocks(request_headers: dict, path: str) -> dict:
    """
    Check whether this request matches any agent-issued behavioral block rule.
    Returns the matching rule dict or None.
    Checked on EVERY request — works regardless of source IP.
    """
    global _last_bblock_reload
    if time.time() - _last_bblock_reload >= SIGNATURE_RELOAD_S:
        _reload_behavioral_blocks()

    with _bblock_lock:
        rules = list(_behavioral_blocks)

    for rule in rules:
        rtype = rule["type"]
        pat   = rule["compiled_re"]
        if rtype == "user_agent":
            ua = request_headers.get("User-Agent", "")
            if pat.search(ua):
                return rule
        elif rtype == "path_pattern":
            if pat.search(path):
                return rule
        elif rtype == "header_pattern":
            # Check all header values
            for hval in request_headers.values():
                if pat.search(str(hval)):
                    return rule
    return None


# Shannon entropy threshold: text above this per-char is "suspicious"
ENTROPY_THRESHOLD   = float(os.environ.get("ENTROPY_THRESHOLD", "4.5"))

# Proxy statistics (thread-safe via dict)
_proxy_stats: Dict = {
    "requests_total": 0,
    "requests_blocked": 0,
    "requests_allowed": 0,
    "requests_honeypot": 0,
    "start_time": time.time(),
}
_stats_lock = threading.Lock()

# Per-IP request counters for HTTP flood (in-memory fallback when Redis absent)
_flood_counters: Dict[str, deque] = defaultdict(lambda: deque(maxlen=200))
_flood_lock = threading.Lock()

# Active proxy event callback (set by api.py to bridge to WebSocket)
_on_proxy_event = None  # callable(event_dict)


def set_proxy_event_callback(cb):
    """Called by api.py to pipe proxy events to the WebSocket manager."""
    global _on_proxy_event
    _on_proxy_event = cb


def get_proxy_stats() -> dict:
    with _stats_lock:
        return dict(_proxy_stats)


# ─────────────────────────────────────────────────────────────────────────────
# BUILT-IN SIGNATURES (Fast Path)
# ─────────────────────────────────────────────────────────────────────────────
_BUILTIN_SIGNATURES = [
    (
        "SQL Injection", "CRITICAL",
        [
            re.compile(r"(%27|')\s*(or|and|OR|AND)\s*(%27|'|\d)", re.I),
            re.compile(r"(%27|')\s*(or|and)\s*(%27|')\s*=", re.I),
            re.compile(r"(union(%20|\s)+select|UNION(%20|\s)+SELECT)", re.I),
            re.compile(r"(drop(%20|\s)+table|DROP(%20|\s)+TABLE)", re.I),
            re.compile(r"(--\s*$|;--)", re.I),
            re.compile(r"(1\s*=\s*1|'1'\s*=\s*'1'|%271%27%3D%271)", re.I),
            re.compile(r"(sleep\s*\(\s*\d+\s*\)|benchmark\s*\()", re.I),
            re.compile(r"(xp_cmdshell|information_schema)", re.I),
        ]
    ),
    (
        "XSS", "HIGH",
        [
            re.compile(r"<\s*script[\s>]", re.I),
            re.compile(r"javascript\s*:", re.I),
            re.compile(r"on\w+\s*=\s*['\"\s]?\s*(alert|eval|document)", re.I),
            re.compile(r"<\s*img[^>]+src\s*=\s*['\"]?\s*x", re.I),
            re.compile(r"<\s*iframe[\s>]", re.I),
            re.compile(r"alert\s*\(", re.I),
        ]
    ),
    (
        "Path Traversal", "HIGH",
        [
            re.compile(r"\.\.[\/\\]", re.I),
            re.compile(r"(%2e%2e|%252e%252e)[%2f%5c\/\\]", re.I),
            re.compile(r"(etc/passwd|etc/shadow|windows/win\.ini)", re.I),
        ]
    ),
    (
        "Command Injection", "CRITICAL",
        [
            re.compile(r"(;|%3B)(\s|%20|\+)*(ls|cat|whoami|id|uname|pwd|wget|curl)\b", re.I),
            re.compile(r"(\||%7C)(\s|%20|\+)*(cat|ls|id|whoami)", re.I),
            re.compile(r"&&(\s|%20|\+)*(rm|wget|curl|bash|sh)\b", re.I),
            re.compile(r"`[^`]+`", re.I),
            re.compile(r"\$\([^)]+\)", re.I),
        ]
    ),
    (
        "SSRF", "HIGH",
        [
            re.compile(r"(localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254\.\d+\.\d+)", re.I),
            re.compile(r"(http|https|ftp)://\s*(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)", re.I),
            re.compile(r"file://", re.I),
        ]
    ),
    (
        "XXE Injection", "HIGH",
        [
            re.compile(r"<!ENTITY", re.I),
            re.compile(r"SYSTEM\s+['\"]", re.I),
            re.compile(r"<!DOCTYPE[^>]+\[", re.I),
        ]
    ),
    (
        "LDAP Injection", "MEDIUM",
        [
            re.compile(r"\*\)\s*\(", re.I),
            re.compile(r"\(\|\s*\(", re.I),
            re.compile(r"\(&\s*\(", re.I),
        ]
    ),
]

# ─────────────────────────────────────────────────────────────────────────────
# DYNAMIC SIGNATURE STORE
# Updated from Redis by the agent + reloaded periodically
# ─────────────────────────────────────────────────────────────────────────────
_dynamic_signatures = []      # list of (attack_type, severity, [compiled_re])
_dynamic_sig_lock = threading.Lock()
_last_sig_reload = 0.0


def _reload_dynamic_signatures():
    """Pull dynamic signatures from Redis and compile them."""
    global _last_sig_reload
    if not REDIS_AVAILABLE:
        return
    try:
        raw = _rb._get_client().get("dynamic_signatures")
        if not raw:
            return
        entries = json.loads(raw)
        compiled = []
        for entry in entries:
            try:
                pat = re.compile(entry["pattern"], re.I)
                compiled.append((
                    entry.get("attack_type", "Custom Signature"),
                    entry.get("severity", "HIGH"),
                    [pat]
                ))
            except re.error:
                pass
        with _dynamic_sig_lock:
            _dynamic_signatures.clear()
            _dynamic_signatures.extend(compiled)
        _last_sig_reload = time.time()
        logger.info(f"Loaded {len(compiled)} dynamic signatures from Redis")
    except Exception as e:
        logger.warning(f"Dynamic signature reload failed: {e}")


def push_dynamic_signature(pattern: str, attack_type: str, severity: str = "HIGH") -> bool:
    """
    Called by the agent tool to add a new detection pattern in real-time.
    Persists to Redis and immediately reloads.
    """
    if not REDIS_AVAILABLE:
        return False
    try:
        client = _rb._get_client()
        raw = client.get("dynamic_signatures") or "[]"
        entries = json.loads(raw)
        # De-duplicate
        if not any(e["pattern"] == pattern for e in entries):
            entries.append({
                "pattern": pattern,
                "attack_type": attack_type,
                "severity": severity,
                "added_at": datetime.utcnow().isoformat(),
            })
            client.set("dynamic_signatures", json.dumps(entries))
        _reload_dynamic_signatures()
        return True
    except Exception as e:
        logger.error(f"push_dynamic_signature failed: {e}")
        return False


def _maybe_reload_signatures():
    global _last_sig_reload
    if time.time() - _last_sig_reload >= SIGNATURE_RELOAD_S:
        _reload_dynamic_signatures()


# ─────────────────────────────────────────────────────────────────────────────
# DETECTION ENGINE (pure, synchronous — called in proxy handler)
# ─────────────────────────────────────────────────────────────────────────────

def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = defaultdict(int)
    for ch in text:
        freq[ch] += 1
    length = len(text)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def detect_all(text: str) -> list[tuple[str, str, str]]:
    """
    Run all built-in + dynamic signatures against text.
    Returns list of (attack_type, severity, snippet).
    """
    _maybe_reload_signatures()
    findings = []

    all_sigs = _BUILTIN_SIGNATURES[:]
    with _dynamic_sig_lock:
        all_sigs.extend(_dynamic_signatures)

    for attack_type, severity, patterns in all_sigs:
        for pat in patterns:
            m = pat.search(text)
            if m:
                snippet = text[max(0, m.start() - 10): m.end() + 20]
                findings.append((attack_type, severity, snippet))
                break
    return findings


def check_entropy(text: str) -> Optional[tuple[str, str, str]]:
    """
    Grey-zone check: returns a tuple if text entropy is suspiciously high.
    High entropy often signals obfuscated/encoded payloads.
    """
    e = _shannon_entropy(text)
    if e >= ENTROPY_THRESHOLD and len(text) > 20:
        return ("High Entropy Payload (Obfuscated)", "MEDIUM",
                f"entropy={e:.2f} text_sample={text[:40]}")
    return None


def check_http_flood(src_ip: str) -> bool:
    """Returns True if this IP is flooding HTTP requests."""
    # Redis-backed (preferred)
    if REDIS_AVAILABLE:
        count = incr_request_rate(src_ip, window_s=10)
        return count >= HTTP_FLOOD_THRESHOLD
    # In-memory fallback
    now = time.time()
    with _flood_lock:
        q = _flood_counters[src_ip]
        q.append(now)
        # Purge entries outside 10-second window
        while q and now - q[0] > 10:
            q.popleft()
        return len(q) >= HTTP_FLOOD_THRESHOLD


def get_ip_verdict(src_ip: str) -> Optional[str]:
    """
    Check Redis for a verdict token set by the AI agent for this IP.
    Returns 'VERDICT_BLOCK', 'VERDICT_DECEIVE', 'HONEYPOT_REDIRECT', or None.
    """
    if not REDIS_AVAILABLE:
        return None
    try:
        events = get_ip_tags(src_ip)
        for ev in reversed(events):
            etype = ev.get("event_type", "")
            if etype in ("VERDICT_BLOCK", "BLOCKED_BY_AGENT"):
                return "VERDICT_BLOCK"
            if etype in ("VERDICT_DECEIVE", "HONEYPOT_REDIRECT"):
                return "VERDICT_DECEIVE"
    except Exception:
        pass
    return None


# ─────────────────────────────────────────────────────────────────────────────
# PROXY EVENT EMITTER
# ─────────────────────────────────────────────────────────────────────────────

def _emit_event(event_type: str, src_ip: str, method: str, path: str,
                attack_type: str = "", severity: str = "", payload: str = "",
                action: str = "", status_code: int = 0,
                behavior_score: float = 0.0, behavior_signals: list = None):
    """Broadcast a proxy event to the WebSocket manager and Redis."""
    event = {
        "layer": "L7_PROXY",
        "event_type": event_type,
        "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],
        "src_ip": src_ip,
        "method": method,
        "path": path,
        "attack_type": attack_type,
        "severity": severity,
        "payload": payload[:200] if payload else "",
        "action": action,
        "status_code": status_code,
        "behavior_score": round(behavior_score, 2),
        "behavior_signals": (behavior_signals or [])[:4],
    }

    if _on_proxy_event:
        try:
            _on_proxy_event(event)
        except Exception:
            pass

    if REDIS_AVAILABLE and attack_type:
        try:
            tag_ip(src_ip, attack_type, ttl=300,
                   layer="L7_PROXY", path=path, severity=severity, action=action)
            publish_l7_alert(event)
        except Exception:
            pass


# ─────────────────────────────────────────────────────────────────────────────
# AIOHTTP PROXY HANDLER
# ─────────────────────────────────────────────────────────────────────────────

class ReverseProxy:
    def __init__(self, backend_url: str, honeypot_url: str):
        self.backend_url  = backend_url.rstrip("/")
        self.honeypot_url = honeypot_url.rstrip("/")
        self._session: Optional[ClientSession] = None

    async def _get_session(self) -> ClientSession:
        if self._session is None or self._session.closed:
            timeout = ClientTimeout(total=30)
            self._session = ClientSession(timeout=timeout)
        return self._session

    async def handle(self, request: web.Request) -> web.Response:
        # ── Extract real client IP ────────────────────────────────────────
        src_ip = (
            request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            or request.remote
            or "unknown"
        )
        method = request.method
        path   = request.path_qs

        with _stats_lock:
            _proxy_stats["requests_total"] += 1

        # ── Read body ─────────────────────────────────────────────────────
        try:
            body_bytes = await request.read()
            body = body_bytes.decode("utf-8", errors="replace")
        except Exception:
            body = ""

        full_text = f"{path} {body}".strip()

        # ── Build session key ─────────────────────────────────────────────
        import hashlib
        visitor_id  = (request.cookies.get("HP_VISITOR_ID") or
                       request.headers.get("X-Visitor-Id") or src_ip)
        session_key = hashlib.sha256(f"{src_ip}:{visitor_id}".encode()).hexdigest()[:16]

        # ── 1. Check for prior agent verdict on this IP ───────────────────
        verdict = get_ip_verdict(src_ip)
        if verdict == "VERDICT_BLOCK":
            with _stats_lock:
                _proxy_stats["requests_blocked"] += 1
            _emit_event("BLOCKED", src_ip, method, path,
                        attack_type="Agent Verdict Block",
                        severity="CRITICAL",
                        action="DROP — prior agent verdict",
                        status_code=403)
            return web.Response(
                status=403,
                text='{"error":"Forbidden — IP blocked by security policy"}',
                content_type="application/json",
            )

        if verdict == "VERDICT_DECEIVE":
            return await self._forward(
                request, src_ip, method, path, body_bytes,
                target=self.honeypot_url, is_honeypot=True,
                session_key=session_key,
            )

        # ── 2. HTTP Flood check ───────────────────────────────────────────
        if check_http_flood(src_ip):
            with _stats_lock:
                _proxy_stats["requests_blocked"] += 1
            _emit_event("BLOCKED", src_ip, method, path,
                        attack_type="HTTP Flood",
                        severity="CRITICAL",
                        payload=f"≥{HTTP_FLOOD_THRESHOLD} req/10s",
                        action="DROP",
                        status_code=429)
            return web.Response(
                status=429,
                text='{"error":"Too Many Requests"}',
                content_type="application/json",
                headers={"Retry-After": "10"},
            )

        # ── 2.5. Behavioral block check (IP-agnostic) ─────────────────────
        bblock = _check_behavioral_blocks(dict(request.headers), path)
        if bblock:
            with _stats_lock:
                _proxy_stats["requests_blocked"] += 1
            _emit_event("BLOCKED", src_ip, method, path,
                        attack_type=f"Behavioral Block — {bblock['type']}",
                        severity="HIGH",
                        payload=f"pattern={bblock['pattern'][:60]} ({bblock['description']})",
                        action="DROP — behavioral fingerprint match",
                        status_code=403)
            return web.Response(
                status=403,
                text=json.dumps({
                    "error": "Forbidden — Request fingerprint blocked",
                    "reason": bblock.get("description", "Behavioral policy violation"),
                }),
                content_type="application/json",
            )

        # ── 3. Fast-path signature matching ──────────────────────────────
        findings = detect_all(full_text)
        if findings:
            attack_type, severity, snippet = findings[0]
            with _stats_lock:
                _proxy_stats["requests_blocked"] += 1
            _emit_event("BLOCKED", src_ip, method, path,
                        attack_type=attack_type,
                        severity=severity,
                        payload=snippet,
                        action="DROP — signature match",
                        status_code=403)
            logger.warning(f"[BLOCK] {src_ip} {method} {path} — {attack_type} ({severity})")
            return web.Response(
                status=403,
                text=json.dumps({
                    "error": "Forbidden — Attack detected",
                    "attack_type": attack_type,
                    "severity": severity,
                }),
                content_type="application/json",
            )

        # ── 4. Adaptive Behavioral Engine ─────────────────────────────────
        behavior_score    = 0.0
        behavior_decision = "normal"
        behavior_signals  = []

        if BEHAVIOR_ENGINE_AVAILABLE:
            try:
                entropy_val = _shannon_entropy(full_text[:4096])
                ua          = request.headers.get("User-Agent", "")
                has_cookie  = bool(request.headers.get("Cookie"))
                host        = request.headers.get("Host", "")

                # Header anomaly heuristic
                hdr_score = 0.0
                if not ua:               hdr_score += 0.25
                if not request.headers.get("Accept"): hdr_score += 0.15
                if len(request.headers) <= 3: hdr_score += 0.2
                if "python-requests" in ua.lower(): hdr_score += 0.1

                reputation = session_tracker.get_reputation(src_ip)

                request_meta = {
                    "method":          method,
                    "path":            request.path,
                    "payload_size":    len(body),
                    "payload_entropy": entropy_val,
                    "header_anomaly":  min(hdr_score, 1.0),
                    "user_agent":      ua,
                    "has_cookie":      has_cookie,
                    "host":            host,
                }

                analysis = behavior_engine.ingest_request(
                    session_key, src_ip, request_meta, reputation
                )
                behavior_score    = analysis["score"]
                behavior_decision = analysis["decision"]
                behavior_signals  = analysis.get("top_signals", [])

                # Update session state machine
                decision, destination = session_tracker.update_and_route(
                    session_key, src_ip, behavior_score, behavior_decision
                )

                if destination == "blocked":
                    with _stats_lock:
                        _proxy_stats["requests_blocked"] += 1
                    _emit_event(
                        "BLOCKED", src_ip, method, path,
                        attack_type="Repeated Hostile Actor",
                        severity="CRITICAL",
                        payload=f"score={behavior_score:.1f} streak={session_tracker.get_or_create(session_key, src_ip).hostile_streak}",
                        action="DROP — session quarantine",
                        status_code=403,
                        behavior_score=behavior_score,
                        behavior_signals=behavior_signals,
                    )
                    return web.Response(
                        status=403,
                        text=json.dumps({
                            "error": "Access restricted — repeated hostile behavior detected."
                        }),
                        content_type="application/json",
                    )

                if destination == "honeypot":
                    with _stats_lock:
                        _proxy_stats["requests_honeypot"] += 1
                    _emit_event(
                        "HONEYPOTTED", src_ip, method, path,
                        attack_type="Behavioral Honeypot Redirect",
                        severity="HIGH",
                        payload=f"score={behavior_score:.1f} signals={[s['key'] for s in behavior_signals[:3]]}",
                        action="REDIRECT → honeypot (behavioral)",
                        status_code=200,
                        behavior_score=behavior_score,
                        behavior_signals=behavior_signals,
                    )
                    logger.info(f"[HONEYPOT-BEHAVIORAL] {src_ip} score={behavior_score:.1f} → honeypot")
                    return await self._forward(
                        request, src_ip, method, path, body_bytes,
                        target=self.honeypot_url, is_honeypot=True,
                        session_key=session_key,
                    )

                # Emit behavioral monitoring events for suspicious sessions
                if behavior_decision == "suspicious":
                    _emit_event(
                        "DETECTED", src_ip, method, path,
                        attack_type="Behavioral Anomaly",
                        severity="MEDIUM",
                        payload=f"score={behavior_score:.1f}",
                        action="MONITOR — enhanced surveillance",
                        behavior_score=behavior_score,
                        behavior_signals=behavior_signals,
                    )
                elif behavior_decision == "hostile":
                    _emit_event(
                        "DETECTED", src_ip, method, path,
                        attack_type="Hostile Behavior (pre-redirect)",
                        severity="HIGH",
                        payload=f"score={behavior_score:.1f} streak={session_tracker.get_or_create(session_key, src_ip).hostile_streak}",
                        action="OBSERVE — collecting evidence for redirect",
                        behavior_score=behavior_score,
                        behavior_signals=behavior_signals,
                    )

            except Exception as _be:
                logger.debug(f"Behavior engine error: {_be}")

        # ── 5. Grey-zone entropy check ────────────────────────────────────
        entropy_hit = check_entropy(full_text)
        if entropy_hit:
            etype, esev, esnip = entropy_hit
            _emit_event("DETECTED", src_ip, method, path,
                        attack_type=etype,
                        severity=esev,
                        payload=esnip,
                        action="FLAGGED — agent evaluating")

        # ── 6. Forward clean request to real backend ──────────────────────
        with _stats_lock:
            _proxy_stats["requests_allowed"] += 1
        _emit_event("ALLOWED", src_ip, method, path,
                    action="FORWARD → backend",
                    status_code=200,
                    behavior_score=behavior_score)
        return await self._forward(
            request, src_ip, method, path, body_bytes,
            target=self.backend_url, is_honeypot=False,
            session_key=session_key,
        )

    async def _forward(
        self,
        request: web.Request,
        src_ip: str,
        method: str,
        path: str,
        body: bytes,
        target: str,
        is_honeypot: bool = False,
        session_key: str = "",
    ) -> web.Response:
        """Forward the original request to `target` and stream the response back."""
        session = await self._get_session()

        # Re-build forwarding headers (strip hop-by-hop)
        fwd_headers = {
            k: v for k, v in request.headers.items()
            if k.lower() not in (
                "host", "content-length", "transfer-encoding",
                "connection", "keep-alive", "proxy-authenticate",
                "proxy-authorization", "te", "trailers", "upgrade",
            )
        }
        fwd_headers["X-Forwarded-For"] = src_ip
        fwd_headers["X-Forwarded-By"]  = "VANGUARD-NIPS"

        target_url = f"{target}{request.path}"
        if request.query_string:
            target_url += f"?{request.query_string}"

        try:
            async with session.request(
                method,
                target_url,
                headers=fwd_headers,
                data=body or None,
                allow_redirects=False,
                ssl=False,
            ) as resp:
                resp_body  = await resp.read()
                resp_hdrs  = {
                    k: v for k, v in resp.headers.items()
                    if k.lower() not in (
                        "transfer-encoding", "connection",
                        "keep-alive", "content-encoding",
                    )
                }
                if is_honeypot:
                    with _stats_lock:
                        _proxy_stats["requests_honeypot"] += 1
                    _emit_event("HONEYPOTTED", src_ip, method, path,
                                attack_type="Agent Verdict Deceive",
                                severity="HIGH",
                                action="FORWARD → honeypot",
                                status_code=resp.status)
                    logger.info(f"[HONEYPOT] {src_ip} → honeypot ({resp.status})")

                return web.Response(
                    status=resp.status,
                    body=resp_body,
                    headers=resp_hdrs,
                )
        except Exception as exc:
            logger.error(f"Proxy forward error → {target}: {exc}")
            return web.Response(
                status=502,
                text='{"error":"Bad Gateway — backend unreachable"}',
                content_type="application/json",
            )


# ─────────────────────────────────────────────────────────────────────────────
# AIOHTTP APPLICATION
# ─────────────────────────────────────────────────────────────────────────────
_proxy_instance: Optional[ReverseProxy] = None
_proxy_app: Optional[web.Application] = None


def _build_app(backend_url: str, honeypot_url: str) -> web.Application:
    global _proxy_instance
    _proxy_instance = ReverseProxy(backend_url, honeypot_url)

    app = web.Application()

    # Health endpoint
    async def health(_req):
        return web.json_response({
            "status": "ok",
            "proxy": "VANGUARD-NIPS L7",
            "backend": backend_url,
            "honeypot": honeypot_url,
            **get_proxy_stats(),
        })

    # Stats endpoint (called by api.py)
    async def stats(_req):
        return web.json_response(get_proxy_stats())

    async def session_stats(_req):
        if BEHAVIOR_ENGINE_AVAILABLE:
            return web.json_response({
                "sessions": session_tracker.summary(),
                **get_proxy_stats(),
            })
        return web.json_response(get_proxy_stats())

    app.router.add_get("/_proxy/health", health)
    app.router.add_get("/_proxy/stats",  stats)
    app.router.add_get("/_proxy/sessions", session_stats)
    app.router.add_route("*", "/{path_info:.*}", _proxy_instance.handle)

    return app


# ─────────────────────────────────────────────────────────────────────────────
# STANDALONE ENTRY POINT  (run directly: python l7_proxy.py)
# ─────────────────────────────────────────────────────────────────────────────
def run_proxy(host: str = LISTEN_HOST, port: int = LISTEN_PORT,
              backend: str = BACKEND_URL, honeypot: str = HONEYPOT_URL):
    """Start the proxy in the current event loop (blocking)."""
    if not AIOHTTP_AVAILABLE:
        raise RuntimeError("aiohttp is required: pip install aiohttp")

    app = _build_app(backend, honeypot)
    logger.info(f"VANGUARD NIPS L7 Proxy listening on {host}:{port}")
    logger.info(f"  Backend  → {backend}")
    logger.info(f"  Honeypot → {honeypot}")
    web.run_app(app, host=host, port=port, print=None)


def run_proxy_background(host: str = LISTEN_HOST, port: int = LISTEN_PORT,
                         backend: str = BACKEND_URL, honeypot: str = HONEYPOT_URL,
                         event_callback=None) -> threading.Thread:
    """
    Launch the proxy in a background thread.
    Called by api.py on startup.
    """
    if event_callback:
        set_proxy_event_callback(event_callback)

    # Initial signature load
    _reload_dynamic_signatures()

    def _run():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        app = _build_app(backend, honeypot)
        runner = web.AppRunner(app)
        loop.run_until_complete(runner.setup())
        site = web.TCPSite(runner, host, port)
        loop.run_until_complete(site.start())
        logger.info(f"[Proxy] Started on {host}:{port} → {backend}")
        loop.run_forever()

    t = threading.Thread(target=_run, name="l7-proxy", daemon=True)
    t.start()
    return t


# ─────────────────────────────────────────────────────────────────────────────
# LEGACY COMPATIBILITY — used by api.py /ingest/http endpoint (detection only)
# ─────────────────────────────────────────────────────────────────────────────
class L7Inspector:
    """Stateless wrapper kept for backward compatibility with api.py."""

    @staticmethod
    def detect_attacks(text: str) -> Optional[str]:
        results = detect_all(text)
        return results[0][0] if results else None

    @staticmethod
    def detect_all(text: str) -> list:
        return detect_all(text)


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="VANGUARD NIPS L7 Proxy")
    parser.add_argument("--listen",   default=f"{LISTEN_HOST}:{LISTEN_PORT}",
                        help="host:port to listen on (default 0.0.0.0:8080)")
    parser.add_argument("--backend",  default=BACKEND_URL,
                        help="Backend URL (default http://localhost:5000)")
    parser.add_argument("--honeypot", default=HONEYPOT_URL,
                        help="Honeypot URL (default http://localhost:8888)")
    args = parser.parse_args()

    host, port = args.listen.rsplit(":", 1)
    run_proxy(host=host, port=int(port), backend=args.backend, honeypot=args.honeypot)
