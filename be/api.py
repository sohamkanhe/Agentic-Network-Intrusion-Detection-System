import asyncio
import threading
import time
import json
import os
import requests
from datetime import datetime
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, BackgroundTasks, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel
from typing import List, Optional

# ── Load .env first so GROQ_API_KEY is available to all imports ───────────────
try:
    from dotenv import load_dotenv
    _env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    load_dotenv(dotenv_path=_env_path, override=False)
except ImportError:
    pass

from simple_nids import DetectionEngine, Capture

INCIDENTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "incidents")
os.makedirs(INCIDENTS_DIR, exist_ok=True)

# ── NIPS Configuration ────────────────────────────────────────────────────────
PROXY_PORT   = int(os.environ.get("PROXY_PORT",   "8080"))
BACKEND_URL  = os.environ.get("BACKEND_URL",  "http://localhost:5000")
HONEYPOT_URL = os.environ.get("HONEYPOT_URL", "http://localhost:8888")
HONEYPOT_PORT = int(os.environ.get("HONEYPOT_PORT", "8888"))

app = FastAPI(title="VANGUARD NIPS API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─────────────────────────────────────────────────────────────────────────────
# WEBSOCKET CONNECTION MANAGER
# ─────────────────────────────────────────────────────────────────────────────
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []
        # Set on FastAPI startup (event loop is not available at import time).
        self.loop = None

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast_async(self, message: dict):
        # Send concurrently so one slow/dead client doesn't block pings/others.
        conns = list(self.active_connections)

        async def _send_one(conn: WebSocket):
            try:
                await asyncio.wait_for(conn.send_json(message), timeout=2.5)
                return True
            except Exception:
                return False

        if not conns:
            return

        results = await asyncio.gather(*(_send_one(c) for c in conns), return_exceptions=True)
        for conn, ok in zip(conns, results):
            if ok is not True:
                self.disconnect(conn)

    def broadcast_sync(self, message: dict):
        if self.active_connections and self.loop:
            try:
                asyncio.run_coroutine_threadsafe(self.broadcast_async(message), self.loop)
            except Exception:
                pass


manager = ConnectionManager()

# ── Geo-IP cache ──────────────────────────────────────────────────────────────
ip_geo_cache = {}


def get_ip_geo(ip: str):
    if ip in ip_geo_cache:
        return ip_geo_cache[ip]
    try:
        if ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("127.") or ip.startswith("172."):
            return {"lat": 0, "lon": 0}
        resp = requests.get(f"http://ip-api.com/json/{ip}?fields=lat,lon", timeout=2)
        if resp.status_code == 200:
            data = resp.json()
            coords = {"lat": data.get("lat", 0), "lon": data.get("lon", 0)}
            ip_geo_cache[ip] = coords
            return coords
    except Exception:
        pass
    return {"lat": 0, "lon": 0}


# ─────────────────────────────────────────────────────────────────────────────
# LAYER 4 — NIDS + AI Threat Aggregator
#
# Design principle: The AI agent is NEVER invoked per-packet.
# The L4 engine fires low-level alerts at packet speed. Passing each one to
# the LLM would be expensive, rate-limited, and pointless.
#
# Aggregation strategy:
#   1. Every L4 alert for a source IP goes into a timestamped per-IP bucket.
#   2. An ADAPTIVE one-shot timer is started on the FIRST alert:
#        CRITICAL severity → 15 s  (fast response to severe floods)
#        HIGH severity     → 30 s  (brute-force, scans)
#        MEDIUM/LOW        → 60 s  (slow probes, background noise)
#   3. When the timer fires the aggregator builds a RICH flow-profile:
#        - per-attack-type counts and rate (alerts/sec)
#        - severity distribution with percentage breakdown
#        - targeted port set and service guess
#        - attack timeline (did intensity grow, plateau, or drop?)
#        - peak burst window (highest 10-second slice)
#        - escalation flag (is the attacker switching vectors mid-session?)
#   4. The agent is called ONCE with that consolidated context.
#   5. Raw individual alerts are still broadcast to WebSocket immediately
#      (live UI feed is unaffected — zero latency added).
#   6. A semaphore caps concurrent agent threads so a burst of distinct IPs
#      cannot overwhelm the LLM API.
# ─────────────────────────────────────────────────────────────────────────────

L4_AGENT_COOLDOWN_S = int(os.environ.get("L4_AGENT_COOLDOWN_S",  "60"))
L4_CRITICAL_TIMER_S = int(os.environ.get("L4_CRITICAL_TIMER_S",  "15"))
L4_HIGH_TIMER_S     = int(os.environ.get("L4_HIGH_TIMER_S",      "30"))
L4_MAX_AGENT_THREADS= int(os.environ.get("L4_MAX_AGENT_THREADS", "4"))

# Semaphore to cap concurrent L4 → agent invocations
_l4_agent_sem = threading.BoundedSemaphore(L4_MAX_AGENT_THREADS)

# ── L7 agent rate limiting ────────────────────────────────────────────────────
# Separate semaphore + per-IP cooldown for L7 proxy events so that a burst of
# blocked HTTP requests (e.g. during a scan) doesn't hammer the Gemini quota.
L7_MAX_AGENT_THREADS = int(os.environ.get("L7_MAX_AGENT_THREADS", "2"))
L7_AGENT_COOLDOWN_S  = int(os.environ.get("L7_AGENT_COOLDOWN_S",  "30"))
_l7_agent_sem       = threading.BoundedSemaphore(L7_MAX_AGENT_THREADS)
_l7_last_call: dict = {}   # { src_ip: last_call_timestamp }
_l7_call_lock       = threading.Lock()

# Bucket schema:
#   alerts          : list of {attack_type, severity, dst_port, timestamp (float epoch)}
#   first_seen      : float epoch of first alert in this window
#   last_agent_call : float epoch of last agent dispatch
#   timer           : threading.Timer | None
#   worst_sev       : str  (CRITICAL > HIGH > MEDIUM > LOW) — updated on each alert
_l4_buckets: dict = {}
_l4_bucket_lock = threading.Lock()

_SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _adaptive_timer_delay(worst_sev: str) -> int:
    """Return how many seconds to wait before aggregating, based on severity."""
    rank = _SEV_RANK.get(worst_sev, 1)
    if rank >= 4:
        return L4_CRITICAL_TIMER_S   # 15 s — act fast on critical floods
    if rank >= 3:
        return L4_HIGH_TIMER_S       # 30 s — scans, brute-force
    return L4_AGENT_COOLDOWN_S       # 60 s — slow probes

# ─────────────────────────────────────────────────────────────────────────────
# CROSS-IP CORRELATION ENGINE
#
# Tracks which attack TYPES are active across ALL source IPs in a short window.
# When ≥ DISTRIBUTED_IP_THRESHOLD distinct IPs fire the same attack type,
# the system recognises a DISTRIBUTED attack and fires ONE consolidated
# "swarm" event to the agent — with is_distributed=True — instead of N
# per-IP events. The agent then applies subnet/behavioral/rate-limit tools.
# ─────────────────────────────────────────────────────────────────────────────

DISTRIBUTED_IP_THRESHOLD = int(os.environ.get("DISTRIBUTED_IP_THRESHOLD", "3"))
DISTRIBUTED_WINDOW_S     = int(os.environ.get("DISTRIBUTED_WINDOW_S",     "30"))

_distributed_tracker: dict = {}   # { attack_type: { ip: first_seen_ts } }
_dist_lock = threading.Lock()
_dist_agent_cooldown: dict = {}   # { attack_type: last_dispatch_ts }


def _record_for_distributed(src_ip: str, attack_type: str):
    """
    Record this (ip, attack_type) in the cross-IP tracker.
    Returns (True, active_ips, count) if the distributed threshold is crossed
    AND the agent cooldown for this attack type has expired; else returns None.
    """
    now = time.time()
    with _dist_lock:
        ip_map = _distributed_tracker.setdefault(attack_type, {})
        # Purge stale entries
        ip_map = {ip: ts for ip, ts in ip_map.items() if now - ts < DISTRIBUTED_WINDOW_S}
        ip_map[src_ip] = now
        _distributed_tracker[attack_type] = ip_map

        count = len(ip_map)
        if count < DISTRIBUTED_IP_THRESHOLD:
            return None

        last = _dist_agent_cooldown.get(attack_type, 0)
        if now - last < L4_AGENT_COOLDOWN_S:
            return None  # agent was called recently for this attack type

        _dist_agent_cooldown[attack_type] = now
        return list(ip_map.keys()), count

    return None


def _dispatch_distributed_event(attack_type: str, active_ips: list, count: int):
    """
    Fire a single distributed-attack consolidated event to the AI agent.
    Also broadcasts a high-visibility alert to the WebSocket frontend.
    """
    # Compute shared /24 subnets from attacker IPs
    subnets = set()
    for ip in active_ips:
        parts = ip.split(".")
        if len(parts) == 4:
            subnets.add(f"{parts[0]}.{parts[1]}.{parts[2]}.0/24")

    representative_ip = active_ips[0] if active_ips else "0.0.0.0"

    event = {
        "layer":          "L4",
        "src_ip":         representative_ip,
        "attack_type":    f"Distributed {attack_type} — {count} sources",
        "severity":       "CRITICAL",
        "method":         "N/A",
        "path":           "N/A",
        "payload":        f"{count} distinct IPs in {DISTRIBUTED_WINDOW_S}s window",
        "timestamp":      datetime.utcnow().isoformat(),
        "l4_context":     [attack_type],
        "is_distributed": True,
        "l4_flow_profile": {
            "total_alerts":   count,
            "unique_attacks": [attack_type],
            "attack_summary": f"{attack_type} from {count} IPs",
            "severity_dist":  {"CRITICAL": count},
            "dst_ports":      [],
            "window_s":       DISTRIBUTED_WINDOW_S,
            "swarm_ips":      active_ips[:20],
            "swarm_subnets":  list(subnets)[:5],
            "single_subnet":  len(subnets) == 1,
        },
    }

    # Broadcast as a high-visibility alert to the UI
    manager.broadcast_sync({
        "type": "alert",
        "data": {
            **event,
            "geo": {"lat": 0, "lon": 0},
            "details": f"DISTRIBUTED: {count} IPs — subnets: {list(subnets)[:3]}",
        }
    })

    print(f"[Dist Correlator] DISTRIBUTED {attack_type}: {count} IPs "
          f"from {list(subnets)[:2]} — dispatching agent")
    threading.Thread(
        target=_run_agent_and_broadcast,
        args=(event,),
        daemon=True,
    ).start()


capture = None
capture_thread = None


# ─────────────────────────────────────────────────────────────────────────────
# Known port → service name mapping (concise, avoids importing socket for this)
# ─────────────────────────────────────────────────────────────────────────────
_PORT_SERVICES = {
    22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 1433: "MSSQL", 1521: "Oracle", 3306: "MySQL",
    3389: "RDP", 4444: "Metasploit/C2", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt", 8888: "Jupyter/C2",
    27017: "MongoDB",
}


def _guess_services(ports: list) -> list:
    """Map numeric port strings to service names where known."""
    services = []
    for p in ports:
        try:
            svc = _PORT_SERVICES.get(int(p))
            services.append(f"{p}/{svc}" if svc else str(p))
        except (ValueError, TypeError):
            pass
    return services


def _build_attack_timeline(alerts: list, window_s: float) -> dict:
    """
    Split the observation window into three equal thirds and count alerts in
    each.  Returns a dict that tells the agent whether the attack was
    front-loaded (initial burst), sustained, or escalating.
    """
    if not alerts or window_s <= 0:
        return {}

    timestamps = sorted(a["ts"] for a in alerts)
    t0, t1 = timestamps[0], timestamps[-1]
    span   = max(t1 - t0, 1.0)
    third  = span / 3.0

    early  = sum(1 for t in timestamps if t - t0 <  third)
    mid    = sum(1 for t in timestamps if third <= t - t0 < 2 * third)
    late   = sum(1 for t in timestamps if t - t0 >= 2 * third)

    if late > early * 1.5:
        trend = "ESCALATING — attack intensity growing over time"
    elif early > late * 1.5:
        trend = "BURST-THEN-DECAY — initial flood, tapering off"
    else:
        trend = "SUSTAINED — roughly constant attack rate"

    # Peak 10-second slice
    peak_window = 10.0
    peak_count  = 0
    for i, ts in enumerate(timestamps):
        count = sum(1 for t in timestamps[i:] if t - ts <= peak_window)
        if count > peak_count:
            peak_count = count

    return {
        "early_count":  early,
        "mid_count":    mid,
        "late_count":   late,
        "trend":        trend,
        "peak_10s":     peak_count,
        "total_span_s": round(span, 1),
    }


def _l4_aggregate_and_dispatch(src_ip: str):
    """
    Called once per cooldown window by the adaptive one-shot timer.
    Rolls up every buffered alert for this IP into a rich flow-profile
    and invokes the AI agent ONCE, guarded by a semaphore.
    """
    with _l4_bucket_lock:
        bucket = _l4_buckets.get(src_ip)
        if not bucket:
            return
        alerts       = list(bucket["alerts"])
        first_seen   = bucket.get("first_seen", time.time())
        worst_sev    = bucket.get("worst_sev", "LOW")
        bucket["alerts"].clear()
        bucket["last_agent_call"] = time.time()
        bucket["worst_sev"]       = "LOW"   # reset for next window
        bucket["timer"]           = None    # allow future timers

    if not alerts:
        return

    now         = time.time()
    window_s    = max(now - first_seen, 1.0)
    rate_per_s  = round(len(alerts) / window_s, 2)

    # ── Per-attack-type breakdown ────────────────────────────────────────────
    attack_types   = [a["attack_type"] for a in alerts]
    severities     = [a["severity"]    for a in alerts]
    unique_attacks = list(dict.fromkeys(attack_types))

    per_type = {}
    for at in unique_attacks:
        subset   = [a for a in alerts if a["attack_type"] == at]
        svs      = [a["severity"] for a in subset]
        worst_sv = max(svs, key=lambda s: _SEV_RANK.get(s, 0))
        per_type[at] = {
            "count":      len(subset),
            "rate_per_s": round(len(subset) / window_s, 2),
            "worst_sev":  worst_sv,
            "pct":        round(100 * len(subset) / len(alerts), 1),
        }

    # ── Severity distribution ────────────────────────────────────────────────
    sev_dist   = {s: severities.count(s) for s in _SEV_RANK if s in severities}
    worst_sev2 = max(sev_dist, key=lambda s: _SEV_RANK.get(s, 0))

    # ── Port analysis ────────────────────────────────────────────────────────
    dst_ports  = [a.get("dst_port") for a in alerts if a.get("dst_port")]
    port_freq  = {}
    for p in dst_ports:
        port_freq[p] = port_freq.get(p, 0) + 1
    top_ports  = sorted(port_freq, key=port_freq.get, reverse=True)[:8]
    svc_labels = _guess_services([str(p) for p in top_ports])

    # ── Multi-vector escalation flag ─────────────────────────────────────────
    is_multi_vector = len(unique_attacks) > 1
    escalating      = False
    if is_multi_vector:
        # Did later alerts introduce NEW attack types not seen in the first half?
        mid_ts      = first_seen + window_s / 2
        early_types = {a["attack_type"] for a in alerts if a["ts"] <= mid_ts}
        late_types  = {a["attack_type"] for a in alerts if a["ts"] >  mid_ts}
        escalating  = bool(late_types - early_types)

    # ── Attack timeline ──────────────────────────────────────────────────────
    timeline = _build_attack_timeline(alerts, window_s)

    # ── Human-readable summary ───────────────────────────────────────────────
    type_summary = "; ".join(
        f"{at} ×{info['count']} ({info['rate_per_s']}/s, {info['worst_sev']})"
        for at, info in per_type.items()
    )

    attack_label = (
        unique_attacks[0]
        if len(unique_attacks) == 1
        else f"Multi-Vector ({len(unique_attacks)} types)"
    )

    event = {
        "layer":       "L4",
        "src_ip":      src_ip,
        "attack_type": attack_label,
        "severity":    worst_sev2,
        "method":      "N/A",
        "path":        "N/A",
        "payload":     type_summary,
        "timestamp":   datetime.utcnow().isoformat(),
        "l4_context":  unique_attacks,
        "l4_flow_profile": {
            # ── Counts & rates ────────────────────────────────────────────
            "total_alerts":      len(alerts),
            "window_s":          round(window_s, 1),
            "rate_per_s":        rate_per_s,
            # ── Attack breakdown ─────────────────────────────────────────
            "unique_attacks":    unique_attacks,
            "per_type":          per_type,
            "attack_summary":    type_summary,
            "is_multi_vector":   is_multi_vector,
            "is_escalating":     escalating,
            # ── Severity ──────────────────────────────────────────────────
            "severity_dist":     sev_dist,
            "worst_severity":    worst_sev2,
            "critical_pct":      round(100 * sev_dist.get("CRITICAL", 0) / len(alerts), 1),
            # ── Port analysis ─────────────────────────────────────────────
            "dst_ports":         [str(p) for p in top_ports],
            "dst_services":      svc_labels,
            "port_freq":         {str(k): v for k, v in sorted(
                                    port_freq.items(), key=lambda x: -x[1])[:6]},
            # ── Timeline ──────────────────────────────────────────────────
            "timeline":          timeline,
        },
    }

    print(
        f"[L4 Aggregator] {src_ip}: {attack_label} | "
        f"{len(alerts)} alerts in {round(window_s,1)}s ({rate_per_s}/s) | "
        f"severity={worst_sev2} | multi-vector={is_multi_vector} | escalating={escalating}"
    )

    # Fire agent in a daemon thread, guarded by the semaphore
    def _guarded_run():
        if not _l4_agent_sem.acquire(blocking=False):
            print(f"[L4 Aggregator] Agent thread cap reached — skipping for {src_ip}")
            return
        try:
            _run_agent_and_broadcast(event)
        finally:
            _l4_agent_sem.release()

    threading.Thread(target=_guarded_run, daemon=True).start()


def _l4_schedule_dispatch(src_ip: str, alert_sev: str):
    """
    Start an ADAPTIVE one-shot timer for this IP:
      - Uses a shorter delay for higher-severity alerts so critical floods
        get a response in 15 s rather than waiting the full 60 s window.
      - Cancels and replaces the existing timer if the new severity demands
        a faster response (e.g. first alert was LOW, now we see CRITICAL).
      - Respects the per-IP cooldown so the agent is never called more
        than once per cooldown window for the same source.
    """
    with _l4_bucket_lock:
        bucket     = _l4_buckets[src_ip]
        worst_sev  = bucket.get("worst_sev", "LOW")

        # Update worst severity seen this window
        if _SEV_RANK.get(alert_sev, 0) > _SEV_RANK.get(worst_sev, 0):
            bucket["worst_sev"] = alert_sev
            worst_sev           = alert_sev

        since_last = time.time() - bucket.get("last_agent_call", 0)
        if bucket.get("last_agent_call", 0) > 0 and since_last < L4_AGENT_COOLDOWN_S:
            return  # still in cooldown for this IP — keep accumulating silently

        delay         = _adaptive_timer_delay(worst_sev)
        existing      = bucket.get("timer")
        existing_alive = existing is not None and existing.is_alive()

        # If a timer is already running but new severity warrants faster response,
        # cancel the old timer and start a shorter one.
        if existing_alive:
            old_delay = getattr(existing, "_interval", L4_AGENT_COOLDOWN_S)
            if delay < old_delay:
                existing.cancel()   # upgrade to faster timer
            else:
                return  # existing timer is fast enough

        t = threading.Timer(delay, _l4_aggregate_and_dispatch, args=(src_ip,))
        t._interval = delay   # store for comparison above
        t.daemon    = True
        t.start()
        bucket["timer"] = t


def start_nids():
    global engine, capture

    def on_alert(alert):
        geo = get_ip_geo(alert.src_ip)

        # 1. Broadcast raw alert to WebSocket immediately (for live UI feed)
        alert_dict = {
            "type": "alert",
            "data": {
                "timestamp":   alert.timestamp,
                "attack_type": alert.attack_type,
                "severity":    alert.severity,
                "src_ip":      alert.src_ip,
                "dst_ip":      alert.dst_ip,
                "dst_port":    alert.dst_port,
                "details":     alert.details,
                "layer":       "L4",
                "geo":         geo,
            }
        }
        manager.broadcast_sync(alert_dict)

        # 2. Tag in Redis for L7 cross-layer context
        try:
            from redis_bridge import tag_ip
            tag_ip(alert.src_ip, alert.attack_type, ttl=300,
                   layer="L4", severity=alert.severity)
        except Exception:
            pass

        # 3. Add to per-IP aggregation bucket (agent fires once per cooldown, not per packet)
        now_ts = time.time()
        with _l4_bucket_lock:
            bucket = _l4_buckets.setdefault(alert.src_ip, {
                "alerts": [], "last_agent_call": 0.0, "timer": None,
                "first_seen": now_ts, "worst_sev": "LOW",
            })
            # Track when this IP's CURRENT window started
            if not bucket["alerts"]:
                bucket["first_seen"] = now_ts
            bucket["alerts"].append({
                "attack_type": alert.attack_type,
                "severity":    alert.severity,
                "dst_port":    alert.dst_port,
                "timestamp":   alert.timestamp,
                "ts":          now_ts,          # float epoch for timeline math
            })

        _l4_schedule_dispatch(alert.src_ip, alert.severity)

        # 4. Cross-IP distributed attack correlator
        #    Check if multiple IPs are launching the same attack simultaneously.
        #    If yes, dispatch ONE swarm event to the agent (fires only once per cooldown).
        result = _record_for_distributed(alert.src_ip, alert.attack_type)
        if result is not None:
            active_ips, count = result
            threading.Thread(
                target=_dispatch_distributed_event,
                args=(alert.attack_type, active_ips, count),
                daemon=True,
            ).start()


    def on_stats(stats):
        manager.broadcast_sync({"type": "stats", "data": stats})

    engine = DetectionEngine(
        verbose=False,
        on_alert_callback=on_alert,
        on_stats_callback=on_stats,
    )

    is_test = os.environ.get("NIDS_TEST_MODE") == "1"

    if is_test:
        from simple_nids import run_test
        run_test(engine)
    else:
        capture = Capture("docker0", engine)
        capture.start()


# ─────────────────────────────────────────────────────────────────────────────
# LAYER 7  — Proxy + Honeypot event callbacks
# ─────────────────────────────────────────────────────────────────────────────

def _run_l7_agent_guarded(event: dict):
    """
    Rate-limited wrapper around _run_agent_and_broadcast for L7 proxy events.

    Guards:
      1. Per-IP cooldown  — same IP won't trigger the agent more than once per
         L7_AGENT_COOLDOWN_S seconds even if it fires dozens of blocked requests.
      2. BoundedSemaphore — caps concurrent agent threads to L7_MAX_AGENT_THREADS
         so we don't overwhelm the Gemini RPM quota during a fast scan/flood.
    """
    src_ip = event.get("src_ip", "")
    now = time.time()

    with _l7_call_lock:
        last = _l7_last_call.get(src_ip, 0)
        if now - last < L7_AGENT_COOLDOWN_S:
            return  # still in per-IP cooldown — skip duplicate agent call
        _l7_last_call[src_ip] = now

    if not _l7_agent_sem.acquire(blocking=False):
        print(f"[L7 Agent] Thread cap reached — skipping agent for {src_ip}")
        return
    try:
        _run_agent_and_broadcast(event)
    finally:
        _l7_agent_sem.release()


def _on_proxy_event(event: dict):
    """Called by l7_proxy on every intercepted request. Bridge to WebSocket."""
    event_type = event.get("event_type", "ALLOWED")

    if event_type == "BLOCKED":
        # Emit as l7_alert so the L7 feed picks it up immediately
        manager.broadcast_sync({"type": "l7_alert", "data": event})
        # Trigger agent only for CRITICAL/HIGH blocks, with rate limiting
        if event.get("severity") in ("CRITICAL", "HIGH") and event.get("attack_type"):
            threading.Thread(
                target=_run_l7_agent_guarded,
                args=(event,),
                daemon=True,
            ).start()
    elif event_type == "HONEYPOTTED":
        manager.broadcast_sync({"type": "proxy_event", "data": event})
    elif event_type == "DETECTED":
        # Suspicious but not hard-blocked — flag to UI, trigger agent with rate limit
        manager.broadcast_sync({"type": "l7_alert", "data": event})
        threading.Thread(
            target=_run_l7_agent_guarded,
            args=(event,),
            daemon=True,
        ).start()
    else:
        # ALLOWED — lightweight proxy_event only, no agent
        manager.broadcast_sync({"type": "proxy_event", "data": event})


def _on_honeypot_event(event: dict):
    """Called by honeypot_app on each attacker interaction."""
    manager.broadcast_sync({"type": "honeypot_event", "data": event})


# ─────────────────────────────────────────────────────────────────────────────
# STARTUP
# ─────────────────────────────────────────────────────────────────────────────
@app.on_event("startup")
async def startup_event():
    manager.loop = asyncio.get_running_loop()

    # ── L4 NIDS (existing, unchanged) ────────────────────────────────────
    global capture_thread
    capture_thread = threading.Thread(target=start_nids, daemon=True)
    capture_thread.start()

    # ── L7 Proxy (new NIPS layer) ─────────────────────────────────────────
    try:
        from l7_proxy import run_proxy_background
        run_proxy_background(
            host="0.0.0.0",
            port=PROXY_PORT,
            backend=BACKEND_URL,
            honeypot=HONEYPOT_URL,
            event_callback=_on_proxy_event,
        )
    except Exception as e:
        print(f"[WARNING] L7 Proxy failed to start: {e}")

    # ── Honeypot (new NIPS deception layer) ───────────────────────────────
    try:
        from honeypot_app import run_honeypot_background
        run_honeypot_background(
            host="0.0.0.0",
            port=HONEYPOT_PORT,
            event_callback=_on_honeypot_event,
        )
    except Exception as e:
        print(f"[WARNING] Honeypot failed to start: {e}")


@app.on_event("startup")
async def _startup_l7_subscriber():
    """Start the Redis L7 alert subscriber task after the main startup."""
    asyncio.create_task(_redis_l7_subscriber())


# ─────────────────────────────────────────────────────────────────────────────
# WEBSOCKET STREAM
# ─────────────────────────────────────────────────────────────────────────────
@app.websocket("/ws/stream")
async def websocket_endpoint(websocket: WebSocket):
    """
    WebSocket stream endpoint.

    Design:
      - We use asyncio.sleep-based keepalives (pure sender) rather than
        blocking on receive_text(). This means the keepalive fires reliably
        even when the event loop is busy handling 429-retry backoff from the
        Gemini API, preventing the 'keepalive ping timeout / 1011' error.
      - We still listen for client messages in a separate task so an explicit
        browser close (WebSocketDisconnect) is caught quickly.
    """
    await manager.connect(websocket)

    async def _keepalive():
        """Send a small ping every 20s to keep the connection alive through proxies."""
        try:
            while True:
                await asyncio.sleep(20)
                await websocket.send_json({"type": "keepalive", "ts": time.time()})
        except Exception:
            pass  # connection gone — outer loop will clean up

    async def _drain():
        """Drain incoming frames so the browser's close handshake is handled."""
        try:
            while True:
                await websocket.receive_text()
        except Exception:
            pass

    keepalive_task = asyncio.create_task(_keepalive())
    drain_task     = asyncio.create_task(_drain())

    try:
        # Wait for either task to finish (drain exits on disconnect/error)
        done, pending = await asyncio.wait(
            [keepalive_task, drain_task],
            return_when=asyncio.FIRST_COMPLETED,
        )
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        keepalive_task.cancel()
        drain_task.cancel()
        manager.disconnect(websocket)


# ─────────────────────────────────────────────────────────────────────────────
# L7 LAYER — API endpoints (kept for backward compat + direct testing)
# ─────────────────────────────────────────────────────────────────────────────

class L7AlertInput(BaseModel):
    src_ip: str
    attack_type: str
    severity: str = "HIGH"
    path: str = "/"
    method: str = "GET"
    payload: str = ""
    timestamp: Optional[str] = None
    l4_context: List[str] = []
    layer: str = "L7"


class HttpIngestInput(BaseModel):
    """Raw HTTP request details — runs through L7Inspector without the proxy."""
    src_ip: str = "127.0.0.1"
    method: str = "GET"
    path: str = "/"
    query: str = ""
    body: str = ""
    headers: dict = {}


@app.post("/ingest/http", status_code=202)
async def ingest_http(req: HttpIngestInput, background_tasks: BackgroundTasks):
    """
    Receive a raw HTTP request and run it through the L7 detection engine.
    Used by the victim app (pre-proxy) and for direct testing.
    Any matching attack signatures are broadcast to the WebSocket frontend
    and trigger the ReAct agent.
    """
    from l7_proxy import L7Inspector
    from datetime import datetime

    full_text = f"{req.path}?{req.query} {req.body}".strip()
    findings = L7Inspector.detect_all(full_text)

    if not findings:
        return {"status": "clean", "message": "No attack patterns detected"}

    fired = []
    for attack_type, severity, snippet in findings:
        event = {
            "layer": "L7",
            "timestamp": datetime.now().strftime("%H:%M:%S.%f")[:-3],
            "src_ip": req.src_ip,
            "attack_type": attack_type,
            "severity": severity,
            "path": req.path,
            "method": req.method,
            "payload": snippet[:200],
            "l4_context": [],
        }
        await manager.broadcast_async({"type": "l7_alert", "data": event})
        background_tasks.add_task(
            lambda e=event: threading.Thread(
                target=_run_agent_and_broadcast, args=(e,), daemon=True
            ).start()
        )
        fired.append({"attack_type": attack_type, "severity": severity})

    return {"status": "accepted", "detections": fired}


def _run_agent_and_broadcast(event: dict):
    """Run in a background thread: invoke the ReAct agent then broadcast the report."""
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

    try:
        from agent.react_agent import run_agent
        report = run_agent(event)
        msg = {"type": "agent_report", "data": report}
        manager.broadcast_sync(msg)
        return report
    except Exception as e:
        error_report = {
            "error": str(e),
            "src_ip": event.get("src_ip"),
            "attack_type": event.get("attack_type"),
            "action_taken": "Agent unavailable — check GROQ_API_KEY",
            "thought_chain": [],
        }
        manager.broadcast_sync({"type": "agent_report", "data": error_report})
        return error_report


@app.post("/agent/analyze", status_code=202)
async def agent_analyze(alert: L7AlertInput, background_tasks: BackgroundTasks):
    """Receive an L7 alert, broadcast it, then kick off the ReAct agent."""
    from datetime import datetime
    event = alert.model_dump()
    if not event.get("timestamp"):
        event["timestamp"] = datetime.utcnow().isoformat()

    await manager.broadcast_async({"type": "l7_alert", "data": event})

    background_tasks.add_task(
        lambda: threading.Thread(
            target=_run_agent_and_broadcast, args=(event,), daemon=True
        ).start()
    )
    return {"status": "accepted", "message": "L7 alert received. Agent is analyzing."}


@app.post("/agent/analyze-sync")
async def agent_analyze_sync(alert: L7AlertInput):
    """Synchronous variant: run the agent and return the full report immediately."""
    from datetime import datetime
    import concurrent.futures

    event = alert.model_dump()
    if not event.get("timestamp"):
        event["timestamp"] = datetime.utcnow().isoformat()

    await manager.broadcast_async({"type": "l7_alert", "data": event})

    loop = asyncio.get_running_loop()
    with concurrent.futures.ThreadPoolExecutor() as pool:
        report = await loop.run_in_executor(pool, _run_agent_and_broadcast, event)

    return {"status": "ok", "report": report}


# ─────────────────────────────────────────────────────────────────────────────
# PROXY STATUS ENDPOINT  (new — for frontend proxy panel)
# ─────────────────────────────────────────────────────────────────────────────
@app.get("/api/proxy/status")
async def proxy_status():
    """Return live proxy statistics and configuration."""
    try:
        from l7_proxy import get_proxy_stats
        stats = get_proxy_stats()
    except Exception:
        stats = {}

    try:
        from l7_proxy import _dynamic_signatures
        dynamic_count = len(_dynamic_signatures)
    except Exception:
        dynamic_count = 0

    try:
        from l7_behavior import session_tracker
        session_summary = session_tracker.summary()
    except Exception:
        session_summary = {}

    return {
        "proxy": {
            "listen_port": PROXY_PORT,
            "backend_url": BACKEND_URL,
            "honeypot_url": HONEYPOT_URL,
            "status": "running",
        },
        "stats": stats,
        "dynamic_signatures": dynamic_count,
        "session_summary": session_summary,
    }


@app.get("/api/proxy/sessions")
async def proxy_sessions():
    """Return live session grid with behavioral scores and routing states."""
    try:
        from l7_behavior import session_tracker
        with session_tracker._lock:
            sessions = list(session_tracker._sessions.values())
        return {
            "sessions": [
                {
                    "session_key":   s.session_key,
                    "source_ip":     s.source_ip,
                    "decision":      s.decision,
                    "destination":   s.destination,
                    "threat_score":  round(s.threat_score, 2),
                    "hostile_streak": s.hostile_streak,
                    "hostile_transitions": s.hostile_transitions,
                    "blocked_count": s.blocked_count,
                    "last_seen":     s.last_seen,
                    "redirected_at": s.redirected_at,
                    "block_until":   s.block_until,
                }
                for s in sorted(sessions, key=lambda x: x.threat_score, reverse=True)[:50]
            ],
            "summary": session_tracker.summary(),
        }
    except Exception as e:
        return {"sessions": [], "summary": {}, "error": str(e)}


@app.get("/api/honeypot/stats")
async def honeypot_stats():
    """Return honeypot session intelligence."""
    try:
        from honeypot_app import _sessions, _sessions_lock
        with _sessions_lock:
            sessions = list(_sessions.values())
        phase_dist: dict = {}
        total_cmds = 0
        total_creds = 0
        active_campaigns = []
        for s in sessions:
            phase_dist[s.phase] = phase_dist.get(s.phase, 0) + 1
            total_cmds  += len(s.commands)
            total_creds += len(s.credentials)
            if s.commands or s.credentials:
                active_campaigns.append({
                    "ip":            s.ip,
                    "phase":         s.phase,
                    "duration_s":    round(time.time() - s.start, 1),
                    "request_count": len(s.requests),
                    "commands":      s.commands[-3:],
                    "login_attempts": s.login_attempts,
                })
        return {
            "active_sessions": len(sessions),
            "phase_distribution": phase_dist,
            "total_commands":    total_cmds,
            "total_credentials": total_creds,
            "active_campaigns":  sorted(active_campaigns, key=lambda x: x["duration_s"], reverse=True)[:10],
        }
    except Exception as e:
        return {"active_sessions": 0, "error": str(e)}


@app.get("/api/proxy/signatures")
async def get_signatures():
    """Return current dynamic signature list."""
    try:
        from l7_proxy import _dynamic_signatures, _BUILTIN_SIGNATURES
        builtin = [
            {"attack_type": s[0], "severity": s[1], "source": "builtin", "pattern_count": len(s[2])}
            for s in _BUILTIN_SIGNATURES
        ]
        dynamic = []
        import redis_bridge as rb
        raw = rb._get_client().get("dynamic_signatures")
        if raw:
            dynamic = json.loads(raw)
        return {"builtin": builtin, "dynamic": dynamic}
    except Exception as e:
        return {"builtin": [], "dynamic": [], "error": str(e)}


@app.post("/api/proxy/signature")
async def push_signature(data: dict):
    """Directly push a new regex signature into the live proxy."""
    pattern    = data.get("pattern", "")
    attack_type = data.get("attack_type", "Custom Signature")
    severity   = data.get("severity", "HIGH")

    if not pattern:
        raise HTTPException(status_code=400, detail="pattern is required")

    try:
        from l7_proxy import push_dynamic_signature
        success = push_dynamic_signature(pattern, attack_type, severity)
        return {"status": "ok" if success else "partial", "pattern": pattern}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─────────────────────────────────────────────────────────────────────────────
# INCIDENT REPORT ENDPOINTS
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/api/incidents")
async def list_incidents():
    """Return a list of all saved incident JSON files."""
    files = []
    for fname in sorted(os.listdir(INCIDENTS_DIR), reverse=True):
        if fname.endswith(".json") and fname.startswith("INC-"):
            fpath = os.path.join(INCIDENTS_DIR, fname)
            try:
                with open(fpath) as f:
                    data = json.load(f)
                files.append(data)
            except Exception:
                pass
    return {"incidents": files}


@app.get("/api/incidents/{incident_id}")
async def get_incident(incident_id: str):
    """Return a single incident by ID."""
    fpath = os.path.join(INCIDENTS_DIR, f"{incident_id}.json")
    if not os.path.exists(fpath):
        raise HTTPException(status_code=404, detail="Incident not found")
    with open(fpath) as f:
        data = json.load(f)
    return data


@app.get("/api/incidents/{incident_id}/pdf")
async def get_incident_pdf(incident_id: str):
    """Generate and return a PDF report for the given incident."""
    fpath = os.path.join(INCIDENTS_DIR, f"{incident_id}.json")
    if not os.path.exists(fpath):
        raise HTTPException(status_code=404, detail="Incident not found")

    with open(fpath) as f:
        data = json.load(f)

    try:
        import io
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import cm
        from reportlab.lib import colors
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
        from reportlab.lib.enums import TA_LEFT, TA_CENTER

        buf = io.BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2*cm, rightMargin=2*cm,
                                topMargin=2*cm, bottomMargin=2*cm)
        styles = getSampleStyleSheet()
        title_style   = ParagraphStyle("title",   parent=styles["Title"],   fontSize=18,
                                       textColor=colors.HexColor("#00d4ff"), spaceAfter=6)
        heading_style = ParagraphStyle("heading", parent=styles["Heading2"], fontSize=12,
                                       textColor=colors.HexColor("#ff6b35"), spaceAfter=4)
        body_style    = ParagraphStyle("body",    parent=styles["Normal"],   fontSize=10, spaceAfter=4)

        story = []
        story.append(Paragraph("VANGUARD NIPS — Incident Report", title_style))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#00d4ff")))
        story.append(Spacer(1, 0.4*cm))

        meta_data = [
            ["Incident ID",  data.get("incident_id", "N/A")],
            ["Timestamp",    data.get("timestamp",   "N/A")],
            ["Source IP",    data.get("src_ip",      "N/A")],
            ["Attack Type",  data.get("attack_type", "N/A")],
            ["Action Taken", data.get("action_taken","N/A")],
            ["System",       data.get("system",      "VANGUARD NIPS")],
        ]
        t = Table(meta_data, colWidths=[4*cm, 13*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#0d1117")),
            ("TEXTCOLOR",  (0, 0), (0, -1), colors.HexColor("#00d4ff")),
            ("FONTNAME",   (0, 0), (-1, -1), "Courier"),
            ("FONTSIZE",   (0, 0), (-1, -1), 9),
            ("GRID",       (0, 0), (-1, -1), 0.5, colors.HexColor("#333")),
            ("VALIGN",     (0, 0), (-1, -1), "TOP"),
            ("PADDING",    (0, 0), (-1, -1), 6),
        ]))
        story.append(t)
        story.append(Spacer(1, 0.5*cm))

        if data.get("reasoning"):
            story.append(Paragraph("Agent Reasoning", heading_style))
            story.append(Paragraph(data["reasoning"], body_style))
            story.append(Spacer(1, 0.3*cm))

        story.append(Paragraph("Report generated by VANGUARD NIPS Autonomous Security Agent", body_style))
        doc.build(story)
        buf.seek(0)
        return Response(
            content=buf.read(),
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{incident_id}.pdf"'}
        )
    except ImportError:
        content = json.dumps(data, indent=2)
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{incident_id}.json"'}
        )


# ─────────────────────────────────────────────────────────────────────────────
# REDIS L7 SUBSCRIBER  (listens to mitmproxy-published alerts if still used)
# ─────────────────────────────────────────────────────────────────────────────
async def _redis_l7_subscriber():
    try:
        import redis as redis_lib
        from redis_bridge import get_pubsub

        loop = asyncio.get_running_loop()

        def _listen():
            try:
                ps = get_pubsub()
                for raw_msg in ps.listen():
                    if raw_msg and raw_msg.get("type") == "message":
                        try:
                            event = json.loads(raw_msg["data"])
                            # NOTE: Only broadcast to WebSocket here.
                            # The agent is already triggered by the direct
                            # _on_proxy_event callback. Invoking it here too
                            # would cause duplicate agent runs per attack.
                            asyncio.run_coroutine_threadsafe(
                                manager.broadcast_async({"type": "l7_alert", "data": event}),
                                loop
                            )
                        except Exception:
                            pass
            except Exception:
                pass

        await asyncio.get_event_loop().run_in_executor(None, _listen)
    except Exception:
        pass
