"""
redis_bridge.py — Shared Redis helper for cross-layer communication.

L4 engine tags IPs when it sees suspicious activity.
L7 proxy and the ReAct agent both read those tags, providing
full cross-layer context for decision-making.

Channels:
  l7_alerts  — L7 proxy publishes raw alert dicts here

Keys:
  ip:<ip>:events  — list of tagged event dicts (JSON), TTL=120s
"""

import json
import time
import os
import redis

# Lazy singleton — connect only when first used
_client: redis.Redis | None = None

def _get_client() -> redis.Redis:
    global _client
    if _client is None:
        host = os.environ.get("REDIS_HOST", "localhost")
        _client = redis.Redis(host=host, port=6379, db=0, decode_responses=True, socket_timeout=10.0, socket_connect_timeout=5.0)
    return _client


# ── Tagging ─────────────────────────────────────────────────────────────────

def tag_ip(ip: str, event_type: str, ttl: int = 120, **kwargs) -> None:
    """
    Record a security event for an IP. Stored as a JSON-encoded entry
    in a Redis list. The list expires after `ttl` seconds.
    """
    r = _get_client()
    key = f"ip:{ip}:events"
    entry = json.dumps({
        "event_type": event_type,
        "ts": time.time(),
        **kwargs
    })
    r.rpush(key, entry)
    r.expire(key, ttl)


def get_ip_tags(ip: str) -> list[dict]:
    """
    Return all recorded events for an IP (empty list if none / expired).
    """
    r = _get_client()
    key = f"ip:{ip}:events"
    raw = r.lrange(key, 0, -1)
    return [json.loads(e) for e in raw]


# ── Pub/sub helpers ─────────────────────────────────────────────────────────

def publish_l7_alert(alert_dict: dict) -> None:
    """
    Publish an L7 alert dict to the 'l7_alerts' Redis pub/sub channel.
    The FastAPI server subscribes to this channel.
    """
    r = _get_client()
    r.publish("l7_alerts", json.dumps(alert_dict))


def get_pubsub() -> redis.client.PubSub:
    """
    Return a PubSub object already subscribed to 'l7_alerts'.
    """
    r = _get_client()
    ps = r.pubsub(ignore_subscribe_messages=True)
    ps.subscribe("l7_alerts")
    return ps


# ── Rate counter ────────────────────────────────────────────────────────────

def incr_request_rate(ip: str, window_s: int = 10) -> int:
    """
    Increment a per-IP request counter (for HTTP flood detection).
    Returns current count within the window.
    """
    r = _get_client()
    key = f"ip:{ip}:req_rate"
    count = r.incr(key)
    if count == 1:
        r.expire(key, window_s)
    return count


def is_redis_available() -> bool:
    try:
        _get_client().ping()
        return True
    except Exception:
        return False
