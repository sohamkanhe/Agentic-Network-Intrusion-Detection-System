"""
agent/tools.py — Cybersecurity Toolbox for the ReAct Agent (NIPS Edition).

NIPS + Distributed Attack upgrade:
  Tools now issue Verdict Tokens read by the L7 proxy in real-time AND can
  apply network-wide mitigations that work against distributed/botnet attacks
  where simple per-IP blocking is insufficient.

Tools (7 total):
  firewall_block        — iptables DROP per-IP + VERDICT_BLOCK token
  block_subnet          — iptables DROP entire CIDR range (distributed DDoS)
  global_rate_limit     — iptables connection-rate limit (all sources)
  behavioral_block      — block by HTTP pattern/UA fingerprint (not by IP)
  redis_lookup          — full L4/L7/proxy/honeypot history for an IP
  incident_logger       — write structured JSON incident report to disk
  honeypot_redirect     — VERDICT_DECEIVE token → proxy routes to honeypot
  reset_connection      — TCP RST (surgical kill of a single session)
  push_l7_signature     — inject a new regex detection rule into the live proxy
"""

import ipaddress
import json
import os
import re
import sys
import time
import uuid
from datetime import datetime

from langchain_core.tools import tool

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import redis_bridge as rb
    REDIS_AVAILABLE = rb.is_redis_available()
except Exception:
    REDIS_AVAILABLE = False

INCIDENTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "incidents"
)
os.makedirs(INCIDENTS_DIR, exist_ok=True)


# ─────────────────────────────────────────────────────────────────────────────
# TOOL: firewall_block  (single IP — use for targeted/solo attackers)
# ─────────────────────────────────────────────────────────────────────────────
@tool
def firewall_block(ip: str, duration_minutes: int = 60) -> str:
    """
    Block a single suspicious IP address using an iptables DROP rule AND issue
    a VERDICT_BLOCK token so the L7 proxy immediately refuses future requests.
    Use this when you are highly confident a SINGLE IP is malicious.
    For distributed attacks spanning many IPs, prefer block_subnet or
    global_rate_limit instead.

    Args:
        ip: The IP address to block (e.g. "1.2.3.4")
        duration_minutes: How many minutes to block (default 60)
    """
    # 1. VERDICT_BLOCK in Redis — proxy picks it up on next request
    if REDIS_AVAILABLE:
        rb.tag_ip(ip, "VERDICT_BLOCK", ttl=duration_minutes * 60,
                  duration_minutes=duration_minutes, reason="Agent-issued block")
        rb.tag_ip(ip, "BLOCKED_BY_AGENT", ttl=duration_minutes * 60,
                  duration_minutes=duration_minutes)

    # 2. Kernel-level iptables block
    cmd = f"iptables -I INPUT -s {ip} -j DROP"
    exit_code = os.system(cmd)

    log_entry = {
        "action": "firewall_block", "ip": ip,
        "duration_minutes": duration_minutes, "command": cmd,
        "executed": (exit_code == 0), "verdict_token": "VERDICT_BLOCK",
        "ts": datetime.utcnow().isoformat(),
    }
    log_path = os.path.join(INCIDENTS_DIR,
                            f"firewall_{ip.replace('.','_')}_{int(time.time())}.json")
    with open(log_path, "w") as f:
        json.dump(log_entry, f, indent=2)

    return (
        f"FIREWALL RULE + VERDICT_BLOCK: IP {ip} blocked for {duration_minutes} min. "
        f"L7 proxy returns HTTP 403. iptables exit={exit_code}."
    )


# ─────────────────────────────────────────────────────────────────────────────
# TOOL: block_subnet  (CIDR range — for distributed DDoS from one ASN/prefix)
# ─────────────────────────────────────────────────────────────────────────────
@tool
def block_subnet(cidr: str, duration_minutes: int = 120, reason: str = "") -> str:
    """
    Block an entire CIDR subnet range using iptables.
    Use this for distributed attacks where many IPs from the SAME network
    prefix are attacking simultaneously (e.g., botnet C2, cloud-VPS DDoS).
    Automatically calculates the appropriate prefix if given a host IP.
    Examples: "1.2.3.0/24", "10.0.0.0/8", "1.2.3.4" (auto /24 assumed).

    Args:
        cidr: CIDR notation e.g. "192.168.1.0/24" or bare IP "1.2.3.4"
        duration_minutes: How long to block (default 120)
        reason: Human-readable reason for the block (for the incident log)
    """
    # Normalise: bare IP → /24 subnet
    if "/" not in cidr:
        try:
            net = ipaddress.ip_network(f"{cidr}/24", strict=False)
            cidr = str(net)
        except ValueError:
            return f"SUBNET BLOCK FAILED: Invalid CIDR/IP '{cidr}'"

    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return f"SUBNET BLOCK FAILED: Invalid CIDR '{cidr}'"

    cmd = f"iptables -I INPUT -s {cidr} -j DROP"
    exit_code = os.system(cmd)

    # Tag representative host in Redis
    if REDIS_AVAILABLE:
        try:
            rb.tag_ip(str(net.network_address), "SUBNET_BLOCKED", ttl=duration_minutes * 60,
                      cidr=cidr, duration_minutes=duration_minutes, reason=reason)
        except Exception:
            pass

    log_entry = {
        "action": "block_subnet", "cidr": cidr,
        "host_count": net.num_addresses,
        "duration_minutes": duration_minutes, "reason": reason,
        "command": cmd, "executed": (exit_code == 0),
        "ts": datetime.utcnow().isoformat(),
    }
    log_path = os.path.join(INCIDENTS_DIR,
                            f"subnet_{cidr.replace('/','_').replace('.','_')}_{int(time.time())}.json")
    with open(log_path, "w") as f:
        json.dump(log_entry, f, indent=2)

    return (
        f"SUBNET BLOCK APPLIED: {cidr} ({net.num_addresses} addresses) blocked for "
        f"{duration_minutes} min. Reason: {reason or 'Distributed attack'}. "
        f"iptables exit={exit_code}."
    )


# ─────────────────────────────────────────────────────────────────────────────
# TOOL: global_rate_limit  (per-connection rate throttle — works against
#       ALL sources, including distributed botnets you can't enumerate)
# ─────────────────────────────────────────────────────────────────────────────
@tool
def global_rate_limit(
    protocol: str = "tcp",
    limit: str = "30/minute",
    burst: int = 50,
    port: int = 80,
    duration_minutes: int = 30,
) -> str:
    """
    Apply a global connection-rate limit at the kernel level using iptables
    LIMIT/hashlimit. This throttles ALL sources simultaneously — effective
    against distributed DDoS where blocking individual IPs is futile.
    The limit applies per source-IP to avoid blocking legitimate traffic
    (hashlimit mode).

    Args:
        protocol: "tcp" or "udp" (default "tcp")
        limit: iptables rate string e.g. "30/minute", "5/second" (per source IP)
        burst: Maximum burst before limiting kicks in (default 50)
        port: Target port to rate-limit (default 80)
        duration_minutes: How long to apply the rule (default 30)
    """
    # Use hashlimit so rate is PER source IP, not global (avoids collateral damage)
    cmd = (
        f"iptables -I INPUT -p {protocol} --dport {port} "
        f"-m hashlimit --hashlimit-mode srcip "
        f"--hashlimit-upto {limit} --hashlimit-burst {burst} "
        f"--hashlimit-name vanguard_ratelimit_{port} "
        f"-j ACCEPT"
    )
    # Drop rule for traffic that exceeds the limit
    drop_cmd = (
        f"iptables -A INPUT -p {protocol} --dport {port} -j DROP"
    )
    exit1 = os.system(cmd)
    exit2 = os.system(drop_cmd)

    log_entry = {
        "action": "global_rate_limit", "protocol": protocol, "port": port,
        "limit": limit, "burst": burst, "duration_minutes": duration_minutes,
        "commands": [cmd, drop_cmd],
        "executed": (exit1 == 0 and exit2 == 0),
        "ts": datetime.utcnow().isoformat(),
    }
    log_path = os.path.join(INCIDENTS_DIR,
                            f"ratelimit_{port}_{int(time.time())}.json")
    with open(log_path, "w") as f:
        json.dump(log_entry, f, indent=2)

    return (
        f"GLOBAL RATE LIMIT APPLIED: {protocol.upper()} port {port} throttled to "
        f"{limit} per source IP (burst={burst}). Effective against all {duration_minutes} min. "
        f"This stops distributed DDoS without needing per-IP enumeration. "
        f"iptables exit=({exit1},{exit2})."
    )


# ─────────────────────────────────────────────────────────────────────────────
# TOOL: behavioral_block  (block by HTTP fingerprint, not by IP)
# ─────────────────────────────────────────────────────────────────────────────
@tool
def behavioral_block(
    pattern: str,
    block_type: str = "user_agent",
    description: str = "",
    duration_minutes: int = 60,
) -> str:
    """
    Block traffic based on behavioral HTTP fingerprints (User-Agent, header
    patterns, request patterns) rather than by IP address.
    This is the correct mitigation for distributed attacks (botnets, DDoS
    tool farms) where many IPs share the same tool signature.

    Supported block_types:
      "user_agent"     — block requests with matching User-Agent substring
      "header_pattern" — block requests matching a regex in any header
      "path_pattern"   — block requests to matching URL paths

    Args:
        pattern: String or regex to match against
        block_type: What to match on (see above, default "user_agent")
        description: Human-readable description of what tool/campaign this blocks
        duration_minutes: How long (default 60). 0 = permanent.
    """
    # Write behavioral block rule to Redis — the L7 proxy reads this
    rule = {
        "type": block_type,
        "pattern": pattern,
        "description": description or f"Agent-issued {block_type} block",
        "expires_at": (
            time.time() + duration_minutes * 60 if duration_minutes > 0 else None
        ),
        "added_at": datetime.utcnow().isoformat(),
    }

    persisted = False
    if REDIS_AVAILABLE:
        try:
            client = rb._get_client()
            raw = client.get("behavioral_blocks") or "[]"
            rules = json.loads(raw)
            # Dedup by pattern
            if not any(r["pattern"] == pattern for r in rules):
                rules.append(rule)
                ttl = duration_minutes * 60 if duration_minutes > 0 else 86400 * 7
                client.set("behavioral_blocks", json.dumps(rules), ex=ttl)
            persisted = True
        except Exception as e:
            print(f"[BehavioralBlock] Redis write failed: {e}")

    # Also push as a dynamic L7 proxy signature if it's a UA/path pattern
    proxy_pushed = False
    if block_type in ("user_agent", "path_pattern"):
        try:
            from l7_proxy import push_dynamic_signature
            attack_name = f"Behavioral Block — {description or block_type}"
            proxy_pushed = push_dynamic_signature(
                pattern=re.escape(pattern) if block_type == "user_agent" else pattern,
                attack_type=attack_name,
                severity="HIGH",
            )
        except Exception:
            pass

    log_entry = {
        "action": "behavioral_block", "type": block_type, "pattern": pattern,
        "description": description, "duration_minutes": duration_minutes,
        "redis_persisted": persisted, "proxy_pushed": proxy_pushed,
        "ts": datetime.utcnow().isoformat(),
    }
    log_path = os.path.join(INCIDENTS_DIR,
                            f"behavioral_{int(time.time())}.json")
    with open(log_path, "w") as f:
        json.dump(log_entry, f, indent=2)

    return (
        f"BEHAVIORAL BLOCK APPLIED: [{block_type}] pattern='{pattern}' "
        f"({description}). Duration={duration_minutes}min. "
        f"Redis={'OK' if persisted else 'FAIL'}  ProxySignature={'pushed' if proxy_pushed else 'not pushed'}. "
        f"This blocks all distributed sources sharing this fingerprint, "
        f"regardless of how many IPs they use."
    )


# ─────────────────────────────────────────────────────────────────────────────
# TOOL: redis_lookup
# ─────────────────────────────────────────────────────────────────────────────
@tool
def redis_lookup(ip: str) -> str:
    """
    Look up the full security history of an IP address from Redis.
    Returns all recorded L4, L7, proxy, and honeypot events for this IP.
    Also returns any active global rate-limits or behavioral blocks.
    Always start with this to understand the full threat context.

    Args:
        ip: The IP address to look up (e.g. "1.2.3.4")
    """
    if not REDIS_AVAILABLE:
        return f"Redis unavailable. No historical context for {ip}."

    lines = []

    # Per-IP event history
    events = rb.get_ip_tags(ip)
    if events:
        lines.append(f"Security history for {ip} ({len(events)} event(s)):")
        for ev in events:
            ts    = datetime.fromtimestamp(ev.get("ts", 0)).strftime("%H:%M:%S")
            etype = ev.get("event_type", "unknown")
            layer = ev.get("layer", "L4")
            extras = {k: v for k, v in ev.items() if k not in ("event_type", "ts", "layer")}
            extra_str = "  ".join(f"{k}={v}" for k, v in extras.items())
            lines.append(f"  [{ts}] {layer} | {etype}  {extra_str}")
    else:
        lines.append(f"No prior security events for {ip}. First-time offender or data expired.")

    # Global behavioral blocks (useful context for distributed attacks)
    try:
        raw = rb._get_client().get("behavioral_blocks")
        if raw:
            bblocks = json.loads(raw)
            if bblocks:
                lines.append(f"\nActive behavioral blocks ({len(bblocks)}):")
                for b in bblocks[:5]:
                    lines.append(f"  [{b['type']}] {b['pattern'][:60]} — {b.get('description','')}")
    except Exception:
        pass

    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# TOOL: incident_logger
# ─────────────────────────────────────────────────────────────────────────────
@tool
def incident_logger(
    ip: str,
    attack_type: str,
    reasoning: str,
    action_taken: str,
    is_distributed: bool = False,
) -> str:
    """
    Write a human-readable incident report. Always call this LAST.

    Args:
        ip: The attacker's IP (or "DISTRIBUTED" for coordinated attacks)
        attack_type: e.g. "SYN Flood", "Distributed HTTP Flood"
        reasoning: The agent's full explanation of the decision
        action_taken: What was done
        is_distributed: Set True if this was a distributed/botnet attack
    """
    incident_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
    report = {
        "incident_id": incident_id,
        "timestamp": datetime.utcnow().isoformat(),
        "src_ip": ip,
        "attack_type": attack_type,
        "reasoning": reasoning,
        "action_taken": action_taken,
        "is_distributed": is_distributed,
        "system": "VANGUARD NIPS",
    }
    report_path = os.path.join(INCIDENTS_DIR, f"{incident_id}.json")
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    return (
        f"INCIDENT LOGGED [{incident_id}]: "
        f"{'⚠️ DISTRIBUTED ATTACK' if is_distributed else 'Attack'}={attack_type} | "
        f"IP={ip} | Action={action_taken}. Report: {report_path}"
    )


# ─────────────────────────────────────────────────────────────────────────────
# TOOL: honeypot_redirect
# ─────────────────────────────────────────────────────────────────────────────
@tool
def honeypot_redirect(ip: str) -> str:
    """
    Silently redirect HTTP traffic from a suspicious IP to the generative
    honeypot. Use this when you want to study the attacker before blocking.
    Issues VERDICT_DECEIVE so the L7 proxy routes them automatically.

    Args:
        ip: The IP address to redirect to the honeypot
    """
    if REDIS_AVAILABLE:
        rb.tag_ip(ip, "VERDICT_DECEIVE", ttl=600,
                  honeypot_target="honeypot.internal:8888",
                  reason="Agent-issued deception")
        rb.tag_ip(ip, "HONEYPOT_REDIRECT", ttl=600,
                  honeypot_target="honeypot.internal:8888")

    cmd = f"iptables -t nat -I PREROUTING -s {ip} -p tcp -j REDIRECT --to-ports 8888"
    os.system(cmd)

    return (
        f"VERDICT_DECEIVE ISSUED: Traffic from {ip} → generative honeypot (port 8888). "
        f"Attacker believes they have access. Monitoring for new attack patterns."
    )


# ─────────────────────────────────────────────────────────────────────────────
# TOOL: reset_connection
# ─────────────────────────────────────────────────────────────────────────────
@tool
def reset_connection(ip: str, port: int = 80) -> str:
    """
    Terminate a specific TCP session with a RST packet.
    Use for surgical kills of a single session, not distributed attacks.

    Args:
        ip: Source IP of the session to terminate
        port: Destination port (default 80)
    """
    executed = False
    try:
        from scapy.all import IP, TCP, send
        send(IP(dst=ip) / TCP(dport=port, flags="R"), verbose=0)
        executed = True
    except Exception as e:
        print(f"[ERROR] TCP RST failed: {e}")

    log_entry = {
        "action": "reset_connection", "ip": ip, "port": port,
        "executed": executed, "ts": datetime.utcnow().isoformat(),
    }
    log_path = os.path.join(INCIDENTS_DIR,
                            f"rst_{ip.replace('.','_')}_{port}_{int(time.time())}.json")
    with open(log_path, "w") as f:
        json.dump(log_entry, f, indent=2)

    return f"CONNECTION RESET: TCP RST → {ip}:{port}. executed={executed}."


# ─────────────────────────────────────────────────────────────────────────────
# TOOL: push_l7_signature
# ─────────────────────────────────────────────────────────────────────────────
@tool
def push_l7_signature(pattern: str, attack_type: str, severity: str = "HIGH") -> str:
    """
    Inject a new regex detection pattern into the live L7 proxy in real-time.
    Use this after observing a novel attack vector in honeypot telemetry or
    when the attacker uses a technique that existing signatures missed.
    The proxy enforces the new rule within 30 seconds.
    Also effective for distributed attacks — blocks ALL IPs using the same
    tool/payload pattern regardless of how many source IPs there are.

    Args:
        pattern: Python regex string e.g. r"exec\\s*\\("
        attack_type: Label e.g. "Custom SQLi Bypass"
        severity: CRITICAL / HIGH / MEDIUM / LOW (default HIGH)
    """
    try:
        re.compile(pattern)
    except re.error as e:
        return f"SIGNATURE REJECTED: Invalid regex '{pattern}' — {e}"

    try:
        from l7_proxy import push_dynamic_signature
        success = push_dynamic_signature(pattern, attack_type, severity)
        return (
            f"SIGNATURE PUSHED: '{pattern}' as '{attack_type}' ({severity}). "
            f"Proxy enforces within 30s. Blocks ALL distributed sources using this "
            f"attack pattern — IP-agnostic mitigation. Redis={'OK' if success else 'local-only'}."
        )
    except Exception as e:
        return f"SIGNATURE PUSH ERROR: {e}"
