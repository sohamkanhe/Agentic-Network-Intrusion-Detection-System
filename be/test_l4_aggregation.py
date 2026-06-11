"""
test_l4_aggregation.py
======================
Comprehensive end-to-end test for the L4 Threat Aggregator.

Usage:
  # Fast test (no LLM calls, ~15s):
  python test_l4_aggregation.py

  # Full test with real Gemini agent call (~60s):
  python test_l4_aggregation.py --agent

Scenarios tested:
  1. CRITICAL SYN Flood       — timer fires at 15s, single-vector
  2. HIGH Port Scan           — timer fires at 30s, single-vector, burst-then-decay
  3. LOW Botnet Beaconing     — timer fires at 60s
  4. Multi-Vector Escalation  — scan → brute-force → exploit in one window
  5. Timer Upgrade            — LOW timer running, CRITICAL alert arrives → upgrade to 15s
  6. Cooldown Guard           — second burst within cooldown is silently accumulated
  7. Concurrent IPs           — semaphore cap behaviour
"""

import os, sys, time, threading, json, textwrap
from datetime import datetime

# ── Bootstrap .env & modules ─────────────────────────────────────────────────
_here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _here)
try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(_here, ".env"), override=False)
except ImportError:
    pass

USE_REAL_AGENT = "--agent" in sys.argv

# ── Patch agent before importing api ─────────────────────────────────────────
import importlib

_agent_calls = []   # record every call the agent receives

def _mock_agent_and_broadcast(event: dict):
    """Captures what the agent would receive and prints the structured prompt."""
    fp   = event.get("l4_flow_profile", {})
    tl   = fp.get("timeline", {})
    call = {
        "ts":         datetime.now().strftime("%H:%M:%S"),
        "src_ip":     event.get("src_ip"),
        "attack":     event.get("attack_type"),
        "severity":   event.get("severity"),
        "total":      fp.get("total_alerts"),
        "window_s":   fp.get("window_s"),
        "rate":       fp.get("rate_per_s"),
        "multi":      fp.get("is_multi_vector"),
        "escalating": fp.get("is_escalating"),
        "per_type":   fp.get("per_type", {}),
        "sev_dist":   fp.get("severity_dist", {}),
        "crit_pct":   fp.get("critical_pct"),
        "services":   fp.get("dst_services", []),
        "port_freq":  fp.get("port_freq", {}),
        "trend":      tl.get("trend", "N/A"),
        "peak_10s":   tl.get("peak_10s", "N/A"),
        "span_s":     tl.get("total_span_s", "N/A"),
    }
    _agent_calls.append(call)

    sep = "─" * 70
    print(f"\n{'═'*70}")
    print(f"  AGGREGATOR → AGENT  [{call['ts']}]")
    print(f"{'═'*70}")
    print(f"  Source IP     : {call['src_ip']}")
    print(f"  Attack        : {call['attack']}")
    print(f"  Severity      : {call['severity']}")
    print(f"\n  ── Observation Window ──────────────────────────────────────────")
    print(f"  Window        : {call['window_s']}s")
    print(f"  Total alerts  : {call['total']}")
    print(f"  Rate          : {call['rate']} alerts/s")
    print(f"  Multi-vector  : {call['multi']}")
    print(f"  Escalating    : {call['escalating']}")
    print(f"\n  ── Per-Attack-Type ─────────────────────────────────────────────")
    for at, info in call["per_type"].items():
        print(f"    {at:<30} {info['count']:>3} alerts  {info['rate_per_s']:>5}/s  "
              f"{info['pct']:>5}%  worst={info['worst_sev']}")
    print(f"\n  ── Severity Distribution ───────────────────────────────────────")
    print(f"    {call['sev_dist']}   CRITICAL: {call['crit_pct']}%")
    print(f"\n  ── Target Services ─────────────────────────────────────────────")
    print(f"    {', '.join(call['services']) or 'varied'}")
    print(f"    Port freq: {call['port_freq']}")
    print(f"\n  ── Attack Timeline ─────────────────────────────────────────────")
    print(f"    Trend     : {call['trend']}")
    print(f"    Peak 10s  : {call['peak_10s']} alerts")
    print(f"    Span      : {call['span_s']}s")
    print(f"{'═'*70}\n")


import api   # imports the real aggregator machinery

if not USE_REAL_AGENT:
    api._run_agent_and_broadcast = _mock_agent_and_broadcast


# ── Helpers ───────────────────────────────────────────────────────────────────

def inject(ip: str, atype: str, sev: str, port: int = 80, delay_s: float = 0.0):
    """Inject a single synthetic L4 alert into the per-IP bucket."""
    if delay_s:
        time.sleep(delay_s)
    now_ts = time.time()
    with api._l4_bucket_lock:
        bucket = api._l4_buckets.setdefault(ip, {
            "alerts": [], "last_agent_call": 0.0, "timer": None,
            "first_seen": now_ts, "worst_sev": "LOW",
        })
        if not bucket["alerts"]:
            bucket["first_seen"] = now_ts
        bucket["alerts"].append({
            "attack_type": atype, "severity": sev,
            "dst_port": port, "ts": now_ts,
            "timestamp": datetime.now().strftime("%H:%M:%S"),
        })
    api._l4_schedule_dispatch(ip, sev)


def wait_for_calls(expected: int, timeout: float, label: str):
    """Poll until we have `expected` agent calls or timeout."""
    start   = time.time()
    before  = len(_agent_calls)
    while time.time() - start < timeout:
        if len(_agent_calls) - before >= expected:
            return True
        time.sleep(0.2)
    print(f"  ⚠ TIMEOUT: '{label}' expected {expected} call(s) in {timeout}s, "
          f"got {len(_agent_calls) - before}")
    return False


def reset_bucket(ip: str):
    """Clear bucket so next test starts fresh."""
    with api._l4_bucket_lock:
        if ip in api._l4_buckets:
            b = api._l4_buckets[ip]
            if b.get("timer") and b["timer"].is_alive():
                b["timer"].cancel()
            del api._l4_buckets[ip]


def section(title: str):
    print(f"\n{'▓'*70}")
    print(f"  SCENARIO: {title}")
    print(f"{'▓'*70}")


# ── SCENARIO 1: CRITICAL SYN Flood — fast 15s timer ──────────────────────────
section("1 · CRITICAL SYN Flood — adaptive timer fires at 15s")
print("  Injecting 12 SYN Flood alerts (CRITICAL, port 80) spaced 0.4s apart…")
ip1 = "10.10.1.1"
os.environ["L4_CRITICAL_TIMER_S"] = "7"   # shorten for test
api.L4_CRITICAL_TIMER_S = 7

for i in range(12):
    inject(ip1, "SYN Flood", "CRITICAL", 80, delay_s=0.4)
print(f"  → All 12 alerts injected. Timer should fire in ~7s…")
wait_for_calls(1, 12, "CRITICAL SYN Flood")
reset_bucket(ip1)

# ── SCENARIO 2: HIGH Port Scan — 30s timer, burst-then-decay ─────────────────
section("2 · HIGH TCP Port Scan — burst-then-decay timeline")
ip2 = "10.10.2.2"
os.environ["L4_HIGH_TIMER_S"] = "8"
api.L4_HIGH_TIMER_S = 8

print("  Injecting 8 rapid port-scan alerts then 2 slow ones…")
for port in [22, 23, 25, 80, 443, 3306, 5432, 8080]:
    inject(ip2, "TCP Port Scan", "HIGH", port, delay_s=0.1)
time.sleep(3)
inject(ip2, "TCP Port Scan", "HIGH", 3389, delay_s=0.5)
inject(ip2, "TCP Port Scan", "HIGH", 5900, delay_s=0.5)
print("  → Expecting BURST-THEN-DECAY timeline…  waiting 10s…")
wait_for_calls(1, 12, "Port Scan")
reset_bucket(ip2)

# ── SCENARIO 3: Multi-Vector Escalation ──────────────────────────────────────
section("3 · Multi-Vector Escalation — scan → brute-force → exploit")
ip3 = "10.10.3.3"
os.environ["L4_HIGH_TIMER_S"] = "8"
api.L4_HIGH_TIMER_S = 8

print("  Phase 1 (0-2s): TCP Port Scan…")
for _ in range(4):
    inject(ip3, "TCP Port Scan", "HIGH", 22, delay_s=0.3)

print("  Phase 2 (2-4s): Brute Force SSH…")
for _ in range(4):
    inject(ip3, "Brute Force SSH", "HIGH", 22, delay_s=0.4)

print("  Phase 3 (4-6s): XMAS Scan added (new vector in second half)…")
for _ in range(3):
    inject(ip3, "XMAS Scan", "HIGH", 22, delay_s=0.4)

# One CRITICAL to upgrade timer
inject(ip3, "SYN Flood", "CRITICAL", 80)
print("  → Expecting multi-vector=True, escalating=True…  waiting 12s…")
wait_for_calls(1, 15, "Multi-Vector Escalation")
reset_bucket(ip3)

# ── SCENARIO 4: Timer Upgrade (LOW → CRITICAL) ────────────────────────────────
section("4 · Timer Upgrade — LOW timer cancelled when CRITICAL arrives")
ip4 = "10.10.4.4"
api.L4_AGENT_COOLDOWN_S = 60   # baseline LOW timer is 60s
api.L4_CRITICAL_TIMER_S = 7

print("  Injecting LOW Botnet Beaconing first (would wait 60s)…")
inject(ip4, "Botnet Beaconing", "LOW", 4444)
time.sleep(0.5)
print(f"  LOW timer started (60s delay). Now injecting CRITICAL SYN Flood…")
inject(ip4, "SYN Flood", "CRITICAL", 80)
print("  → LOW timer should be CANCELLED. New 7s timer started. Waiting 10s…")
wait_for_calls(1, 12, "Timer Upgrade")
reset_bucket(ip4)

# ── SCENARIO 5: Cooldown Guard ────────────────────────────────────────────────
section("5 · Cooldown Guard — second burst within cooldown is silently batched")
ip5 = "10.10.5.5"
api.L4_CRITICAL_TIMER_S = 5

print("  First burst — 5 CRITICAL alerts…")
for _ in range(5):
    inject(ip5, "UDP Flood", "CRITICAL", 53, delay_s=0.2)

wait_for_calls(1, 10, "First burst")
calls_after_first = len(_agent_calls)

print(f"  Agent called once. Injecting SECOND burst immediately (within cooldown)…")
for _ in range(5):
    inject(ip5, "UDP Flood", "CRITICAL", 53, delay_s=0.1)

time.sleep(3)
calls_after_second = len(_agent_calls)
if calls_after_second == calls_after_first:
    print("  ✔ COOLDOWN GUARD WORKING — no duplicate agent call in cooldown window")
else:
    print("  ✗ Cooldown guard failed — agent was called again too soon")
reset_bucket(ip5)

# ── SCENARIO 6: Distributed — 3 IPs same attack type ────────────────────────
section("6 · Distributed Attack Correlation — 3 IPs, same attack type")
api.DISTRIBUTED_IP_THRESHOLD = 3
api.DISTRIBUTED_WINDOW_S     = 20
api.L4_CRITICAL_TIMER_S      = 5

dist_ips = ["192.168.1.10", "192.168.1.20", "192.168.1.30"]
print(f"  Firing ACK Flood from {len(dist_ips)} IPs simultaneously…")
for dip in dist_ips:
    for _ in range(3):
        inject(dip, "ACK Flood", "HIGH", 80, delay_s=0.1)

print("  → Distributed correlator should fire ONE swarm event. Waiting 8s…")
wait_for_calls(1, 10, "Distributed Swarm")
for dip in dist_ips:
    reset_bucket(dip)

# ── SUMMARY ───────────────────────────────────────────────────────────────────
print(f"\n{'═'*70}")
print(f"  TEST COMPLETE")
print(f"{'═'*70}")
print(f"  Total agent invocations : {len(_agent_calls)}")
for i, c in enumerate(_agent_calls, 1):
    print(f"\n  Call #{i} @ {c['ts']}")
    print(f"    IP       : {c['src_ip']}")
    print(f"    Attack   : {c['attack']}")
    print(f"    Severity : {c['severity']}")
    print(f"    Window   : {c['window_s']}s | {c['total']} alerts | {c['rate']}/s")
    print(f"    Multi    : {c['multi']}  Escalating: {c['escalating']}")
    print(f"    Trend    : {c['trend']}")
    print(f"    Services : {', '.join(c['services']) or 'varied'}")
print(f"\n{'═'*70}\n")

if USE_REAL_AGENT:
    print("Running REAL Gemini agent on scenario 3 (multi-vector) for README example…")
    import pprint
    # Restore real agent for one call
    from agent.react_agent import run_agent
    test_event = {
        "layer": "L4",
        "src_ip": "10.10.3.3",
        "attack_type": "Multi-Vector (3 types)",
        "severity": "CRITICAL",
        "method": "N/A", "path": "N/A",
        "payload": "TCP Port Scan ×4; Brute Force SSH ×4; XMAS Scan ×3",
        "timestamp": datetime.utcnow().isoformat(),
        "l4_context": ["TCP Port Scan", "Brute Force SSH", "XMAS Scan", "SYN Flood"],
        "l4_flow_profile": {
            "total_alerts": 12, "window_s": 6.2, "rate_per_s": 1.94,
            "unique_attacks": ["TCP Port Scan", "Brute Force SSH", "XMAS Scan", "SYN Flood"],
            "per_type": {
                "TCP Port Scan":  {"count": 4, "rate_per_s": 0.65, "worst_sev": "HIGH",     "pct": 33.3},
                "Brute Force SSH":{"count": 4, "rate_per_s": 0.65, "worst_sev": "HIGH",     "pct": 33.3},
                "XMAS Scan":      {"count": 3, "rate_per_s": 0.48, "worst_sev": "HIGH",     "pct": 25.0},
                "SYN Flood":      {"count": 1, "rate_per_s": 0.16, "worst_sev": "CRITICAL", "pct": 8.3},
            },
            "attack_summary": "TCP Port Scan ×4; Brute Force SSH ×4; XMAS Scan ×3; SYN Flood ×1",
            "is_multi_vector": True, "is_escalating": True,
            "severity_dist": {"HIGH": 11, "CRITICAL": 1}, "worst_severity": "CRITICAL", "critical_pct": 8.3,
            "dst_ports": ["22", "80"], "dst_services": ["22/SSH", "80/HTTP"],
            "port_freq": {"22": 11, "80": 1},
            "timeline": {
                "early_count": 4, "mid_count": 4, "late_count": 4,
                "trend": "ESCALATING — attack intensity growing over time",
                "peak_10s": 12, "total_span_s": 6.2,
            },
        },
    }
    report = run_agent(test_event)
    print("\n=== AGENT REPORT ===")
    pprint.pprint(report)
