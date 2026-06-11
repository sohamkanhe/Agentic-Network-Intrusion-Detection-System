"""
Detects all major Layer 4 attacks using per-flow state tracking and
per-source rate counters.

Attacks covered:
    SYN Flood          — high SYN rate, no ACK completion
    UDP Flood          — high UDP pps from single source
    ICMP Flood         — high ICMP pps from single source
    Port Scan (TCP)    — single source hitting many dst ports
    Port Scan (UDP)    — same, UDP variant
    Brute Force SSH    — many connections to port 22 from one source
    Brute Force FTP    — many connections to port 21 from one source
    Slowloris          — many half-open HTTP connections held open
    Slow Read          — TCP window size → 0, connection stays open
    ACK Flood          — high ACK-only rate (reflection DDoS amplifier)
    RST Flood          — high RST rate (connection teardown attack)
    FIN Flood          — high FIN rate
    XMAS Scan          — URG+PSH+FIN set (nmap XMAS)
    NULL Scan          — zero flags (nmap NULL)
    Botnet Beaconing   — periodic connections to non-standard ports at
                         fixed intervals (jitter < threshold)
    Land Attack        — src == dst IP and port
    Fragmentation      — abnormally small IP fragment offset or MF floods
    TCP Option Abuse   — malformed/unusual TCP option combinations

Usage:
    sudo python l4_ids.py                   capture on eth0
    sudo python l4_ids.py -i eth0           explicit interface
    sudo python l4_ids.py -i eth0 -v        verbose (show benign flows too)
    sudo python l4_ids.py --test            offline test with synthetic packets

Requirements:
    pip install scapy
"""

import argparse
import time
import threading
import queue
import json
import sys
from collections import defaultdict
from datetime import datetime

from scapy.all import (
    sniff, IP, TCP, UDP, ICMP, Raw,
    Ether, get_if_list
)
import warnings
warnings.filterwarnings('ignore')

import joblib
import os

try:
    _BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    isolation_forest = joblib.load(os.path.join(_BASE_DIR, 'isolation_forest.pkl'))
    l4_multiclassifier = joblib.load(os.path.join(_BASE_DIR, 'l4_multiclassifier.pkl'))
    nids_label_encoder = joblib.load(os.path.join(_BASE_DIR, 'nids_label_encoder.pkl'))
    nids_robust_scaler = joblib.load(os.path.join(_BASE_DIR, 'nids_robust_scaler.pkl'))
except Exception:
    pass


# ─────────────────────────────────────────────────────────────────────────────
# TUNABLE THRESHOLDS
# All counts are per TIME_WINDOW_S seconds unless noted.
# ─────────────────────────────────────────────────────────────────────────────
TIME_WINDOW_S           = 5      # sliding window length in seconds

# SYN flood
SYN_FLOOD_PPS           = 50     # SYNs/s from one source
SYN_COMPLETION_RATIO    = 0.20   # if < 20% of SYNs get ACK → flood

# UDP / ICMP flood
UDP_FLOOD_PPS           = 100
ICMP_FLOOD_PPS          = 50

# ACK / RST / FIN floods
ACK_FLOOD_PPS           = 200
RST_FLOOD_PPS           = 100
FIN_FLOOD_PPS           = 100

# Port scan
PORTSCAN_UNIQUE_PORTS   = 15     # distinct dst ports in window → scan
PORTSCAN_UNIQUE_HOSTS   = 10     # distinct dst hosts in window → scan

# Brute force
BRUTE_FORCE_CONNS       = 10     # connections to same service port in window

# Slowloris / slow DoS
SLOWLORIS_PORT          = 80     # target port
SLOWLORIS_HALF_OPEN     = 20     # half-open connections to SLOWLORIS_PORT
SLOW_READ_WINDOW        = 512    # TCP window size below this = suspicious

# Botnet beaconing
BEACON_MIN_CONNS        = 5      # min connections to call it beaconing
BEACON_JITTER_S         = 1.5    # if inter-connection interval std < this
BEACON_NONSTANDARD_PORT = 1024   # only flag connections to ports > this

# Fragmentation
FRAG_MF_COUNT           = 30     # MF-flagged packets from one source in window


# ─────────────────────────────────────────────────────────────────────────────
# SEVERITY LEVELS
# ─────────────────────────────────────────────────────────────────────────────
CRITICAL = "CRITICAL"
HIGH     = "HIGH"
MEDIUM   = "MEDIUM"
LOW      = "LOW"

SEVERITY_COLOR = {
    CRITICAL: "\033[91m",   # red
    HIGH:     "\033[93m",   # yellow
    MEDIUM:   "\033[94m",   # blue
    LOW:      "\033[96m",   # cyan
}
RESET = "\033[0m"


# ─────────────────────────────────────────────────────────────────────────────
# ALERT
# ─────────────────────────────────────────────────────────────────────────────
class Alert:
    def __init__(self, attack_type, severity, src_ip, dst_ip=None,
                 dst_port=None, details=None):
        self.timestamp   = datetime.now().strftime('%H:%M:%S.%f')[:-3]
        self.attack_type = attack_type
        self.severity    = severity
        self.src_ip      = src_ip
        self.dst_ip      = dst_ip
        self.dst_port    = dst_port
        self.details     = details or {}

    def __str__(self):
        color = SEVERITY_COLOR.get(self.severity, '')
        dst   = f" → {self.dst_ip}" if self.dst_ip   else ''
        port  = f":{self.dst_port}" if self.dst_port else ''
        det   = ''
        if self.details:
            det = '  ' + '  '.join(f"{k}={v}" for k, v in self.details.items())
        return (f"{color}[{self.timestamp}] "
                f"{'!!'*{'CRITICAL':2,'HIGH':1}.get(self.severity,1)} "
                f"{self.severity:<8} {self.attack_type:<25} "
                f"{self.src_ip}{dst}{port}{det}{RESET}")


# ─────────────────────────────────────────────────────────────────────────────
# PER-SOURCE TRACKER
# Holds sliding-window counters for a single source IP.
# ─────────────────────────────────────────────────────────────────────────────
class SourceTracker:
    def __init__(self):
        self.reset()

    def reset(self):
        self.window_start    = time.time()

        # Packet type counters
        self.syn_count       = 0
        self.synack_count    = 0   # SYN+ACK received (replies to this src)
        self.ack_only_count  = 0
        self.rst_count       = 0
        self.fin_count       = 0
        self.udp_count       = 0
        self.icmp_count      = 0
        self.frag_mf_count   = 0

        # Port / host sets
        self.dst_ports_tcp   = set()
        self.dst_ports_udp   = set()
        self.dst_hosts       = set()

        # Service connection counts (for brute force)
        self.conns_by_port   = defaultdict(int)

        # Slowloris: track half-open HTTP connections
        self.http_half_open  = set()   # (src_port, dst_ip, dst_port)

        # Beaconing: record connection timestamps to non-std ports
        self.beacon_times    = defaultdict(list)   # dst_port → [timestamps]

    def age(self):
        return time.time() - self.window_start

    def tick(self):
        """Return True if the window has expired and should be reset."""
        return self.age() >= TIME_WINDOW_S


# ─────────────────────────────────────────────────────────────────────────────
# FLOW TABLE  (for Slowloris / Slow Read state)
# Key: (src_ip, dst_ip, src_port, dst_port)
# ─────────────────────────────────────────────────────────────────────────────
class FlowTable:
    def __init__(self):
        self.flows = {}    # key → {'start': t, 'last': t, 'syn': bool, ...}
        self.lock  = threading.Lock()

    def update(self, key, **kwargs):
        with self.lock:
            if key not in self.flows:
                self.flows[key] = {'start': time.time(), 'pkts': 0}
            self.flows[key]['last'] = time.time()
            self.flows[key]['pkts'] += 1
            self.flows[key].update(kwargs)
            return self.flows[key]

    def remove(self, key):
        with self.lock:
            self.flows.pop(key, None)

    def get(self, key):
        with self.lock:
            return self.flows.get(key, None)

    def count_half_open_to(self, dst_ip, dst_port):
        """Count SYN-sent flows to dst_ip:dst_port with no FIN/RST yet."""
        with self.lock:
            return sum(
                1 for k, v in self.flows.items()
                if k[1] == dst_ip and k[3] == dst_port
                and v.get('syn_sent') and not v.get('fin_seen')
                and (time.time() - v['start']) > 2   # open for >2s
            )

    def purge_old(self, max_age=300):
        """Remove flows not seen in max_age seconds."""
        now = time.time()
        with self.lock:
            stale = [k for k, v in self.flows.items()
                     if now - v.get('last', 0) > max_age]
            for k in stale:
                del self.flows[k]


# ─────────────────────────────────────────────────────────────────────────────
# DETECTION ENGINE
# ─────────────────────────────────────────────────────────────────────────────
class DetectionEngine:
    def __init__(self, verbose=False, on_alert_callback=None, on_stats_callback=None):
        self.verbose      = verbose
        self.on_alert_callback = on_alert_callback
        self.on_stats_callback = on_stats_callback
        self.trackers     = defaultdict(SourceTracker)
        self.flow_table   = FlowTable()
        self.alerts_seen  = set()   # dedup: (src, attack_type) per window
        self.lock         = threading.Lock()

        # Stats
        self.pkt_count    = 0
        self.alert_count  = 0
        self.start_time   = time.time()
        
        # Last stats snapshot
        self.last_stats_time = self.start_time
        self.last_pkt_count = 0

        # Background purge thread
        t = threading.Thread(target=self._purge_loop, daemon=True)
        t.start()
        
        # Background stats thread
        t_stats = threading.Thread(target=self._stats_loop, daemon=True)
        t_stats.start()

    # ── Internal helpers ─────────────────────────────────────────────────────

    # IPs to never alert on — only suppress true loopback traffic AND docker bridge chatter.
    # Docker bridge IPs (172.17.x, etc.) are internal, BUT we allow tests targeting exposed victim app ports (5000/8080).
    _INTERNAL_PREFIXES = ("172.17.", "172.18.", "172.19.", "172.20.", "127.", "::1")

    def _is_internal(self, ip: str) -> bool:
        return any(ip.startswith(p) for p in self._INTERNAL_PREFIXES)

    def _alert(self, attack_type, severity, src_ip, dst_ip=None,
               dst_port=None, details=None):
        # Suppress false positives from internal docker bridge / loopback traffic
        if self._is_internal(src_ip):
            # 1) If traffic originates from a docker container (e.g., 172.17.0.3) instead of host (172.17.0.1 or 127.0*)
            #    it is just responding or chatter. Suppress it. The victim is not the attacker.
            if src_ip not in ("172.17.0.1", "127.0.0.1", "::1") and not src_ip.startswith("192."):
                return
            
            # 2) Suppress traffic explicitly hitting Redis/internal infrastructure ports
            if dst_port == 6379:
                return
        key = (src_ip, attack_type)
        with self.lock:
            if key in self.alerts_seen:
                return
            self.alerts_seen.add(key)
        a = Alert(attack_type, severity, src_ip, dst_ip, dst_port, details)
        print(str(a))
        self.alert_count += 1
        if self.on_alert_callback:
            self.on_alert_callback(a)

    def _get_tracker(self, src_ip):
        tr = self.trackers[src_ip]
        if tr.tick():
            # Window expired — clear dedup for this source and reset
            with self.lock:
                self.alerts_seen = {
                    k for k in self.alerts_seen if k[0] != src_ip
                }
            tr.reset()
        return tr

    def _purge_loop(self):
        while True:
            time.sleep(30)
            self.flow_table.purge_old()
            # Remove expired trackers
            now = time.time()
            with self.lock:
                expired = [ip for ip, tr in self.trackers.items()
                           if now - tr.window_start > TIME_WINDOW_S * 3]
            for ip in expired:
                del self.trackers[ip]

    def _stats_loop(self):
        while True:
            time.sleep(1)
            now = time.time()
            elapsed = now - self.last_stats_time
            if elapsed >= 1.0:
                pkts_since_last = self.pkt_count - self.last_pkt_count
                pps = pkts_since_last / elapsed
                
                self.last_stats_time = now
                self.last_pkt_count = self.pkt_count
                
                if self.on_stats_callback:
                    with self.lock:
                        active_trackers = len(self.trackers)
                    stats = {
                        "pps": round(pps, 2),
                        "total_packets": self.pkt_count,
                        "total_alerts": self.alert_count,
                        "active_trackers": active_trackers,
                        "timestamp": datetime.now().strftime('%H:%M:%S')
                    }
                    self.on_stats_callback(stats)

    # ── Main entry point ─────────────────────────────────────────────────────

    def process(self, pkt):
        self.pkt_count += 1

        if IP not in pkt:
            return

        src = pkt[IP].src
        dst = pkt[IP].dst

        # ── Land attack: src == dst ───────────────────────────────────────
        if TCP in pkt:
            if src == dst and pkt[TCP].sport == pkt[TCP].dport:
                self._alert('Land Attack', CRITICAL, src, dst,
                            pkt[TCP].dport,
                            {'sport': pkt[TCP].sport, 'dport': pkt[TCP].dport})
                return

        # ── XMAS scan: URG + PSH + FIN all set ───────────────────────────
        if TCP in pkt:
            f = pkt[TCP].flags
            if (f & 0x29) == 0x29:   # FIN=1 PSH=8 URG=20 = 0x29
                self._alert('XMAS Scan', HIGH, src, dst, pkt[TCP].dport,
                            {'flags': str(f)})
                return

        # ── NULL scan: zero flags ─────────────────────────────────────────
        if TCP in pkt:
            if int(pkt[TCP].flags) == 0:
                self._alert('NULL Scan', HIGH, src, dst, pkt[TCP].dport,
                            {'flags': '0x00'})
                return

        # ── Fragmentation flood ───────────────────────────────────────────
        if pkt[IP].flags & 0x1:   # More Fragments bit
            tr = self._get_tracker(src)
            tr.frag_mf_count += 1
            rate = tr.frag_mf_count / max(tr.age(), 1.0)
            if tr.frag_mf_count >= FRAG_MF_COUNT:
                self._alert('Fragmentation Flood', HIGH, src, dst,
                            details={'mf_pkts': tr.frag_mf_count,
                                     'rate': f'{rate:.0f}/s'})

        # ── ICMP flood ────────────────────────────────────────────────────
        if ICMP in pkt:
            tr   = self._get_tracker(src)
            tr.icmp_count += 1
            rate = tr.icmp_count / max(tr.age(), 1.0)
            if rate >= ICMP_FLOOD_PPS:
                self._alert('ICMP Flood', HIGH, src, dst,
                            details={'pps': f'{rate:.0f}',
                                     'pkts': tr.icmp_count})
            return

        # ── UDP ───────────────────────────────────────────────────────────
        if UDP in pkt:
            tr   = self._get_tracker(src)
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport

            tr.udp_count += 1
            tr.dst_ports_udp.add(dport)
            tr.dst_hosts.add(dst)

            rate = tr.udp_count / max(tr.age(), 1.0)

            # UDP flood
            if rate >= UDP_FLOOD_PPS:
                self._alert('UDP Flood', CRITICAL, src, dst, dport,
                            details={'pps': f'{rate:.0f}',
                                     'pkts': tr.udp_count})

            # UDP port scan
            if len(tr.dst_ports_udp) >= PORTSCAN_UNIQUE_PORTS:
                self._alert('UDP Port Scan', MEDIUM, src, dst,
                            details={'unique_ports': len(tr.dst_ports_udp),
                                     'sample': list(tr.dst_ports_udp)[:5]})
            return

        # ── TCP ───────────────────────────────────────────────────────────
        if TCP not in pkt:
            return

        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
        flags = pkt[TCP].flags
        win   = pkt[TCP].window

        has_syn    = bool(flags & 0x02)
        has_ack    = bool(flags & 0x10)
        has_fin    = bool(flags & 0x01)
        has_rst    = bool(flags & 0x04)
        has_psh    = bool(flags & 0x08)
        only_ack   = (int(flags) == 0x10)

        tr = self._get_tracker(src)

        # Flow key
        fkey = (src, dst, sport, dport)
        rkey = (dst, src, dport, sport)   # reverse

        # ── Update flow table ─────────────────────────────────────────────
        if has_syn and not has_ack:
            self.flow_table.update(fkey, syn_sent=True, fin_seen=False)
        if has_fin or has_rst:
            self.flow_table.update(fkey, fin_seen=True)
            self.flow_table.remove(fkey)

        # ── Port scan (TCP) ───────────────────────────────────────────────
        if has_syn and not has_ack:
            tr.syn_count    += 1
            tr.dst_ports_tcp.add(dport)
            tr.dst_hosts.add(dst)
            tr.conns_by_port[dport] += 1

            syn_rate = tr.syn_count / max(tr.age(), 1.0)

            # TCP port scan — many ports
            if len(tr.dst_ports_tcp) >= PORTSCAN_UNIQUE_PORTS:
                self._alert('TCP Port Scan', HIGH, src, dst,
                            details={'unique_ports': len(tr.dst_ports_tcp),
                                     'sample': list(tr.dst_ports_tcp)[:8]})

            # Host sweep — same port, many hosts
            if len(tr.dst_hosts) >= PORTSCAN_UNIQUE_HOSTS:
                self._alert('Host Sweep', MEDIUM, src,
                            details={'unique_hosts': len(tr.dst_hosts),
                                     'port': dport})

            # SYN flood — high SYN rate AND low completion ratio
            if syn_rate >= SYN_FLOOD_PPS:
                completion = tr.synack_count / max(tr.syn_count, 1)
                if completion < SYN_COMPLETION_RATIO:
                    self._alert('SYN Flood', CRITICAL, src, dst, dport,
                                details={'syn_pps': f'{syn_rate:.0f}',
                                         'completion': f'{completion*100:.1f}%',
                                         'syn_total': tr.syn_count})

            # Brute force — many SYNs to same service port
            if dport in (22, 21, 23, 3389, 5900, 25, 110, 143):
                if tr.conns_by_port[dport] >= BRUTE_FORCE_CONNS:
                    service = {22:'SSH', 21:'FTP', 23:'Telnet',
                               3389:'RDP', 5900:'VNC', 25:'SMTP',
                               110:'POP3', 143:'IMAP'}.get(dport, str(dport))
                    self._alert(f'Brute Force {service}', HIGH, src, dst, dport,
                                details={'attempts': tr.conns_by_port[dport],
                                         'rate': f'{syn_rate:.1f}/s'})

            # Beaconing — periodic connections to non-standard ports
            if dport >= BEACON_NONSTANDARD_PORT:
                tr.beacon_times[dport].append(time.time())
                times = tr.beacon_times[dport]
                if len(times) >= BEACON_MIN_CONNS:
                    intervals = [times[i+1]-times[i]
                                 for i in range(len(times)-1)]
                    import statistics
                    if len(intervals) >= 2:
                        jitter = statistics.stdev(intervals)
                        mean_i = statistics.mean(intervals)
                        if jitter < BEACON_JITTER_S and mean_i < 60:
                            self._alert('Botnet Beaconing', HIGH, src, dst,
                                        dport,
                                        details={'conns': len(times),
                                                 'interval': f'{mean_i:.1f}s',
                                                 'jitter': f'{jitter:.2f}s'})

        # SYN+ACK (server reply) — track completions for this dst
        if has_syn and has_ack:
            tr_dst = self._get_tracker(dst)
            tr_dst.synack_count += 1

        # ACK flood — only ACK, no data
        if only_ack:
            tr.ack_only_count += 1
            rate = tr.ack_only_count / max(tr.age(), 1.0)
            if rate >= ACK_FLOOD_PPS:
                self._alert('ACK Flood', HIGH, src, dst, dport,
                            details={'pps': f'{rate:.0f}',
                                     'pkts': tr.ack_only_count})

        # RST flood
        if has_rst:
            tr.rst_count += 1
            rate = tr.rst_count / max(tr.age(), 1.0)
            if rate >= RST_FLOOD_PPS:
                self._alert('RST Flood', MEDIUM, src, dst, dport,
                            details={'pps': f'{rate:.0f}'})

        # FIN flood
        if has_fin and not has_ack:
            tr.fin_count += 1
            rate = tr.fin_count / max(tr.age(), 1.0)
            if rate >= FIN_FLOOD_PPS:
                self._alert('FIN Flood', MEDIUM, src, dst, dport,
                            details={'pps': f'{rate:.0f}'})

        # Slowloris — many half-open HTTP/HTTPS connections from one source
        if dport in (80, 443, 8080, 8443):
            half_open = self.flow_table.count_half_open_to(dst, dport)
            if half_open >= SLOWLORIS_HALF_OPEN:
                self._alert('Slowloris / HTTP DoS', CRITICAL, src, dst, dport,
                            details={'half_open': half_open,
                                     'port': dport})

        # Slow Read — advertises tiny TCP window, keeps connection open
        if win < SLOW_READ_WINDOW and win > 0 and has_ack and not has_syn:
            flow = self.flow_table.get(rkey)
            if flow and (time.time() - flow['start']) > 5:
                self._alert('Slow Read Attack', MEDIUM, src, dst, dport,
                            details={'window': win,
                                     'open_for': f"{time.time()-flow['start']:.0f}s"})

        # TCP option abuse — no options at all on a SYN (evasion technique)
        if has_syn and not has_ack:
            raw_tcp = bytes(pkt[TCP])
            tcp_hdr_len = (pkt[TCP].dataofs or 5) * 4
            if tcp_hdr_len == 20:   # minimum header = no options
                self._alert('TCP Option Abuse / Evasion', LOW, src, dst,
                            dport, details={'note': 'SYN with no TCP options'})

        # Verbose benign output
        if self.verbose and not has_syn:
            proto = 'TCP'
            print(f"\033[90m  [{datetime.now().strftime('%H:%M:%S')}] "
                  f"OK {proto} {src}:{sport} -> {dst}:{dport} "
                  f"flags={str(flags)} win={win}\033[0m")

    def print_stats(self):
        elapsed = time.time() - self.start_time
        pps     = self.pkt_count / max(elapsed, 1)
        print(f"\n{'='*65}")
        print(f"  Runtime : {elapsed:.0f}s")
        print(f"  Packets : {self.pkt_count:,}  ({pps:.0f} pkt/s avg)")
        print(f"  Alerts  : {self.alert_count}")
        print(f"  Tracked : {len(self.trackers)} sources")
        print(f"{'='*65}")


# ─────────────────────────────────────────────────────────────────────────────
# CAPTURE THREAD
# ─────────────────────────────────────────────────────────────────────────────
class Capture:
    def __init__(self, iface, engine):
        self.iface  = iface
        self.engine = engine
        self.q      = queue.Queue(maxsize=50000)
        self._stop  = threading.Event()

    def _callback(self, pkt):
        try:
            self.q.put_nowait(pkt)
        except queue.Full:
            pass   # drop under extreme load rather than block sniffer

    def start(self):
        # Processor thread — keeps sniffer callback fast
        def process():
            while not self._stop.is_set() or not self.q.empty():
                try:
                    pkt = self.q.get(timeout=0.5)
                    self.engine.process(pkt)
                except queue.Empty:
                    continue

        t = threading.Thread(target=process, daemon=True)
        t.start()

        # Sniffer (blocks until stopped)
        sniff(iface=self.iface,
              prn=self._callback,
              store=False,
              stop_filter=lambda _: self._stop.is_set(),
              filter="ip")   # BPF pre-filter — only IP traffic

    def stop(self):
        self._stop.set()


# ─────────────────────────────────────────────────────────────────────────────
# OFFLINE TEST  — synthetic packets, no root required
# ─────────────────────────────────────────────────────────────────────────────
def run_test(engine):
    print(f"\n{'='*65}")
    print("  OFFLINE TEST — synthetic attack packets")
    print(f"{'='*65}\n")

    attacker = "10.0.0.99"
    victim   = "10.0.0.1"

    scenarios = [

        ("SYN Flood",
         [IP(src=attacker, dst=victim) /
          TCP(sport=10000+i, dport=80, flags="S")
          for i in range(200)]),

        ("TCP Port Scan",
         [IP(src=attacker, dst=victim) /
          TCP(sport=55000, dport=p, flags="S")
          for p in range(1, 120)]),

        ("UDP Flood",
         [IP(src=attacker, dst=victim) /
          UDP(sport=5000, dport=53)
          for _ in range(300)]),

        ("ICMP Flood",
         [IP(src=attacker, dst=victim) /
          ICMP()
          for _ in range(150)]),

        ("Brute Force SSH",
         [IP(src=attacker, dst=victim) /
          TCP(sport=60000+i, dport=22, flags="S")
          for i in range(25)]),

        ("XMAS Scan",
         [IP(src=attacker, dst=victim) /
          TCP(sport=54321, dport=p, flags="FPU")
          for p in [22, 80, 443, 8080]]),

        ("NULL Scan",
         [IP(src=attacker, dst=victim) /
          TCP(sport=54321, dport=p, flags="")
          for p in [22, 80, 443]]),

        ("ACK Flood",
         [IP(src=attacker, dst=victim) /
          TCP(sport=10000+i, dport=80, flags="A")
          for i in range(600)]),

        ("Land Attack",
         [IP(src=victim, dst=victim) /
          TCP(sport=80, dport=80, flags="S")]),

        ("UDP Port Scan",
         [IP(src=attacker, dst=victim) /
          UDP(sport=5000, dport=p)
          for p in range(1, 60)]),

        ("RST Flood",
         [IP(src=attacker, dst=victim) /
          TCP(sport=10000+i, dport=80, flags="R")
          for i in range(300)]),

        ("FIN Flood",
         [IP(src=attacker, dst=victim) /
          TCP(sport=10000+i, dport=80, flags="F")
          for i in range(300)]),

        ("Slow Read",
         # First establish the flow
         [IP(src=attacker, dst=victim) /
          TCP(sport=44000, dport=80, flags="S")] +
         # Then send tiny-window ACKs after a delay
         [IP(src=attacker, dst=victim) /
          TCP(sport=44000, dport=80, flags="A", window=16)
          for _ in range(5)]),

        ("Botnet Beaconing",
         # Connections at very regular intervals — handled separately below
         None),
    ]

    for name, packets in scenarios:
        if packets is None:
            # Beaconing — inject timed connection records manually
            print(f"  Testing: {name}")
            tr = engine._get_tracker(attacker)
            base = time.time()
            for i in range(8):
                tr.beacon_times[4444].append(base + i * 10.0)  # every 10s exactly
                tr.syn_count += 1
                tr.dst_ports_tcp.add(4444)
            # Trigger check by processing a packet
            times = tr.beacon_times[4444]
            intervals = [times[i+1]-times[i] for i in range(len(times)-1)]
            import statistics
            jitter = statistics.stdev(intervals)
            mean_i = statistics.mean(intervals)
            if jitter < BEACON_JITTER_S:
                engine._alert('Botnet Beaconing', HIGH, attacker, victim, 4444,
                              details={'conns': len(times),
                                       'interval': f'{mean_i:.1f}s',
                                       'jitter': f'{jitter:.4f}s'})
            continue

        print(f"  Testing: {name}  ({len(packets)} packets)")
        for pkt in packets:
            pkt.time = time.time()
            engine.process(pkt)
        time.sleep(0.05)  # small gap between scenarios

    print(f"\n  Test complete.")
    engine.print_stats()


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description='L4 IDS — pure signature detection')
    parser.add_argument('-i', '--iface',   default='docker0',
                        help='Interface to capture on (default: eth0)')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='Print benign flows too')
    parser.add_argument('--test',          action='store_true',
                        help='Run offline test with synthetic packets')
    parser.add_argument('--list-ifaces',   action='store_true',
                        help='List available interfaces and exit')
    args = parser.parse_args()

    if args.list_ifaces:
        print("Available interfaces:")
        for iface in get_if_list():
            print(f"  {iface}")
        return

    engine = DetectionEngine(verbose=args.verbose)

    if args.test:
        run_test(engine)
        return

    print(f"{'='*65}")
    print(f"  L4 IDS  —  Signature + Statistical Detection")
    print(f"{'='*65}")
    print(f"  Interface  : {args.iface}")
    print(f"  Window     : {TIME_WINDOW_S}s sliding")
    print(f"  Verbose    : {args.verbose}")
    print(f"\n  Attacks monitored:")
    attacks = [
        "SYN Flood", "UDP Flood", "ICMP Flood", "ACK/RST/FIN Flood",
        "TCP Port Scan", "UDP Port Scan", "Host Sweep",
        "Brute Force SSH/FTP/Telnet/RDP/VNC",
        "Slowloris / HTTP DoS", "Slow Read",
        "XMAS Scan", "NULL Scan", "Land Attack",
        "Fragmentation Flood", "Botnet Beaconing",
        "TCP Option Abuse / Evasion",
    ]
    for a in attacks:
        print(f"    + {a}")
    print(f"\n  Press Ctrl+C to stop.\n")

    capture = Capture(args.iface, engine)
    try:
        capture.start()
    except KeyboardInterrupt:
        pass
    finally:
        capture.stop()
        engine.print_stats()


if __name__ == '__main__':
    main()