# VANGUARD — Agentic Network Intrusion Prevention System (NIPS)

> An autonomous, multi-layer defense platform combining L4 packet-level detection, L7 behavioral analysis, AI-driven incident response, and a deceptive honeypot layer — all visualized in a real-time React dashboard.

---

## Table of Contents

1. [System Architecture](#1-system-architecture)
2. [Prerequisites](#2-prerequisites)
3. [Step-by-Step Setup](#3-step-by-step-setup)
4. [Running the Project](#4-running-the-project)
5. [Sending Test Traffic — L7 (HTTP)](#5-sending-test-traffic--l7-http)
6. [L4 Attack Simulation — Commands & Agent Testing](#6-l4-attack-simulation--commands--agent-testing)
7. [Dashboard Guide — Reading the Results](#7-dashboard-guide--reading-the-results)
8. [API Reference](#8-api-reference)
9. [Configuration](#9-configuration)
10. [Troubleshooting](#10-troubleshooting)

---

## 1. System Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         VANGUARD NIPS                               │
│                                                                     │
│  External Traffic                                                   │
│       │                                                             │
│       ▼                                                             │
│  ┌──────────────────────────────────────────┐                       │
│  │         L7 Reverse Proxy  :8080           │                      │
│  │   ┌──────────────────────────────────┐   │                       │
│  │   │  Behavioral Scoring Engine       │   │                       │
│  │   │  (14-feature vector per session) │   │                       │
│  │   └──────────────────────────────────┘   │                       │
│  │         │                │               │                       │
│  │    score < 70       score ≥ 70           │                       │
│  │         │                │               │                       │
│  │         ▼                ▼               │                       │
│  │  :5000 Victim App   :8888 Honeypot       │                       │
│  └──────────────────────────────────────────┘                       │
│                                                                     │
│  ┌──────────────────────────────────────────┐                       │
│  │   L4 Passive NIDS (Scapy on docker0)     │                       │
│  │   SYN Flood / Port Scan / DDoS / etc.    │                       │
│  └──────────────────────────────────────────┘                       │
│                                                                     │
│  ┌──────────────────────────────────────────┐                       │
│  │   ReAct AI Agent (Groq / LLaMA 3)        │                       │
│  │   Threat analysis → BLOCK / DECEIVE      │                       │
│  └──────────────────────────────────────────┘                       │
│                                                                     │
│  ┌──────────────────────────────────────────┐                       │
│  │   FastAPI Backend :8000                  │                       │
│  │   WebSocket /ws/stream → React Frontend  │                       │
│  └──────────────────────────────────────────┘                       │
│                                                                     │
│  ┌──────────────────────────────────────────┐                       │
│  │   Redis :6379 — Cross-layer threat bus   │                       │
│  └──────────────────────────────────────────┘                       │
└─────────────────────────────────────────────────────────────────────┘
```

### Components

| Component | Port | Description |
|-----------|------|-------------|
| **Victim App** | `:5000` | Flask target application (Docker container) |
| **Redis** | `:6379` | Cross-layer threat intelligence bus (Docker) |
| **NIPS API** | `:8000` | FastAPI backend — WebSocket hub, agent orchestrator |
| **L7 Proxy** | `:8080` | Transparent reverse proxy with behavioral scoring |
| **Honeypot** | `:8888` | Deceptive Flask app for attacker telemetry |
| **React UI** | `:5173` | Real-time dashboard (dev) |

---

## 2. Prerequisites

| Requirement | Version | Purpose |
|-------------|---------|---------|
| **Python** | 3.10+ | Backend NIPS API |
| **Node.js** | 18+ | React dashboard |
| **Docker + Compose** | Latest | Victim app + Redis |
| **Groq API Key** | — | AI agent (optional — runs without it) |

```bash
# Verify tools
python3 --version
node --version
docker --version
docker compose version
```

---

## 3. Step-by-Step Setup

### 3.1 Clone and navigate

```bash
git clone https://github.com/sohamkanhe/Agentic-Network-Intrusion-Detection-System.git
cd nids
```

### 3.2 Set up the Python virtual environment

```bash
cd be
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 3.3 Configure environment variables

```bash
cp .env.example .env    # if .env.example exists, else edit .env directly
```

Edit `be/.env`:

```env
# AI Agent (optional — system works without this)
GROQ_API_KEY=your_groq_api_key_here

# Proxy routing
PROXY_PORT=8080
BACKEND_URL=http://localhost:5000
HONEYPOT_URL=http://localhost:8888
HONEYPOT_PORT=8888

# L4 thresholds (optional tuning)
L4_AGENT_COOLDOWN_S=60
DISTRIBUTED_IP_THRESHOLD=3
DISTRIBUTED_WINDOW_S=30
```

### 3.4 Install frontend dependencies

```bash
cd ../client
npm install
```

---

## 4. Running the Project

You need **three terminal windows** (plus Docker running in the background).

### Terminal 1 — Docker (Victim App + Redis)

```bash
cd nids
docker compose up -d
docker compose ps   # verify both containers are "Up"
```

Expected output:
```
NAME              STATUS
vanguard_redis    Up
vanguard_victim   Up
```

### Terminal 2 — NIPS Backend API

> **Note:** The L4 NIDS layer uses Scapy to sniff packets on the `docker0` interface and requires **root privileges** for packet capture. Without root it falls back to test mode automatically.

**Option A — Full mode (requires sudo, recommended for real packet capture):**
```bash
cd nids/be
source venv/bin/activate
sudo -E venv/bin/python -m uvicorn api:app --host 0.0.0.0 --port 8000
```

**Option B — Test mode (no root needed, uses synthetic attack packets):**
```bash
cd nids/be
source venv/bin/activate
NIDS_TEST_MODE=1 python -m uvicorn api:app --host 0.0.0.0 --port 8000
```

You should see:
```
INFO:     Application startup complete.
INFO:     Uvicorn running on http://0.0.0.0:8000
09:29:15 [PROXY] INFO — [Proxy] Started on 0.0.0.0:8080 → http://localhost:5000
09:29:15 [PROXY] INFO — [Honeypot] Running on 0.0.0.0:8888
```

### Terminal 3 — React Dashboard

```bash
cd nids/client
npm run dev
```

Open **http://localhost:5173** in your browser.

---

## 5. Sending Test Traffic — L7 (HTTP)

Once everything is running, use these commands to generate traffic through the proxy:

### 5.1 Normal traffic (clean session)

```bash
# Browse through the proxy — this should be ALLOWED and forwarded to :5000
curl http://localhost:8080/
curl http://localhost:8080/products
curl -X POST http://localhost:8080/login -d "username=alice&password=secret"
```

### 5.2 Suspicious traffic (probing behavior)

```bash
# Repeated endpoint hits — raises behavioral score
for i in {1..20}; do curl -s http://localhost:8080/ > /dev/null; done
```

### 5.3 Attack traffic (hostile — triggers honeypot redirect)

```bash
# SQL injection probe
curl "http://localhost:8080/search?q=1' OR '1'='1"

# Path traversal
curl "http://localhost:8080/../../etc/passwd"

# Admin panel enumeration
for path in /admin /admin/login /wp-admin /.env /config; do
    curl -s http://localhost:8080$path > /dev/null
done

# Brute force simulation
for i in {1..15}; do
    curl -s -X POST http://localhost:8080/login \
        -d "username=admin&password=pass$i" > /dev/null
done
```

### 5.4 Direct L7 API injection (bypass proxy, test agent)

```bash
# Inject an L7 alert directly and trigger the AI agent
curl -X POST http://localhost:8000/agent/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "src_ip": "192.168.1.100",
    "attack_type": "SQL Injection",
    "severity": "CRITICAL",
    "path": "/login",
    "method": "POST",
    "payload": "1'\''OR 1=1--"
  }'
```

### 5.5 Honeypot interaction (after redirect)

After an attacker session is redirected to `:8888`, interact with the honeypot directly:

```bash
curl http://localhost:8888/admin
curl http://localhost:8888/shell
curl -X POST http://localhost:8888/shell -d "cmd=ls -la /etc"
curl -X POST http://localhost:8888/login -d "username=root&password=toor"
```

---

## 6. L4 Attack Simulation — Commands & Agent Testing

> **Prerequisites:** `hping3`, `nmap`, and optionally `netcat (nc)` must be installed. The backend must be running in **full mode** (with `sudo`) so Scapy can sniff packets.

```bash
# Install tools (Ubuntu/Debian)
sudo apt-get install -y hping3 nmap netcat-openbsd
```

Watch the backend terminal for `[L4 Aggregator]` lines as you run each scenario — they confirm detection and show what the agent receives.

---

### 6.1 SYN Flood — CRITICAL, 15-second agent dispatch

```bash
# Full rate SYN flood targeting port 80 — agent triggers in ~15s
sudo hping3 -S --flood -V -p 80 127.0.0.1

# Alternative: nmap aggressive SYN scan (lower rate, still detected)
sudo nmap -sS -p 80 --min-rate 5000 127.0.0.1
```

**Expected output in backend terminal:**
```
[L4 Aggregator] 127.0.0.1: SYN Flood | N alerts in 7s | severity=CRITICAL
[Agent] firewall_block(127.0.0.1, 60) → incident logged
```

**Watch in dashboard:** L4 Threat Logs → alerts stream in real-time. AI Agent tab → incident report appears after ~15s.

---

### 6.2 UDP Flood — HIGH severity

```bash
# hping3 UDP flood on port 53
sudo hping3 --udp -p 53 --flood 127.0.0.1

# Python-based UDP blaster (no root required)
python3 -c "
import socket, random
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(5000):
    s.sendto(b'A'*512, ('127.0.0.1', random.randint(1, 65535)))
print('Done')
"
```

---

### 6.3 ICMP / Ping Flood — MEDIUM severity

```bash
# Kernel-level flood — ctrl+c to stop
sudo ping -f -s 65507 127.0.0.1

# hping3 ICMP variant
sudo hping3 --icmp --flood 127.0.0.1
```

---

### 6.4 TCP Port Scan / Reconnaissance — HIGH, 30-second dispatch

```bash
# Full service enumeration across all 65535 ports
sudo nmap -sS -T5 -p- 127.0.0.1

# Aggressive scan with OS/version detection
nmap -A -T4 -p 1-10000 127.0.0.1

# Stealthy FIN scan (bypass basic filters)
sudo nmap -sF -T3 -p 22,80,443,3306 127.0.0.1

# XMAS scan
sudo nmap -sX -T4 127.0.0.1
```

**The `dst_services` field in the agent prompt will map each port to its service name** (e.g., `22/SSH`, `3306/MySQL`, `5432/PostgreSQL`).

---

### 6.5 SSH Brute Force — HIGH severity

```bash
# Rapid SSH login attempts (triggers Brute Force SSH detection)
for i in $(seq 1 50); do
    ssh -o StrictHostKeyChecking=no -o ConnectTimeout=1 \
        -p 22 baduser@127.0.0.1 2>/dev/null &
done
wait
```

---

### 6.6 Multi-Vector Attack — CRITICAL, escalating response

Combine multiple techniques to trigger `is_multi_vector=True` in the aggregator:

```bash
# Terminal 1: port scan
sudo nmap -sS -T5 -p 1-1000 127.0.0.1 &

# Terminal 2: SSH brute force
for i in $(seq 1 20); do
    ssh -o ConnectTimeout=1 root@127.0.0.1 2>/dev/null &
done

# Terminal 3: SYN flood to port 80
sudo hping3 -S --flood -p 80 127.0.0.1 &

wait
```

**Expected agent behavior:** `redis_lookup` (check prior history) → `firewall_block(extended_duration)` + `reset_connection(port=22)` + incident report with `l4_context: ["TCP Port Scan", "Brute Force SSH", "SYN Flood"]`.

---

### 6.7 Distributed / Swarm Attack — triggers subnet block

> Requires IP spoofing (root). Alternatively use the built-in Python test.

```bash
# Option A — hping3 with spoofed source IPs (3 IPs = swarm threshold)
for spoofed_ip in 10.0.1.1 10.0.2.1 10.0.3.1; do
    sudo hping3 -S --flood -a "$spoofed_ip" -p 80 127.0.0.1 &
done
wait

# Option B — Use the built-in swarm test (no root needed)
cd nids/be
source venv/bin/activate
python3 test_l4_aggregation.py
```

**Expected log:**
```
[Dist Correlator] DISTRIBUTED SYN Flood: 3 IPs from [10.0.0.0/8]
[Agent] block_subnet("10.0.0.0/8") + global_rate_limit(port=80)
```

---

### 6.8 Watching Agent Responses in Real-Time

In a separate terminal, stream the WebSocket to see every event as it fires:

```bash
# Using websocat (install: cargo install websocat)
websocat ws://localhost:8000/ws/stream | python3 -m json.tool

# Or using wscat (install: npm install -g wscat)
wscat -c ws://localhost:8000/ws/stream
```

Agent reports (`type: "agent_report"`) appear ~15–30s after CRITICAL/HIGH detections. Poll incidents directly:

```bash
# List all incidents created by the agent
curl http://localhost:8000/api/incidents | python3 -m json.tool

# Get the latest incident details (with reasoning chain)
curl http://localhost:8000/api/incidents | python3 -c "
import sys, json
data = json.load(sys.stdin)
if data: print(json.dumps(data[-1], indent=2))
"
```

---

### 6.9 Quick Full-Stack Test (No Root Needed)

Run the built-in aggregation test suite — it simulates all scenarios using synthetic Scapy packets without requiring real network interfaces:

```bash
cd nids/be
source venv/bin/activate

# Fast mode (~55s) — no LLM calls, tests all mechanics
python3 test_l4_aggregation.py

# Full mode (~120s) — with real Groq agent calls
GROQ_API_KEY=your_key python3 test_l4_aggregation.py --agent
```

Expected output: 6 agent invocations covering SYN Flood, Port Scan, Multi-Vector, Timer Upgrade, Cooldown Guard, and Distributed Attack — all visible in the dashboard's **L4 Threat Logs** and **AI Agent** tabs.

---

## 7. Dashboard Guide — Reading the Results

Open **http://localhost:5173** and navigate using the left sidebar.

### 6.1 Dashboard (Home)

The main overview shows real-time counters:

| Metric | Meaning |
|--------|---------|
| **Active Threats** | Total L4 + L7 alerts fired since startup |
| **Network Throughput** | Packets per second (live L4 sniffing) |
| **Active Trackers** | Unique source IPs being monitored by L4 NIDS |
| **Total Packets** | Cumulative packet count sniffed |
| **Behavioral Sessions** | Active L7 proxy sessions with scores |
| **Hostile Sessions** | Sessions with behavioral score ≥ 70 |
| **In Honeypot** | Sessions currently deceived in the honeypot |
| **Shell Commands** | Commands captured from attackers in honeypot |

The **area chart** shows real-time PPS (packets per second) and the **line chart** shows cumulative threat detections.

### 6.2 Threat Logs

Every packet-level (L4) alert streamed live via WebSocket. Each row shows:

- **Time** — timestamp of detection
- **Source IP → Dest IP** — attacker origin and target
- **Protocol/Port** — transport layer details
- **Attack Type** — e.g., `SYN Flood`, `Port Scan`, `Brute Force SSH`
- **Severity** — CRITICAL / HIGH / MEDIUM / LOW
- **Layer** — L4 (packet) or L7 (application)

Click any row to open the **AI Incident Report** — the ReAct agent's full analysis, recommended actions, and verdict.

### 6.3 L7 Threats

Application-layer detections from the behavioral proxy. Shows:

- Pattern-matched attacks (SQLi, XSS, Path Traversal, Command Injection, SSRF, etc.)
- The raw payload snippet that triggered the rule
- Which built-in or dynamic signature fired

### 6.4 Agent Console

Full transcript of the AI ReAct agent's reasoning chain:

- **Thought** — the agent's internal reasoning
- **Action** — tool call (e.g., `block_ip`, `redirect_to_honeypot`, `push_signature`)
- **Observation** — result of the action
- **Final Verdict** — BLOCK / DECEIVE / MONITOR / ALERT

### 6.5 Proxy Shield (`/proxy`)

Real-time view of the L7 proxy:

| Tab | What you see |
|-----|-------------|
| **Live Traffic** | Every request intercepted — ALLOWED, BLOCKED, HONEYPOTTED, DETECTED |
| **Distributed Attacks** | Cross-IP swarm events (≥3 IPs, same attack, within 30s) |
| **Honeypot Sessions** | Requests proxied into the deception layer |
| **Signatures & Blocks** | Push dynamic regex rules into the live proxy without restart |

The **Block Rate** gauge shows what fraction of requests the proxy is blocking in real time.

### 6.6 Deception Ops (`/deception`)

Behavioral intelligence for the HoneyProxy-X layer:

- **Session Grid** — all tracked sessions with threat score bars, hostile streak counter, and routing destination
- **Honeypot Feed** — every attacker interaction captured (commands, credentials, exploit attempts, suspicious paths)
- **Campaigns** — grouped attacker campaigns by phase: `initial → authenticated → post_auth_exploration → staging`

---

## 7. HoneyProxy-X Command Center (`/honeycommand`)

The **HoneyProxy-X** page is a unified operations center inspired by the honey-proxy deception firewall dashboard. It brings all deception telemetry into a single view.

### 7.1 Page Sections

#### Pipeline Pill (Header)
```
Attacker → :8080 Proxy → :5000 App ↘ :8888 🍯
```
Color-coded nodes show the traffic routing architecture at a glance.

#### Status Bar
Shows live endpoint connectivity — WebSocket, Proxy, Backend, Honeypot, API, and the real-time block rate percentage.

#### Overview Cards
Six KPI cards with live counters:

| Card | Meaning |
|------|---------|
| **Active Sessions** | All sessions tracked by behavioral engine |
| **Suspicious** | Sessions scoring 40–69 |
| **Hostile** | Sessions scoring ≥ 70 |
| **In Honeypot** | Actively deceived attackers |
| **Shell Commands** | Attacker commands captured |
| **Credentials** | Username/password pairs harvested |

#### Graduated Response Model Ladder

The core behavioral decision engine works in 4 stages:

```
Score 0–39   → NORMAL      → Forward to real backend (:5000)
Score 40–69  → SUSPICIOUS  → Monitor + alert, keep on real server
Score 70–89  → HOSTILE     → Redirect session to honeypot (:8888)
Score 90+    → CRITICAL    → Hard block (403) + quarantine
```

Each band shows a **live count** of how many sessions are currently in that state.

### 7.2 Tabs

| Tab | Content |
|-----|---------|
| **⚡ All Traffic** | Split view: all sessions left, honeypot sessions right |
| **🌐 Session Grid** | Full searchable session list with score bars and streak indicators |
| **🍯 Honeypot Feed** | Live event feed + active campaign panel |
| **✅ Clean Traffic** | Only normal sessions forwarded to the real backend |
| **🔥 Attack Sessions** | Hostile/suspicious sessions + phase distribution |

### 7.3 Honeypot Terminal

Click **Open Terminal** (visible on the Honeypot Feed tab) to launch a live command terminal showing raw attacker activity stream — timestamps, event types, paths, captured commands, and credentials — exactly as the honeypot records them.

### 7.4 Score Bars

Every session has a colored score bar:

- **Green** (0–39) — Normal
- **Yellow** (40–69) — Suspicious  
- **Orange** (70–89) — Hostile
- **Red** (90+) — Critical

The `🔥 N` streak indicator shows how many consecutive hostile requests were made without going normal.

---

## 8. API Reference


### Health Check
```bash
curl http://localhost:8000/
# Returns: {"message": "VANGUARD NIPS API is running"}
```

### Proxy Status
```bash
curl http://localhost:8000/api/proxy/status
```
Returns: proxy config, stats (total/blocked/allowed/honeypotted requests), active dynamic signatures, session summary.

### Session Grid
```bash
curl http://localhost:8000/api/proxy/sessions
```
Returns: all tracked sessions with `session_key`, `source_ip`, `decision`, `destination`, `threat_score`, `hostile_streak`, `hostile_transitions`.

### Honeypot Stats
```bash
curl http://localhost:8000/api/honeypot/stats
```
Returns: `active_sessions`, `phase_distribution`, `total_commands`, `total_credentials`, `active_campaigns`.

### Inject L7 Alert + Trigger Agent
```bash
curl -X POST http://localhost:8000/agent/analyze \
  -H "Content-Type: application/json" \
  -d '{"src_ip":"1.2.3.4","attack_type":"SQLi","severity":"CRITICAL","path":"/","method":"GET","payload":"OR 1=1"}'
```

### Push Dynamic Signature
```bash
curl -X POST http://localhost:8000/api/proxy/signature \
  -H "Content-Type: application/json" \
  -d '{"pattern":"exec\\s*\\(", "attack_type":"Command Injection", "severity":"CRITICAL"}'
```

### List Incident Reports
```bash
curl http://localhost:8000/api/incidents
```

### WebSocket Stream
```
ws://localhost:8000/ws/stream
```
Messages received:
- `{"type": "alert", "data": {...}}` — L4 packet-level alert
- `{"type": "l7_alert", "data": {...}}` — L7 application alert
- `{"type": "proxy_event", "data": {...}}` — proxy traffic event (ALLOWED/BLOCKED/HONEYPOTTED)
- `{"type": "honeypot_event", "data": {...}}` — attacker action in honeypot
- `{"type": "agent_report", "data": {...}}` — AI agent analysis result
- `{"type": "stats", "data": {...}}` — L4 NIDS statistics update

---

## 9. Configuration

Edit `be/.env` to tune the system:

| Variable | Default | Purpose |
|----------|---------|---------|
| `GROQ_API_KEY` | — | Enables AI agent (works without it with degraded analysis) |
| `PROXY_PORT` | `8080` | L7 proxy listening port |
| `BACKEND_URL` | `http://localhost:5000` | Clean traffic destination |
| `HONEYPOT_URL` | `http://localhost:8888` | Deception layer destination |
| `HONEYPOT_PORT` | `8888` | Honeypot listening port |
| `L4_AGENT_COOLDOWN_S` | `60` | Per-IP cooldown between agent calls (prevents spam) |
| `L4_CRITICAL_TIMER_S` | `15` | Timer delay before dispatching agent for CRITICAL-severity events |
| `L4_HIGH_TIMER_S` | `30` | Timer delay for HIGH-severity events (scans, brute force) |
| `L4_MAX_AGENT_THREADS` | `4` | Max concurrent L4→agent thread cap (semaphore) |
| `L7_MAX_AGENT_THREADS` | `2` | Max concurrent L7→agent thread cap (prevents 429 during HTTP floods) |
| `L7_AGENT_COOLDOWN_S` | `30` | Per-IP cooldown for L7 events (prevents duplicate calls on same scan) |
| `DISTRIBUTED_IP_THRESHOLD` | `3` | How many IPs trigger a "distributed attack" event |
| `DISTRIBUTED_WINDOW_S` | `30` | Time window for distributed attack correlation |
| `NIDS_TEST_MODE` | `0` | Set to `1` to use synthetic packets (no sudo needed) |

---

## 10. Troubleshooting

### Backend won't start

```bash
# Check if port 8000 is already in use
lsof -i :8000

# Check venv is activated
which python   # should point to nids/be/venv/bin/python
```

### L7 Proxy not starting (`[WARNING] L7 Proxy failed to start`)

```bash
# Check if port 8080 is already in use
lsof -i :8080

# Check the actual error
NIDS_TEST_MODE=1 python -m uvicorn api:app --host 0.0.0.0 --port 8000 2>&1 | grep -i proxy
```

### WebSocket shows OFFLINE in dashboard

The frontend connects to `ws://localhost:8000/ws/stream`. Verify:
1. Backend is running on port 8000
2. No firewall blocking WebSocket upgrades
3. Check browser console for connection errors

### Docker containers not starting

```bash
docker compose down -v    # remove volumes
docker compose up --build -d  # fresh rebuild
docker logs vanguard_victim
docker logs vanguard_redis
```

### Honeypot feed stays empty

1. Send hostile traffic through the proxy: multiple failed logins + path enumeration
2. The behavioral score must reach ≥ 70 AND sustain for a few requests before redirection
3. Verify honeypot is running: `curl http://localhost:8888/`

### AI Agent returns "Agent unavailable — check GROQ_API_KEY"

The system degrades gracefully without a Groq key — you'll see alerts and proxy events but no AI narrative. To enable full analysis:
```env
GROQ_API_KEY=gsk_...
```

### Port conflicts

All ports are configurable in `be/.env`. If `:5000` conflicts with another service:
```bash
# In your .env
BACKEND_URL=http://localhost:5001
# And in docker-compose.yml change "5000:5000" to "5001:5000"
```

---

## 11. L4 Threat Aggregation — How It Works

> **The core problem:** Scapy can fire **thousands of raw packet alerts per second** during a SYN Flood. Sending each one to an LLM would cost a fortune, hit rate limits, and provide zero additional signal — the 10,000th SYN packet carries the same information as the first.

VANGUARD solves this with a **Threat Aggregator** that batches all L4 alerts for each source IP into a single structured **flow profile**, then calls the AI agent exactly **once per cooldown window**.

---

### 11.1 Aggregation Pipeline (step-by-step)

```
┌─────────────────────────────────────────────────────────────────────┐
│  Scapy / DetectionEngine fires alert (packet speed, no throttle)   │
└──────────────────────────────┬──────────────────────────────────────┘
                               │
               ┌───────────────▼───────────────────┐
               │  1. Broadcast raw alert → WebSocket │  ◄─ instant: UI sees every alert
               └───────────────────────────────────────┘
                               │
               ┌───────────────▼───────────────────┐
               │  2. Tag IP in Redis (L7 cross-layer│
               │     context — L7 proxy reads this) │
               └───────────────────────────────────────┘
                               │
               ┌───────────────▼───────────────────┐
               │  3. Append to per-IP Bucket        │
               │  { alerts[], first_seen,           │
               │    worst_sev, last_agent_call,     │
               │    timer }                         │
               └───────────────────────────────────────┘
                               │
               ┌───────────────▼───────────────────┐
               │  4. _l4_schedule_dispatch(ip, sev) │
               │  Adaptive one-shot timer:          │
               │    CRITICAL → 15s                  │
               │    HIGH     → 30s                  │
               │    LOW/MED  → 60s                  │
               │  Timer UPGRADED if new severity    │
               │  demands faster response           │
               └───────────────────────────────────────┘
                               │
                         [timer fires]
                               │
               ┌───────────────▼───────────────────┐
               │  5. _l4_aggregate_and_dispatch(ip) │
               │  Builds rich flow profile:         │
               │    • total_alerts, window_s, rate  │
               │    • per_type breakdown (count,    │
               │      rate/s, worst_sev, %)         │
               │    • severity_dist, critical_pct   │
               │    • dst_services (port→name map)  │
               │    • timeline (trend, peak_10s)    │
               │    • is_multi_vector, is_escalating│
               └───────────────────────────────────────┘
                               │
               ┌───────────────▼───────────────────┐
               │  6. Agent invoked ONCE             │
               │  (BoundedSemaphore ≤ 4 concurrent) │
               │  → redis_lookup → decision tools   │
               │  → incident_logger                 │
               └───────────────────────────────────────┘
```

---

### 11.2 Adaptive Timer — Three Tiers

| Worst severity in the current window | Timer delay | Rationale |
|--------------------------------------|-------------|-----------|
| `CRITICAL` | **15 s** | SYN Floods exhaust servers in seconds — act immediately |
| `HIGH` | **30 s** | Port scans and brute-force need a few more packets to pattern-match |
| `MEDIUM` / `LOW` | **60 s** | Slow probes — wait for more evidence before calling the agent |

**Timer Upgrade:** If a LOW-severity timer is running (60s countdown) and a CRITICAL alert arrives for the same IP, the existing timer is **cancelled** and replaced with a 15s timer — the agent gets the full escalation context in 15s, not 60s.

---

### 11.3 Run the Test Suite

```bash
cd nids/be
source venv/bin/activate

# Fast (no LLM calls, ~55s) — tests all aggregation mechanics
python test_l4_aggregation.py

# Full (with real Gemini agent call, ~120s)
python test_l4_aggregation.py --agent
```

---

### 11.4 Scenario-by-Scenario Examples (Real Test Output)

All output below was captured from a live test run.

---

#### Scenario 1 · CRITICAL SYN Flood — 15s timer, single-vector

**What happened:** 12 SYN Flood alerts fired at 400ms intervals, all targeting port 80.

**Aggregator log:**
```
[L4 Aggregator] 10.10.1.1: SYN Flood | 12 alerts in 7.0s (1.71/s) | severity=CRITICAL | multi-vector=False | escalating=False
```

**Flow profile delivered to agent:**
```
SECURITY ALERT — Layer 4 Network Threat

Source IP          : 10.10.1.1
Is Distributed     : No — single source
Worst Severity     : CRITICAL
Attack Profile     : SYN Flood

── Observation Window ───────────────────────────────────────────────
Window Duration    : 7.0s
Total Alerts       : 12
Alert Rate         : 1.71 alerts/s
Multi-Vector       : No — single attack type
Escalating         : No

── Per-Attack-Type Breakdown ─────────────────────────────────────────
  - SYN Flood: 12 alerts @ 1.71/s (100.0% of window) — worst=CRITICAL

── Severity Distribution ─────────────────────────────────────────────
  CRITICAL: 12   (CRITICAL: 100.0%)

── Target Services ───────────────────────────────────────────────────
  Ports/Services: 80/HTTP
  Port frequency: {'80': 12}

── Attack Timeline ──────────────────────────────────────────────────
Trend             : SUSTAINED — roughly constant attack rate
Window thirds     : early=4 | mid=4 | late=4
Peak 10-s burst   : 12 alerts
Total span        : 4.8s
```

**Expected agent decision:** `firewall_block(ip, 60)` + `incident_logger`

---

#### Scenario 2 · HIGH TCP Port Scan — 30s timer, burst-then-decay

**What happened:** 8 rapid port scans (22, 23, 25, 80, 443, 3306, 5432, 8080), then 2 slower ones after 3s (3389, 5900).

**Aggregator log:**
```
[L4 Aggregator] 10.10.2.2: TCP Port Scan | 10 alerts in 8.0s (1.25/s) | severity=HIGH | multi-vector=False | escalating=False
```

**Flow profile highlights:**
```
── Per-Attack-Type Breakdown ─────────────────────────────────────────
  - TCP Port Scan: 10 alerts @ 1.25/s (100.0%) — worst=HIGH

── Target Services ───────────────────────────────────────────────────
  Ports/Services: 22/SSH, 23/Telnet, 25/SMTP, 80/HTTP, 443/HTTPS,
                  3306/MySQL, 5432/PostgreSQL, 8080/HTTP-Alt, 3389/RDP, 5900/VNC

── Attack Timeline ──────────────────────────────────────────────────
Trend             : BURST-THEN-DECAY — initial flood, tapering off
Peak 10-s burst   : 10 alerts
```

**The `dst_services` field** immediately tells the agent this is a broad service enumeration — attacker is mapping the entire stack (SSH, databases, RDP, VNC). The `BURST-THEN-DECAY` trend confirms initial rapid scanning that slowed after the first 8 ports.

**Expected agent decision:** `redis_lookup` → `firewall_block` or `honeypot_redirect` (study tool before blocking) + `incident_logger`

---

#### Scenario 3 · Multi-Vector Escalation — scan → brute-force → exploit

**What happened:** Attacker started with port scan, switched to SSH brute-force, then added XMAS scan + SYN Flood in the second half of the window.

**Aggregator log:**
```
[L4 Aggregator] 10.10.3.3: Multi-Vector (4 types) | 12 alerts in 10.7s (1.12/s) | severity=CRITICAL | multi-vector=True | escalating=False
```

**Flow profile delivered to agent:**
```
── Observation Window ───────────────────────────────────────────────
Window Duration    : 10.7s
Total Alerts       : 12
Alert Rate         : 1.12 alerts/s
Multi-Vector       : YES — 4 distinct techniques
Escalating         : No

── Per-Attack-Type Breakdown ─────────────────────────────────────────
  - TCP Port Scan  : 4 alerts @ 0.37/s (33.3%) — worst=HIGH
  - Brute Force SSH: 4 alerts @ 0.37/s (33.3%) — worst=HIGH
  - XMAS Scan      : 3 alerts @ 0.28/s (25.0%) — worst=HIGH
  - SYN Flood      : 1 alert  @ 0.09/s ( 8.3%) — worst=CRITICAL

── Target Services ───────────────────────────────────────────────────
  Ports/Services: 22/SSH, 80/HTTP
  Port frequency: {'22': 11, '80': 1}
```

**Real Gemini Agent Reasoning Chain (captured live):**

```
Step 1 — Tool: redis_lookup("10.10.3.3")
  Observation: Security history for 10.10.3.3 (2 events):
    [10:08:56] L4 | VERDICT_BLOCK  duration_minutes=60  reason=Agent-issued block
    [10:08:56] L4 | BLOCKED_BY_AGENT  duration_minutes=60

Step 2 — Tool: firewall_block("10.10.3.3", duration_minutes=120)
  Reasoning: IP has a prior 60-min block on record (from Scenario 1 re-use).
             Escalating multi-vector attack requires extended 120-min hard block.

Step 3 — Tool: reset_connection("10.10.3.3", port=22)
  Reasoning: Active SSH brute-force sessions must be terminated immediately.

Step 4 — Tool: incident_logger(
  ip          = "10.10.3.3",
  attack_type = "Multi-Vector L4 Attack (SYN Flood, SSH Brute Force, XMAS Scan)",
  reasoning   = "The IP is conducting an escalating, multi-vector L4 attack
                 primarily targeting SSH (port 22) with brute-force attempts,
                 alongside XMAS scans and a SYN flood. Although a recent
                 60-minute block was noted in the history, the critical severity
                 and escalating nature of this attack require an extended
                 120-minute hard block and immediate session termination.",
  action_taken = "Extended firewall block to 120 minutes and sent TCP RST
                  for port 22 to terminate active SSH brute-force sessions.",
  is_distributed = False
)

Final Report: INC-23ED6E8A
  action_taken: "Reset TCP connection on port 22"
  severity    : CRITICAL
  l4_context  : ["TCP Port Scan", "Brute Force SSH", "XMAS Scan", "SYN Flood"]
```

**Key insight:** The agent used the **prior Redis history** (60-min block already on record) to escalate the response to 120 minutes. It also surgically used `reset_connection` on port 22 specifically — because `dst_services` showed 11/12 alerts targeted SSH.

---

#### Scenario 4 · Timer Upgrade — LOW timer cancelled by CRITICAL

**What happened:** Botnet Beaconing (LOW) starts a 60s timer. Then a CRITICAL SYN Flood arrives.

```
[Timeline]
  t=0.0s  Botnet Beaconing (LOW)   → timer started: 60s
  t=0.5s  SYN Flood (CRITICAL)     → 60s timer CANCELLED, new 7s timer started
  t=7.5s  _l4_aggregate_and_dispatch fires

Aggregator log:
  [L4 Aggregator] 10.10.4.4: Multi-Vector (2 types) | 2 alerts in 7.5s (0.27/s)
                  | severity=CRITICAL | multi-vector=True
```

**Why this matters:** Without timer upgrades, a slow probe (LOW) followed by a sudden flood (CRITICAL) would mean the agent wouldn't respond for 60 seconds — by which time the server is already down. The upgrade mechanism ensures **critical escalations always get a 15s response**.

---

#### Scenario 5 · Cooldown Guard — no duplicate agent calls

**What happened:** First burst of 5 UDP Flood alerts → agent called at t=5s. Second burst of 5 more alerts arrives immediately after.

```
[L4 Aggregator] 10.10.5.5: UDP Flood | 5 alerts in 5.0s (1.0/s) | severity=CRITICAL

  → Agent called ONCE for first burst
  → Second burst arrives within cooldown window (60s)
  ✔ COOLDOWN GUARD WORKING — no duplicate agent call in cooldown window
```

The second burst is silently accumulated in the bucket. When the cooldown expires, the next timer will pick it up and send a combined analysis. This prevents **LLM spam during a sustained flood**.

---

#### Scenario 6 · Distributed Attack Correlation — 3 IPs, one swarm event

**What happened:** ACK Flood from 3 distinct IPs simultaneously targeting port 80.

```
Firing ACK Flood from 192.168.1.10, 192.168.1.20, 192.168.1.30 simultaneously…

Per-IP aggregator fires for each IP (3 separate events) — but ALSO:
  [Dist Correlator] DISTRIBUTED ACK Flood: 3 IPs from [192.168.1.0/24]
                    — dispatching agent

Two agent calls result:
  1. Per-IP call for 192.168.1.10 (regular aggregator)
  2. ONE consolidated swarm event with is_distributed=True
```

The distributed event carries:
```
WARNING: DISTRIBUTED ATTACK — 3 sources
  Attacking IPs: 192.168.1.10, 192.168.1.20, 192.168.1.30
  Shared /24 subnets: 192.168.1.0/24
  Single-subnet swarm: YES — block_subnet is highly effective here

  DO NOT just block individual IPs — it will not stop this attack.
  → If IPs share a subnet → block_subnet
  → If attack tool is identifiable → behavioral_block
  → For volumetric flood → global_rate_limit
```

**Expected agent decision:** `block_subnet("192.168.1.0/24")` + `global_rate_limit(port=80)` + `incident_logger(is_distributed=True)`

---

### 11.5 Full Test Summary (Real Numbers)

```
══════════════════════════════════════════════════════════════════════
  TEST COMPLETE
══════════════════════════════════════════════════════════════════════
  Total agent invocations : 6

  Call #1 @ IP=10.10.1.1  Attack=SYN Flood             Window=7.0s | 12 alerts | 1.71/s | CRITICAL | Trend=SUSTAINED
  Call #2 @ IP=10.10.2.2  Attack=TCP Port Scan          Window=8.0s | 10 alerts | 1.25/s | HIGH     | Trend=BURST-THEN-DECAY
  Call #3 @ IP=10.10.3.3  Attack=Multi-Vector (4 types) Window=10.7s| 12 alerts | 1.12/s | CRITICAL | Trend=SUSTAINED
  Call #4 @ IP=10.10.4.4  Attack=Multi-Vector (2 types) Window=7.5s |  2 alerts | 0.27/s | CRITICAL | Trend=BURST-THEN-DECAY
  Call #5 @ IP=10.10.5.5  Attack=UDP Flood              Window=5.0s |  5 alerts | 1.0/s  | CRITICAL | Trend=BURST-THEN-DECAY
  Call #6 @ IP=192.168.1.10 Attack=ACK Flood            Window=8.0s |  3 alerts | 0.37/s | HIGH     | Trend=BURST-THEN-DECAY
══════════════════════════════════════════════════════════════════════
```

**0 duplicate calls. 0 out-of-window calls. Cooldown guard verified.**

---

### 11.6 Agent Decision Matrix (L4)

| Scenario | Key signals | Agent action |
|----------|-------------|--------------|
| Single-IP SYN Flood, CRITICAL | `rate_per_s` high, `critical_pct=100%`, single service | `firewall_block(ip, 60)` |
| Port Scan, HIGH | many distinct `dst_services`, `BURST-THEN-DECAY` | `redis_lookup` → `firewall_block` or `honeypot_redirect` |
| Multi-vector, escalating | `is_multi_vector=True`, `is_escalating=True`, prior Redis block | `firewall_block(longer)` + `reset_connection(specific_port)` |
| Multi-vector, first offense | `is_multi_vector=True`, no Redis history | `honeypot_redirect` (study tools first) |
| Distributed flood, same subnet | `is_distributed=True`, `single_subnet=True` | `block_subnet(cidr)` + `global_rate_limit(port)` |
| Distributed, mixed subnets | `is_distributed=True`, `single_subnet=False` | `behavioral_block(ua_pattern)` + `push_l7_signature` |
| Low botnet beaconing | `dst_services` includes `4444/Metasploit/C2`, `rate<0.1/s` | `honeypot_redirect` (gather C2 commands) |

---

### 11.7 Reading Aggregator Logs in Production

Watch the backend terminal for `[L4 Aggregator]` lines:

```
[L4 Aggregator] 10.10.3.3: Multi-Vector (4 types) | 12 alerts in 10.7s (1.12/s) | severity=CRITICAL | multi-vector=True | escalating=False
                │           │                        │     │               │          │                  │                   │
                │           │                        │     │               │          │                  │                   └─ No new attack types after midpoint
                │           │                        │     │               │          │                  └─ Multiple different attack techniques
                │           │                        │     │               │          └─ Worst severity in the window
                │           │                        │     │               └─ Alerts per second — attack throughput
                │           │                        │     └─ Observation window duration
                │           │                        └─ Total raw alerts batched
                │           └─ Attack profile label
                └─ Source IP
```

**Skipped invocations** (semaphore cap hit) appear as:
```
[L4 Aggregator] Agent thread cap reached — skipping for 10.10.9.9
```
This means 4 agent threads are already running. The IP's alerts remain in the bucket and will be processed in the next cooldown window.

---

### 11.8 Environment Variables Reference

| Variable | Default | Description |
|----------|---------|-------------|
| `L4_AGENT_COOLDOWN_S` | `60` | Per-IP minimum gap between two agent calls |
| `L4_CRITICAL_TIMER_S` | `15` | Timer delay for CRITICAL-severity events |
| `L4_HIGH_TIMER_S` | `30` | Timer delay for HIGH-severity events |
| `L4_MAX_AGENT_THREADS` | `4` | Max concurrent L4→agent threads (semaphore) |
| `DISTRIBUTED_IP_THRESHOLD` | `3` | Distinct IPs with same attack to trigger swarm event |
| `DISTRIBUTED_WINDOW_S` | `30` | Window for cross-IP correlation (seconds) |

**Tuning for high-traffic production:**
```env
L4_CRITICAL_TIMER_S=10    # faster CRITICAL response
L4_MAX_AGENT_THREADS=8    # more concurrent analysis capacity
DISTRIBUTED_IP_THRESHOLD=5 # raise threshold to reduce false positives
```

**Tuning for lab / demo:**
```env
L4_CRITICAL_TIMER_S=5     # see results immediately
L4_HIGH_TIMER_S=8
L4_AGENT_COOLDOWN_S=20
```

The L4 NIDS engine can fire **thousands of alerts per second** during a SYN Flood or port scan. Sending every packet-level alert directly to an LLM would be:
- **Economically wasteful** (costs per-token)
- **Rate-limited** (API quotas)
- **Useless** — the LLM gets the same packet repeated 10,000 times

VANGUARD uses a **Threat Aggregator** that batches all L4 alerts per source IP into a single rich **flow profile**, then invokes the agent exactly once per cooldown window.

### Aggregation Pipeline

```
Packet Engine fires alert
         │
         ▼
  Raw alert → WebSocket   ←── instant (zero latency to UI)
         │
         ▼
  Per-IP Bucket (in-memory)
  { alerts[], first_seen, worst_sev, timer }
         │
         ▼
  _l4_schedule_dispatch(ip, severity)
         │  Adaptive timer starts:
         │    CRITICAL → 15s
         │    HIGH     → 30s
         │    LOW/MED  → 60s
         │  If CRITICAL alert arrives while LOW timer is running:
         │    old timer cancelled → new 15s timer started
         │
    [timer fires]
         │
         ▼
  _l4_aggregate_and_dispatch(ip)
  Builds rich flow profile:
    • total_alerts, window_s, rate_per_s
    • per_type: {attack_type → {count, rate/s, worst_sev, pct%}}
    • severity_dist, critical_pct
    • dst_services (port → service name map)
    • timeline: {early/mid/late counts, trend, peak_10s}
    • is_multi_vector, is_escalating
         │
         ▼
  Agent called ONCE (guarded by semaphore, max 4 concurrent)
  → firewall_block / block_subnet / global_rate_limit
  → incident_logger
```

### Flow Profile Fields

| Field | Description |
|-------|-------------|
| `total_alerts` | Count of raw L4 alerts in this window |
| `window_s` | Actual observation duration in seconds |
| `rate_per_s` | `total_alerts / window_s` — attack throughput |
| `per_type` | Per-attack-type breakdown: count, rate/s, worst severity, % of window |
| `severity_dist` | `{CRITICAL: N, HIGH: M, ...}` count per severity level |
| `critical_pct` | What percentage of alerts were CRITICAL |
| `dst_services` | Human-readable port labels e.g. `80/HTTP`, `22/SSH`, `4444/Metasploit/C2` |
| `port_freq` | Top ports sorted by hit count |
| `is_multi_vector` | True if attacker used more than one attack type |
| `is_escalating` | True if new attack types appeared in the *second half* of the window |
| `timeline.trend` | `ESCALATING`, `BURST-THEN-DECAY`, or `SUSTAINED` |
| `timeline.peak_10s` | Max alerts in any 10-second slice — true burst rate |

### Adaptive Timer Behaviour

The timer delay adapts to the worst severity seen **so far** in the current window:

| Worst severity in window | Timer delay | Why |
|--------------------------|-------------|-----|
| CRITICAL | 15 s | SYN Floods can exhaust a server in seconds — act fast |
| HIGH | 30 s | Scans and brute-force need a few requests to pattern-match |
| MEDIUM / LOW | 60 s | Slow probes — accumulate more context before acting |

If a `LOW` timer is running and a `CRITICAL` alert arrives, **the old timer is cancelled and replaced with a 15s timer** — the agent gets the escalation context immediately.

### Reading the Aggregator Log

When the backend is running, watch for lines like:

```
[L4 Aggregator] 10.1.1.1: Multi-Vector (2 types) | 10 alerts in 5.0s (2.0/s) | severity=CRITICAL | multi-vector=True | escalating=False
```

| Field | Meaning |
|-------|---------|
| `10.1.1.1` | Source IP being analysed |
| `Multi-Vector (2 types)` | Attacker used 2 distinct attack techniques |
| `10 alerts in 5.0s` | Window: 10 packets aggregated over 5 seconds |
| `2.0/s` | Attack rate — 2 alerts per second |
| `severity=CRITICAL` | Worst severity seen in this window |
| `multi-vector=True` | More than one attack type detected |
| `escalating=False` | No new attack types introduced after window midpoint |

### Agent Thread Cap

A `BoundedSemaphore(L4_MAX_AGENT_THREADS=4)` ensures that if a distributed attack generates dozens of distinct source IPs simultaneously, the system will not spin up more than 4 concurrent LLM calls. Additional IPs are logged as skipped and will be re-evaluated in the next cooldown window.

### What the Agent Sees (L4 Prompt)

```
SECURITY ALERT — Layer 4 Network Threat

Source IP          : 10.1.1.1
Is Distributed     : No — single source
Worst Severity     : CRITICAL
Attack Profile     : Multi-Vector (2 types)

── Observation Window ───────────────────────────────────────────────
Window Duration    : 5.0s
Total Alerts       : 10
Alert Rate         : 2.0 alerts/s
Multi-Vector       : YES — 2 distinct techniques
Escalating         : No

── Per-Attack-Type Breakdown ─────────────────────────────────────────
  - SYN Flood: 8 alerts @ 1.6/s (80.0% of window) — worst=CRITICAL
  - TCP Port Scan: 2 alerts @ 0.4/s (20.0% of window) — worst=HIGH

── Severity Distribution ─────────────────────────────────────────────
  CRITICAL: 8  HIGH: 2  (CRITICAL: 80.0%)

── Target Services ───────────────────────────────────────────────────
  Ports/Services: 80/HTTP, 22/SSH, 3306/MySQL

── Attack Timeline ──────────────────────────────────────────────────
Trend             : SUSTAINED — roughly constant attack rate
Window thirds     : early=4 | mid=3 | late=3
Peak 10-s burst   : 10 alerts
Total span        : 23.0s
```

---

## Project Structure

```
nids/
├── docker-compose.yml          # victim_app + redis containers
├── be/                         # NIPS backend
│   ├── api.py                  # FastAPI app, WebSocket hub, L4/L7 orchestration
│   ├── simple_nids.py          # L4 packet detection engine (Scapy)
│   ├── l7_proxy.py             # L7 transparent reverse proxy + behavioral engine
│   ├── l7_behavior.py          # Behavioral session tracker + scoring engine
│   ├── honeypot_app.py         # Deceptive Flask honeypot
│   ├── redis_bridge.py         # Cross-layer Redis threat bus
│   ├── test_l4_aggregation.py  # L4 aggregation + agent test suite (6 scenarios)
│   ├── agent/
│   │   └── react_agent.py      # ReAct AI agent (Groq + LLaMA 3)
│   ├── incidents/              # Saved AI incident reports (JSON)
│   └── requirements.txt
├── client/                     # React dashboard (5 unified pages)
│   └── src/
│       ├── pages/
│       │   ├── Overview.jsx        # System overview + charts + global threat map
│       │   ├── L4Threats.jsx       # L4 live alert feed + AI analysis
│       │   ├── L7Proxy.jsx         # L7 threats, proxy traffic, signatures (tabbed)
│       │   ├── Deception.jsx       # HoneyProxy-X: sessions, honeypot, campaigns
│       │   └── AgentConsole.jsx    # AI ReAct reasoning chain + decisions
│       ├── context/
│       │   └── NIDSContext.jsx     # WebSocket + REST data provider
│       └── components/
│           ├── Layout.jsx / Sidebar.jsx / Header.jsx
│           └── ThreatReport.jsx    # AI incident report modal
└── victim_app/                 # Target Flask application (Dockerized)
    ├── app.py
    └── Dockerfile
```
