"""
agent/react_agent.py — LangGraph ReAct agent powered by Google Gemini.

The agent follows the ReAct (Reason + Act) loop:
    Thought  → analyzes the incoming context
    Action   → calls one of the cybersecurity tools
    Observation → sees the tool result
    ... repeats until confident ...
    Final Answer → returns a structured incident report

Entry point: run_agent(event_dict) → dict (the final report)
"""

import os
import sys
import json
import uuid
from datetime import datetime
from typing import TypedDict, Annotated, Sequence

# Allow importing parent-level modules
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Load .env at module import time so env vars are available everywhere
try:
    from dotenv import load_dotenv
    _env_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
    load_dotenv(dotenv_path=_env_path, override=False)
except ImportError:
    pass

from langgraph.graph import StateGraph, END
from langgraph.prebuilt import ToolNode
from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage, AIMessage
from langchain_google_genai import ChatGoogleGenerativeAI
import operator

from agent.tools import (
    firewall_block,
    block_subnet,
    global_rate_limit,
    behavioral_block,
    redis_lookup,
    incident_logger,
    honeypot_redirect,
    reset_connection,
    push_l7_signature,
)

# ─────────────────────────────────────────────────────────────────────────────
# TOOLS REGISTRY
# ─────────────────────────────────────────────────────────────────────────────
TOOLS = [
    firewall_block,
    block_subnet,
    global_rate_limit,
    behavioral_block,
    redis_lookup,
    incident_logger,
    honeypot_redirect,
    reset_connection,
    push_l7_signature,
]

TOOL_NAMES = {t.name: t for t in TOOLS}


# ─────────────────────────────────────────────────────────────────────────────
# STATE
# ─────────────────────────────────────────────────────────────────────────────
class AgentState(TypedDict):
    messages: Annotated[Sequence[BaseMessage], operator.add]
    event: dict           # raw L7 (+ L4 context) event dict
    final_report: dict    # populated by the report node


# ─────────────────────────────────────────────────────────────────────────────
# BUILD THE GRAPH
# ─────────────────────────────────────────────────────────────────────────────
def _build_graph():
    """
    Build and compile the LangGraph state machine.
    Called once; the result is cached at module level.
    """
    google_key = os.environ.get("GOOGLE_API_KEY", "")
    if not google_key:
        raise EnvironmentError(
            "GOOGLE_API_KEY environment variable is not set. "
            "Get a key at https://aistudio.google.com/app/apikey"
        )
    try:
        llm = ChatGoogleGenerativeAI(
            model="gemini-3.1-pro-preview",
            google_api_key=google_key,
            temperature=0,
        )
        llm = llm.bind_tools(TOOLS)
        print("[Agent] gemini-3.1-pro-preview LLM initialized with", len(TOOLS), "tools")
    except Exception as e:
        print(f"[Agent] LLM init error: {e}")
        raise e

    tool_node = ToolNode(TOOLS)

    system_prompt = SystemMessage(content="""You are VANGUARD's autonomous security agent — the AI brain of a Network Intrusion PREVENTION System (NIPS) built on HoneyProxy-X architecture.

Your decisions issue Verdict Tokens enforced by the L7 proxy in real-time AND apply kernel-level network rules.

══ ARCHITECTURE CONTEXT ══

The system uses a GRADUATED RESPONSE MODEL (not binary block/allow):

  Behavioral Score 0-39   → normal    → observe only
  Behavioral Score 40-69  → suspicious → monitor + rate-limit
  Behavioral Score 70-89  → hostile    → honeypot redirect (study attacker)
  Behavioral Score 90+    → critical   → hard block + quarantine
  Repeated hostile cycles → persistent → blackhole/subnet block

The L7 proxy has a 16-feature Adaptive Behavior Engine that scores every session continuously.
Score inputs: request rate, burst velocity, route discovery anomaly, login failures, entropy,
navigation flow anomaly, automation timing, hidden path access, sequential probing, etc.

══ TOOLS AVAILABLE ══
─ redis_lookup        : Get full L4/L7/proxy/honeypot history for an IP (ALWAYS start here)
─ firewall_block      : Block a SINGLE IP (iptables DROP + VERDICT_BLOCK token)
─ block_subnet        : Block an ENTIRE CIDR range (for distributed attacks from one ASN/prefix)
─ global_rate_limit   : Apply per-source hashlimit throttling on a port — works against ALL sources
─ behavioral_block    : Block by HTTP fingerprint (User-Agent, path pattern) — IP-AGNOSTIC
─ honeypot_redirect   : VERDICT_DECEIVE — proxy routes attacker to deception honeypot
─ reset_connection    : Send TCP RST to kill a single session
─ push_l7_signature   : Inject new regex into live proxy (blocks all sources sharing same payload)
─ incident_logger     : Write structured post-mortem (ALWAYS call last; set is_distributed=True for botnets)

══ DECISION PROTOCOL ══

STEP 1 — Always call redis_lookup first to get full context including behavioral score history.

STEP 2 — Evaluate the behavioral score and signals:
  • behavior_score in alert tells you how suspicious the session is (0-100)
  • behavior_signals shows which features triggered (e.g. hidden_admin_access, automation_timing)
  • If honeypot telemetry is present: attacker is already in the deception layer — observe more before blocking

STEP 3 — Determine if TARGETED or DISTRIBUTED:

  TARGETED (single or few IPs):
    • score 70-89, first offense → honeypot_redirect (study attack tools before blocking)
    • score 90+, CRITICAL severity → firewall_block (60+ min)
    • Novel payload → push_l7_signature
    • Single active session → reset_connection first

  DISTRIBUTED (many IPs, same pattern, botnet/DDoS indicators):
    • Sources share a tool/UA fingerprint → behavioral_block FIRST (IP-agnostic)
    • Sources from same CIDR/ASN → block_subnet on the prefix
    • Volumetric flood (SYN, HTTP, UDP) → global_rate_limit on the target port
    • Same payload across IPs → push_l7_signature (blocks all sources at once)
    • firewall_block individual IPs only as supplemental, never as primary defense

  Distributed indicators (look for these in the alert):
    • attack_type contains "Distributed", "DDoS", "Flood", or "Multi-Vector"
    • l4_flow_profile shows high alert counts in short window
    • is_distributed=True flag in the alert
    • Multiple attack types in unique_attacks list

STEP 3 — Always call incident_logger last with full reasoning.
          Set is_distributed=True if you applied subnet/behavioral/rate-limit mitigations.

Think step by step. Act decisively. You are PREVENTING attacks, not just logging.""")

    # ── Node: agent (LLM call) ───────────────────────────────────────────────
    def agent_node(state: AgentState):
        messages = [system_prompt] + list(state["messages"])
        response = llm.invoke(messages)
        if response.tool_calls:
            print(f"[Agent] Tool calls: {[tc['name'] for tc in response.tool_calls]}")
        return {"messages": [response]}

    # ── Node: tools ──────────────────────────────────────────────────────────
    # (handled by ToolNode)

    # ── Node: report ─────────────────────────────────────────────────────────
    def report_node(state: AgentState):
        """
        Assemble the final human-readable report from the message history.
        """
        # Extract the full ReAct thought chain
        thought_chain = []
        action_taken = "Unknown"
        
        for msg in state["messages"]:
            if isinstance(msg, AIMessage):
                content = msg.content or ""
                if content:
                    thought_chain.append({"role": "agent", "content": content})
                # Check for tool calls
                if hasattr(msg, "tool_calls") and msg.tool_calls:
                    for tc in msg.tool_calls:
                        thought_chain.append({
                            "role": "tool_call",
                            "tool": tc["name"],
                            "args": tc["args"]
                        })
                        # Determine final action from tool calls
                        if tc["name"] == "firewall_block":
                            action_taken = f"Blocked IP for {tc['args'].get('duration_minutes', 60)} minutes"
                        elif tc["name"] == "honeypot_redirect":
                            action_taken = "Redirected to honeypot"
                        elif tc["name"] == "reset_connection":
                            action_taken = f"Reset TCP connection on port {tc['args'].get('port', 80)}"
            elif hasattr(msg, "name") and msg.name:  # ToolMessage
                thought_chain.append({
                    "role": "observation",
                    "tool": msg.name,
                    "content": msg.content
                })

        event = state["event"]
        
        # Extract incident_id from incident_logger observation
        incident_id = f"INC-{uuid.uuid4().hex[:8].upper()}" # fallback
        for tc in thought_chain:
            if tc.get("role") == "observation" and tc.get("tool") == "incident_logger":
                import re
                m = re.search(r"\[(INC-[A-F0-9a-f]+)\]", tc["content"])
                if m:
                    incident_id = m.group(1)

        report = {
            "incident_id": incident_id,
            "timestamp": datetime.utcnow().isoformat(),
            "src_ip": event.get("src_ip", "unknown"),
            "attack_type": event.get("attack_type", "unknown"),
            "severity": event.get("severity", "UNKNOWN"),
            "path": event.get("path", "/"),
            "l4_context": event.get("l4_context", []),
            "action_taken": action_taken,
            "thought_chain": thought_chain,
        }
        return {"final_report": report}

    # ── Routing ──────────────────────────────────────────────────────────────
    def should_continue(state: AgentState) -> str:
        """
        If the last AI message has tool calls → call those tools.
        Otherwise → move to report generation.
        """
        last_message = state["messages"][-1]
        if isinstance(last_message, AIMessage) and last_message.tool_calls:
            return "call_tools"
        return "report"
        
    def after_tools(state: AgentState) -> str:
        """
        If the tools just executed included the incident_logger,
        terminate the loop and go to report.
        """
        for msg in reversed(state["messages"]):
            if hasattr(msg, "tool_calls"):
                break # Reached the AIMessage that requested the tools
            if getattr(msg, "name", "") == "incident_logger":
                return "report"
        return "agent"

    # ── Build graph ──────────────────────────────────────────────────────────
    graph = StateGraph(AgentState)
    graph.add_node("agent", agent_node)
    graph.add_node("tools", tool_node)
    graph.add_node("report", report_node)

    graph.set_entry_point("agent")

    graph.add_conditional_edges(
        "agent",
        should_continue,
        {
            "call_tools": "tools",
            "report": "report",
        },
    )
    graph.add_conditional_edges(
        "tools", 
        after_tools,
        {
            "report": "report",
            "agent": "agent"
        }
    )
    graph.add_edge("report", END)

    return graph.compile()


# ── Module-level compiled graph (lazy) ──────────────────────────────────────
_graph = None

def _get_graph():
    global _graph
    if _graph is None:
        _graph = _build_graph()
    return _graph


# ─────────────────────────────────────────────────────────────────────────────
# PUBLIC ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────
def run_agent(event: dict) -> dict:
    """
    Run the ReAct agent for a given security event.

    Args:
        event: dict with keys:
            src_ip        — attacker IP
            attack_type   — e.g. "SQL Injection"
            severity      — CRITICAL / HIGH / MEDIUM / LOW
            path          — HTTP path where the attack was seen
            method        — HTTP method (GET/POST/…)
            payload       — snippet of the malicious payload
            l4_context    — list of L4 event types from Redis (may be empty)
            timestamp     — string timestamp

    Returns:
        Final report dict with thought_chain and action_taken.
    """
    graph = _get_graph()

    layer  = event.get("layer", "L7")
    l4_ctx = event.get("l4_context", [])

    # ── Build layer-appropriate alert message ─────────────────────────────────
    if layer == "L4":
        fp             = event.get("l4_flow_profile", {})
        is_distributed = event.get("is_distributed", False)
        sev_dist       = fp.get("severity_dist", {})
        sev_str        = "  ".join(f"{k}: {v}" for k, v in sev_dist.items())
        swarm_ips      = fp.get("swarm_ips", [])
        swarm_subnets  = fp.get("swarm_subnets", [])
        single_subnet  = fp.get("single_subnet", False)

        dist_header = ""
        if is_distributed:
            subnet_advice = (
                "YES - block_subnet is highly effective here"
                if single_subnet else
                "NO - use behavioral_block or global_rate_limit instead"
            )
            dist_header = (
                f"\nWARNING: DISTRIBUTED ATTACK - {fp.get('total_alerts','?')} sources\n"
                f"  Attacking IPs (sample): {', '.join(swarm_ips[:10]) or 'unknown'}\n"
                f"  Shared /24 subnets    : {', '.join(swarm_subnets) or 'various'}\n"
                f"  Single-subnet swarm   : {subnet_advice}\n"
                f"\n  DO NOT just block individual IPs - it will not stop this attack.\n"
                f"  - If IPs share a subnet -> block_subnet\n"
                f"  - If attack tool is identifiable -> behavioral_block\n"
                f"  - For volumetric flood -> global_rate_limit\n"
                f"  - Always push_l7_signature to stop payload reuse across IPs\n"
            )

        # Per-type breakdown table
        per_type_table = ""
        for at, info in fp.get("per_type", {}).items():
            per_type_table += (
                f"  - {at}: {info['count']} alerts @ {info['rate_per_s']}/s "
                f"({info['pct']}% of window) — worst={info['worst_sev']}\n"
            )
        if not per_type_table:
            for at in fp.get("unique_attacks", []):
                per_type_table += f"  - {at}\n"
            per_type_table = per_type_table or f"  {fp.get('attack_summary', event.get('payload', 'N/A'))}\n"

        # Timeline section
        tl = fp.get("timeline", {})
        timeline_str = ""
        if tl:
            timeline_str = (
                f"\n── Attack Timeline ──────────────────────────────────────────────────\n"
                f"Trend             : {tl.get('trend', 'unknown')}\n"
                f"Window thirds     : early={tl.get('early_count', 0)} | "
                f"mid={tl.get('mid_count', 0)} | late={tl.get('late_count', 0)}\n"
                f"Peak 10-s burst   : {tl.get('peak_10s', '?')} alerts\n"
                f"Total span        : {tl.get('total_span_s', '?')}s\n"
            )

        prompt_content = (
            f"SECURITY ALERT — Layer 4 {'DISTRIBUTED ' if is_distributed else ''}Network Threat\n"
            f"{dist_header}\n"
            f"Source IP          : {event.get('src_ip', 'unknown')}\n"
            f"Is Distributed     : {'YES — ' + str(len(swarm_ips)) + ' IPs' if is_distributed else 'No — single source'}\n"
            f"Worst Severity     : {event.get('severity', 'UNKNOWN')}\n"
            f"Attack Profile     : {event.get('attack_type', 'unknown')}\n"
            f"\n── Observation Window ───────────────────────────────────────────────\n"
            f"Window Duration    : {fp.get('window_s', '?')}s\n"
            f"Total Alerts       : {fp.get('total_alerts', '?')}\n"
            f"Alert Rate         : {fp.get('rate_per_s', '?')} alerts/s\n"
            f"Multi-Vector       : {'YES — ' + str(len(fp.get('unique_attacks', []))) + ' distinct techniques' if fp.get('is_multi_vector') else 'No — single attack type'}\n"
            f"Escalating         : {'⚠ YES — new attack types in second half of window' if fp.get('is_escalating') else 'No'}\n"
            f"\n── Per-Attack-Type Breakdown ─────────────────────────────────────────\n"
            f"{per_type_table}"
            f"\n── Severity Distribution ─────────────────────────────────────────────\n"
            f"  {sev_str}  (CRITICAL: {fp.get('critical_pct', '?')}%)\n"
            f"\n── Target Services ───────────────────────────────────────────────────\n"
            f"  Ports/Services: {', '.join(fp.get('dst_services', fp.get('dst_ports', []))) or 'varied'}\n"
            f"  Port frequency: {fp.get('port_freq', {})}\n"
            f"{timeline_str}"
            f"\n{'─' * 68}\n"
            f"{'DISTRIBUTED: per-IP blocking is insufficient. Use subnet/behavioral/rate-limit tools.' if is_distributed else 'Start with redis_lookup for full IP history, then apply targeted mitigation.'}\n"
            f"Always end with incident_logger (is_distributed={'True' if is_distributed else 'False'})."
        )
    else:
        l4_str = (
            f"L4 Cross-Layer Context: This IP was also flagged at L4 for: {', '.join(l4_ctx)}."
            if l4_ctx else
            "L4 Cross-Layer Context: No prior L4 events for this IP."
        )
        prompt_content = f"""SECURITY ALERT — Layer 7 HTTP Attack Detected (Proxy Intercepted)

Source IP    : {event.get("src_ip", "unknown")}
Attack Type  : {event.get("attack_type", "unknown")}
Severity     : {event.get("severity", "UNKNOWN")}
HTTP Method  : {event.get("method", "GET")}
HTTP Path    : {event.get("path", "/")}
Payload      : {event.get("payload", "N/A")[:300]}
Timestamp    : {event.get("timestamp", datetime.utcnow().isoformat())}

{l4_str}

The L7 proxy has already blocked this request. Analyze the threat context,
decide on a verdict (block/deceive/reset), and log the incident."""

    user_message = HumanMessage(content=prompt_content)

    initial_state: AgentState = {
        "messages": [user_message],
        "event": event,
        "final_report": {},
    }

    print(f"[Agent] Invoking graph for {layer} event from {event.get('src_ip', '?')}...")
    try:
        result = graph.invoke(initial_state)
    except Exception as e:
        print(f"[Agent] Graph error: {e}")
        return {}

    return result.get("final_report", {})



# ─────────────────────────────────────────────────────────────────────────────
# CLI smoke test
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import pprint
    test_event = {
        "src_ip": "10.0.0.99",
        "attack_type": "SQL Injection",
        "severity": "CRITICAL",
        "method": "POST",
        "path": "/login",
        "payload": "' OR 1=1 --",
        "timestamp": datetime.utcnow().isoformat(),
        "l4_context": ["TCP Port Scan", "Brute Force SSH"],
    }
    report = run_agent(test_event)
    pprint.pprint(report)
