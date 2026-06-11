"""
l7_behavior.py — Adaptive Behavioral Intelligence Engine
Ported from honey-proxy-deception-firewall AdaptiveBehaviorEngine.

Provides:
  - 16-feature weighted behavioral scoring per session
  - Rolling baseline modeling (adapts to normal traffic)
  - Temporal momentum scoring
  - SessionStateTracker: hostile streaks, sticky honeypot, graduated routing
"""

from __future__ import annotations

import math
import re
import statistics
import threading
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Optional

# ─────────────────────────────────────────────────────────────────────────────
# CONSTANTS
# ─────────────────────────────────────────────────────────────────────────────

HIDDEN_PATH_MARKERS = (
    "/admin", "/administrator", "/wp-admin", "/phpmyadmin",
    "/internal", "/manage", "/console", "/shell", "/db-login",
    "/files", "/graphql", "/metrics", "/actuator", "/api/c2",
    "/server-status", "/debug", "/config", "/.env",
)

NORMAL_NAV_EDGES = {
    ("/", "/products"), ("/", "/login"), ("/", "/support"),
    ("/products", "/cart"), ("/products", "/login"),
    ("/login", "/account"), ("/login", "/"), ("/support", "/"),
    ("/account", "/"), ("/cart", "/checkout"),
}


def clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


# ─────────────────────────────────────────────────────────────────────────────
# SESSION WINDOW
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class SessionWindow:
    timestamps:        deque = field(default_factory=lambda: deque(maxlen=600))
    routes:            deque = field(default_factory=lambda: deque(maxlen=600))
    intervals:         deque = field(default_factory=lambda: deque(maxlen=300))
    route_counter:     Counter = field(default_factory=Counter)
    transition_counter: Counter = field(default_factory=Counter)
    method_counter:    Counter = field(default_factory=Counter)
    entropy_values:    deque = field(default_factory=lambda: deque(maxlen=300))
    payload_sizes:     deque = field(default_factory=lambda: deque(maxlen=300))
    header_scores:     deque = field(default_factory=lambda: deque(maxlen=300))
    user_agents:       set = field(default_factory=set)

    request_count:      int = 0
    post_count:         int = 0
    login_attempts:     int = 0
    login_failures:     int = 0
    not_found_count:    int = 0
    hidden_path_hits:   int = 0
    port_probe_hits:    int = 0
    missing_cookie_hits: int = 0
    sequential_probe_hits: int = 0

    last_path:     str   = "/"
    last_ts:       float = 0.0
    last_score:    float = 0.0
    last_decision: str   = "normal"


# ─────────────────────────────────────────────────────────────────────────────
# ROLLING BASELINE
# ─────────────────────────────────────────────────────────────────────────────

class RollingBaseline:
    def __init__(self, alpha: float = 0.08) -> None:
        self.alpha = alpha
        self.means: dict[str, float] = defaultdict(float)
        self.vars:  dict[str, float] = defaultdict(lambda: 1.0)
        self.initialized: set = set()

    def update(self, metrics: dict[str, float]) -> None:
        for key, value in metrics.items():
            if key not in self.initialized:
                self.means[key] = float(value)
                self.vars[key]  = 1.0
                self.initialized.add(key)
                continue
            prev_mean = self.means[key]
            new_mean  = (1 - self.alpha) * prev_mean + self.alpha * float(value)
            variance  = (1 - self.alpha) * self.vars[key] + self.alpha * ((value - new_mean) ** 2)
            self.means[key] = new_mean
            self.vars[key]  = max(variance, 0.1)

    def z_risk(self, key: str, value: float, gain: float = 1.0) -> float:
        mean    = self.means.get(key, value)
        std_dev = max(math.sqrt(self.vars.get(key, 1.0)), 0.5)
        z = (value - mean) / std_dev
        return clamp(z / (3.0 * gain))


# ─────────────────────────────────────────────────────────────────────────────
# ADAPTIVE BEHAVIOR ENGINE
# ─────────────────────────────────────────────────────────────────────────────

class AdaptiveBehaviorEngine:
    """
    Weighted behavioral engine with dynamic baselines and temporal momentum.
    Avoids static signature-only routing decisions.
    """

    WEIGHTS = {
        "requests_per_minute":       0.12,
        "burst_velocity":            0.12,
        "repeated_endpoint_probing": 0.09,
        "route_discovery_anomaly":   0.10,
        "login_failure_ratio":       0.11,
        "port_exploration":          0.05,
        "session_irregularity":      0.06,
        "header_anomaly":            0.05,
        "payload_stat_anomaly":      0.05,
        "entropy_indicator":         0.06,
        "post_abuse_frequency":      0.09,
        "automation_timing":         0.10,
        "navigation_flow_anomaly":   0.08,
        "source_reputation":         0.03,
        "hidden_admin_access":       0.08,
        "sequential_probing":        0.04,
    }

    def __init__(self) -> None:
        self.lock     = threading.Lock()
        self.sessions: dict[str, SessionWindow] = {}
        self.baseline = RollingBaseline(alpha=0.07)

    def reset(self) -> None:
        with self.lock:
            self.sessions.clear()
            self.baseline = RollingBaseline(alpha=0.07)

    def ingest_request(
        self,
        session_key: str,
        source_ip: str,
        request_meta: dict[str, Any],
        historical_reputation: float = 0.0,
    ) -> dict[str, Any]:
        now_ts = time.time()
        with self.lock:
            window = self.sessions.get(session_key)
            if window is None:
                window = SessionWindow()
                window.last_ts = now_ts
                self.sessions[session_key] = window

            method        = (request_meta.get("method") or "GET").upper()
            path          = request_meta.get("path") or "/"
            payload_size  = int(request_meta.get("payload_size") or 0)
            payload_entropy = float(request_meta.get("payload_entropy") or 0.0)
            header_score  = float(request_meta.get("header_anomaly") or 0.0)
            user_agent    = (request_meta.get("user_agent") or "").strip()
            has_cookie    = bool(request_meta.get("has_cookie"))
            host_header   = (request_meta.get("host") or "").strip()

            window.request_count += 1
            window.timestamps.append(now_ts)
            window.routes.append(path)
            window.route_counter[path] += 1
            window.method_counter[method] += 1

            if method == "POST":
                window.post_count += 1
            if self._is_login_path(path) and method == "POST":
                window.login_attempts += 1
            if user_agent:
                window.user_agents.add(user_agent)
            if not has_cookie:
                window.missing_cookie_hits += 1
            if self._is_hidden_path(path):
                window.hidden_path_hits += 1
            if self._is_port_probe(path, host_header):
                window.port_probe_hits += 1
            if self._is_sequential_probe(window.last_path, path):
                window.sequential_probe_hits += 1
            if window.last_path:
                window.transition_counter[(window.last_path, path)] += 1
            if window.last_ts:
                interval = max(0.0, now_ts - window.last_ts)
                if interval > 0:
                    window.intervals.append(interval)

            window.last_path = path
            window.last_ts   = now_ts
            window.payload_sizes.append(payload_size)
            window.entropy_values.append(payload_entropy)
            window.header_scores.append(header_score)

            features   = self._calculate_features(window, historical_reputation)
            score_data = self._calculate_score(window.last_score, features)
            score      = score_data["final_score"]
            decision   = self._score_to_decision(score)

            if decision == "normal":
                self.baseline.update({
                    "requests_per_minute": features["requests_per_minute"] * 100,
                    "burst_velocity":      features["burst_velocity"] * 100,
                    "payload_size":        statistics.fmean(window.payload_sizes) if window.payload_sizes else 0.0,
                    "entropy":             statistics.fmean(window.entropy_values) if window.entropy_values else 0.0,
                })

            previous = window.last_score
            window.last_score    = score
            window.last_decision = decision

            top_signals = self._top_signals(features)

            return {
                "score":          score,
                "decision":       decision,
                "score_delta":    score - previous,
                "features":       features,
                "top_signals":    top_signals,
                "source_ip":      source_ip,
                "request_count":  window.request_count,
                "hidden_path_hits": window.hidden_path_hits,
            }

    def record_login_failure(self, session_key: str) -> None:
        with self.lock:
            window = self.sessions.get(session_key)
            if window:
                window.login_failures += 1

    def record_not_found(self, session_key: str) -> None:
        with self.lock:
            window = self.sessions.get(session_key)
            if window:
                window.not_found_count += 1

    # ── Feature Calculation ──────────────────────────────────────────────────

    def _calculate_features(self, window: SessionWindow, source_reputation: float) -> dict[str, float]:
        now_ts = time.time()
        requests_last_min = self._count_since(window.timestamps, now_ts - 60)
        burst_count       = self._max_window_count(window.timestamps, 5.0)

        rpm_risk   = max(clamp(requests_last_min / 90.0),
                         self.baseline.z_risk("requests_per_minute", float(requests_last_min), gain=1.5))
        burst_risk = max(clamp(burst_count / 16.0),
                         self.baseline.z_risk("burst_velocity", float(burst_count), gain=1.4))

        total   = max(window.request_count, 1)
        unique  = len(window.route_counter)
        top_hits = window.route_counter.most_common(1)[0][1] if window.route_counter else 0
        nf_ratio = window.not_found_count / total

        repeated_endpoint_probing = clamp(
            (top_hits / total) * 0.45 + nf_ratio * 0.35 +
            self._recent_path_revisit(window) * 0.20
        )

        route_disc_rate = unique / max(1.0, self._window_seconds(window.timestamps))
        route_discovery_anomaly = clamp(
            (unique / total) * 0.45
            + clamp(route_disc_rate * 6.0) * 0.20
            + clamp(window.hidden_path_hits / max(total * 0.22, 1.0)) * 0.35
        )

        login_failure_ratio = clamp(window.login_failures / max(window.login_attempts, 1))
        port_exploration    = clamp(window.port_probe_hits / total)

        ua_instability     = clamp((len(window.user_agents) - 1) / 3.0)
        cookie_instability = clamp(window.missing_cookie_hits / total)
        session_irregularity = clamp(ua_instability * 0.55 + cookie_instability * 0.45)

        header_anomaly = clamp(statistics.fmean(window.header_scores) if window.header_scores else 0.0)

        payload_mean = statistics.fmean(window.payload_sizes) if window.payload_sizes else 0.0
        payload_stat_anomaly = max(
            clamp(payload_mean / 5000.0),
            self.baseline.z_risk("payload_size", payload_mean, gain=1.2),
        )

        entropy_mean = statistics.fmean(window.entropy_values) if window.entropy_values else 0.0
        entropy_indicator = max(
            clamp((entropy_mean - 3.0) / 3.5),
            self.baseline.z_risk("entropy", entropy_mean, gain=1.3),
        )

        post_ratio         = window.post_count / total
        post_abuse_frequency = clamp((post_ratio - 0.25) / 0.75)
        automation_timing  = self._automation_risk(window.intervals)
        navigation_flow_anomaly = self._flow_anomaly(window.transition_counter)
        hidden_admin_access = clamp(window.hidden_path_hits / max(total * 0.2, 1.0))
        sequential_probing  = clamp(window.sequential_probe_hits / max(total * 0.25, 1.0))

        return {
            "requests_per_minute":       rpm_risk,
            "burst_velocity":            burst_risk,
            "repeated_endpoint_probing": repeated_endpoint_probing,
            "route_discovery_anomaly":   route_discovery_anomaly,
            "login_failure_ratio":       login_failure_ratio,
            "port_exploration":          port_exploration,
            "session_irregularity":      session_irregularity,
            "header_anomaly":            header_anomaly,
            "payload_stat_anomaly":      payload_stat_anomaly,
            "entropy_indicator":         entropy_indicator,
            "post_abuse_frequency":      post_abuse_frequency,
            "automation_timing":         automation_timing,
            "navigation_flow_anomaly":   navigation_flow_anomaly,
            "source_reputation":         clamp(source_reputation),
            "hidden_admin_access":       hidden_admin_access,
            "sequential_probing":        sequential_probing,
        }

    def _calculate_score(self, previous: float, features: dict[str, float]) -> dict[str, float]:
        weighted_sum = sum(features.get(k, 0.0) * w for k, w in self.WEIGHTS.items())
        raw_score    = clamp(weighted_sum) * 100.0

        elevated_keys = [
            "requests_per_minute", "burst_velocity", "route_discovery_anomaly",
            "repeated_endpoint_probing", "login_failure_ratio", "port_exploration",
            "post_abuse_frequency", "automation_timing", "navigation_flow_anomaly",
            "hidden_admin_access", "sequential_probing",
        ]
        elevated = [features.get(k, 0.0) for k in elevated_keys if features.get(k, 0.0) >= 0.55]
        pattern_boost = 0.0
        if len(elevated) >= 3:
            pattern_boost = (clamp((len(elevated) - 3) / 4.0) * 20.0
                             + clamp((statistics.fmean(elevated) - 0.55) / 0.45) * 10.0)

        volume_boost = 0.0
        if features.get("requests_per_minute", 0) >= 0.75 and features.get("burst_velocity", 0) >= 0.70:
            volume_boost = 10.0 + 10.0 * clamp(features.get("automation_timing", 0.0))

        rising   = max(0.0, raw_score - previous) * 0.45
        pressure = max(features.get(k, 0.0) for k in elevated_keys)
        calm     = 1.0 - max(features.get("requests_per_minute", 0),
                             features.get("burst_velocity", 0),
                             features.get("automation_timing", 0))
        decay    = max(0.0, previous * 0.02 * clamp(calm)) if pressure < 0.45 else 0.0

        final = (raw_score * 0.80 + previous * 0.20 + rising
                 + pattern_boost + volume_boost - decay)
        return {
            "raw_score":      round(raw_score, 2),
            "previous_score": round(previous, 2),
            "rising_momentum": round(rising, 2),
            "pattern_boost":  round(pattern_boost, 2),
            "volume_boost":   round(volume_boost, 2),
            "calm_decay":     round(decay, 2),
            "final_score":    round(clamp(final, 0.0, 100.0), 2),
        }

    def _top_signals(self, features: dict[str, float]) -> list[dict]:
        items = []
        for key, weight in self.WEIGHTS.items():
            v = features.get(key, 0.0)
            if v >= 0.35:
                items.append({"key": key, "risk": round(v * 100, 1),
                               "weighted": round(v * weight * 100, 2)})
        return sorted(items, key=lambda x: x["weighted"], reverse=True)[:6]

    # ── Routing Decision ─────────────────────────────────────────────────────

    @staticmethod
    def _score_to_decision(score: float) -> str:
        if score <= 39:  return "normal"
        if score <= 69:  return "suspicious"
        return "hostile"

    # ── Helpers ──────────────────────────────────────────────────────────────

    @staticmethod
    def _count_since(timestamps: deque, since_ts: float) -> int:
        return sum(1 for t in timestamps if t >= since_ts)

    @staticmethod
    def _max_window_count(timestamps: deque, width: float) -> int:
        if not timestamps:
            return 0
        vals = list(timestamps)
        left = max_c = 0
        for right, ts in enumerate(vals):
            while vals[left] < ts - width:
                left += 1
            max_c = max(max_c, right - left + 1)
        return max_c

    @staticmethod
    def _window_seconds(timestamps: deque) -> float:
        return max(1.0, timestamps[-1] - timestamps[0]) if len(timestamps) >= 2 else 1.0

    @staticmethod
    def _automation_risk(intervals: deque) -> float:
        if len(intervals) < 6:
            return 0.0
        mean = statistics.fmean(intervals)
        std  = statistics.pstdev(intervals) if len(intervals) > 1 else 0.0
        return clamp((clamp((0.9 - mean) / 0.9)) * 0.6 + (clamp((0.2 - std) / 0.2)) * 0.4)

    @staticmethod
    def _flow_anomaly(transitions: Counter) -> float:
        total = sum(transitions.values())
        if total == 0:
            return 0.0
        anomalous = sum(cnt for edge, cnt in transitions.items() if edge not in NORMAL_NAV_EDGES)
        return clamp(anomalous / total)

    @staticmethod
    def _recent_path_revisit(window: SessionWindow) -> float:
        if len(window.routes) < 8:
            return 0.0
        sample   = list(window.routes)[-12:]
        repeated = len(sample) - len(set(sample))
        return clamp(repeated / max(len(sample), 1))

    @staticmethod
    def _is_login_path(path: str) -> bool:
        low = path.lower()
        return "/login" in low or "/signin" in low or "/auth" in low

    @staticmethod
    def _is_hidden_path(path: str) -> bool:
        low = path.lower()
        return any(m in low for m in HIDDEN_PATH_MARKERS)

    @staticmethod
    def _is_port_probe(path: str, host: str) -> bool:
        SUSPICIOUS_PORTS = {"21","22","23","25","1433","3306","5432","6379","27017","8080","8443"}
        pm = re.search(r"[:%3A](\d{2,5})", path, re.I)
        hm = re.search(r":(\d{2,5})$", host)
        if pm and pm.group(1) in SUSPICIOUS_PORTS:
            return True
        if hm and hm.group(1) not in {"80", "443"}:
            return True
        return False

    @staticmethod
    def _split_numeric_tail(path: str):
        m = re.search(r"^(.*?)(\d+)(/?$)", path)
        if not m:
            return None
        return m.group(1), int(m.group(2))

    def _is_sequential_probe(self, prev: str, curr: str) -> bool:
        p = self._split_numeric_tail(prev or "")
        c = self._split_numeric_tail(curr or "")
        if p and c and p[0] == c[0]:
            return abs(c[1] - p[1]) <= 2
        return False


# ─────────────────────────────────────────────────────────────────────────────
# SESSION STATE TRACKER (in-memory, Redis-backed for persistence)
# ─────────────────────────────────────────────────────────────────────────────

class SessionState:
    def __init__(self, session_key: str, source_ip: str):
        self.session_key   = session_key
        self.source_ip     = source_ip
        self.decision      = "normal"
        self.destination   = "real"   # "real" | "honeypot" | "blocked"
        self.threat_score  = 0.0
        self.hostile_streak = 0
        self.hostile_since: Optional[float] = None
        self.suspicious_since: Optional[float] = None
        self.redirected_at: Optional[float] = None
        self.block_until: Optional[float] = None
        self.blocked_count = 0
        self.hostile_transitions = 0
        self.last_seen = time.time()
        self.lock = threading.Lock()


class SessionStateTracker:
    """
    Tracks per-session routing state across requests.
    Implements graduated response: normal → suspicious → hostile → honeypot → blocked.
    """

    REDIRECT_MIN_SCORE   = 70.0
    REDIRECT_MIN_STREAK  = 2
    REDIRECT_SUSTAIN_S   = 4.0
    BLOCK_THRESHOLD      = 3      # redirect cycles before hard block
    BLOCK_DURATION_S     = 600    # 10 min
    HOSTILE_MEMORY_S     = 24.0   # how long hostile_since lingers after calming

    def __init__(self) -> None:
        self._sessions: dict[str, SessionState] = {}
        self._lock = threading.Lock()

    def get_or_create(self, session_key: str, source_ip: str) -> SessionState:
        with self._lock:
            s = self._sessions.get(session_key)
            if s is None:
                s = SessionState(session_key, source_ip)
                self._sessions[session_key] = s
            return s

    def update_and_route(
        self,
        session_key: str,
        source_ip: str,
        score: float,
        raw_decision: str,
    ) -> tuple[str, str]:
        """
        Returns (decision, destination) after applying state machine logic.
        destination: "real" | "honeypot" | "blocked"
        """
        state = self.get_or_create(session_key, source_ip)
        now   = time.time()

        with state.lock:
            state.threat_score = score
            state.last_seen    = now
            prev_dest = state.destination

            # ── Update streak / timers ──────────────────────────────────────
            if raw_decision == "normal":
                state.suspicious_since = None
                if state.hostile_since and prev_dest != "honeypot":
                    age = now - state.hostile_since
                    if age > self.HOSTILE_MEMORY_S:
                        state.hostile_since  = None
                        state.hostile_streak = 0
                    else:
                        state.hostile_streak = max(state.hostile_streak - 1, 0)
                elif prev_dest != "honeypot":
                    state.hostile_streak = 0

            elif raw_decision == "suspicious":
                if state.suspicious_since is None:
                    state.suspicious_since = now
                if prev_dest != "honeypot" and not state.hostile_since:
                    state.hostile_streak = 0

            else:  # hostile
                if state.suspicious_since is None:
                    state.suspicious_since = now
                if state.hostile_since is None:
                    state.hostile_since = now
                state.hostile_streak += 1

            # ── Determine destination ──────────────────────────────────────
            is_blocked = bool(state.block_until and state.block_until > now)
            decision   = raw_decision

            if prev_dest == "honeypot":
                # Sticky: once in honeypot, stay there
                destination = "honeypot"
                decision    = "hostile"
                score       = max(score, 70.0)

            elif is_blocked:
                destination = "blocked"
                decision    = "hostile"
                score       = max(score, 92.0)

            elif (raw_decision == "hostile"
                  and state.hostile_transitions >= self.BLOCK_THRESHOLD):
                destination      = "blocked"
                decision         = "hostile"
                state.block_until = now + self.BLOCK_DURATION_S
                state.blocked_count += 1
                score = max(score, 95.0)

            elif self._should_redirect(state, score, now):
                destination = "honeypot"
                decision    = "hostile"
                if prev_dest != "honeypot":
                    state.hostile_transitions += 1
                    state.redirected_at = now
                score = max(score, 70.0)

            else:
                destination = "real"

            state.decision    = decision
            state.destination = destination
            state.threat_score = score

            # Clear expired block
            if not is_blocked and state.block_until and state.block_until <= now:
                state.block_until = None

            return decision, destination

    def _should_redirect(self, state: SessionState, score: float, now: float) -> bool:
        if not state.hostile_since:
            return False
        elapsed = now - state.hostile_since
        eff_score = max(score, state.threat_score)
        if eff_score < self.REDIRECT_MIN_SCORE:
            # Allow small tolerance if streak is high enough
            if not (state.hostile_streak >= self.REDIRECT_MIN_STREAK + 2
                    and eff_score >= self.REDIRECT_MIN_SCORE - 1.5):
                return False
        return state.hostile_streak >= self.REDIRECT_MIN_STREAK and elapsed >= self.REDIRECT_SUSTAIN_S

    def get_reputation(self, source_ip: str) -> float:
        """Returns 0.0–1.0 reputation score based on hostile history."""
        with self._lock:
            hostile_count = sum(
                1 for s in self._sessions.values()
                if s.source_ip == source_ip and s.hostile_transitions > 0
            )
        return clamp(hostile_count / 6.0)

    def summary(self) -> dict:
        with self._lock:
            sessions = list(self._sessions.values())
        return {
            "total":    len(sessions),
            "normal":   sum(1 for s in sessions if s.decision == "normal"),
            "suspicious": sum(1 for s in sessions if s.decision == "suspicious"),
            "hostile":  sum(1 for s in sessions if s.decision == "hostile"),
            "honeypot": sum(1 for s in sessions if s.destination == "honeypot"),
            "blocked":  sum(1 for s in sessions if s.destination == "blocked"),
        }


# Module-level singletons
behavior_engine  = AdaptiveBehaviorEngine()
session_tracker  = SessionStateTracker()
