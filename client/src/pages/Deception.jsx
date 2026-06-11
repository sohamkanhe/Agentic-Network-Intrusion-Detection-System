import React, { useState, useEffect, useRef } from 'react';
import './Deception.css';
import {
  Bug, Shield, Terminal, Key, Eye, ArrowRight,
  Layers, AlertTriangle, Activity, Zap, ShieldAlert,
  Radio, RefreshCw
} from 'lucide-react';
import { useNIDS } from '../context/NIDSContext';

// ── Helpers ───────────────────────────────────────────────────────────────────
const scoreColor = s => {
  if (s >= 90) return 'var(--accent-red)';
  if (s >= 70) return '#ff6b35';
  if (s >= 40) return '#f59e0b';
  return 'var(--accent-green)';
};

const decisionInfo = (decision, destination) => {
  if (destination === 'honeypot') return { label: 'HONEYPOT', cls: 'act-hp',   rowCls: 'row-hp' };
  if (destination === 'blocked')  return { label: 'BLOCKED',  cls: 'act-block', rowCls: 'row-blocked' };
  if (decision === 'hostile')     return { label: 'HOSTILE',  cls: 'act-block', rowCls: 'row-hostile' };
  if (decision === 'suspicious')  return { label: 'SUSPIC.',  cls: 'act-susp',  rowCls: 'row-suspicious' };
  return { label: 'NORMAL', cls: 'act-normal', rowCls: '' };
};

const evIcon = type => {
  switch (type) {
    case 'command_attempt':  return <Terminal size={12} />;
    case 'credential_entry': return <Key size={12} />;
    case 'exploit_attempt':  return <Bug size={12} />;
    case 'suspicious_path':  return <Eye size={12} />;
    default:                 return <Activity size={12} />;
  }
};

const phaseBadge = phase => {
  const map = {
    initial:               { label: 'Initial',     cls: 'phase-initial' },
    authenticated:         { label: 'Auth\'d',      cls: 'phase-auth' },
    post_auth_exploration: { label: 'Exploring',   cls: 'phase-explore' },
    staging:               { label: 'Staging',     cls: 'phase-stage' },
  };
  return map[phase] || { label: phase || 'Unknown', cls: 'phase-initial' };
};

// ── Score Bar ─────────────────────────────────────────────────────────────────
const ScoreBar = ({ score }) => (
  <div className="score-wrap">
    <div className="score-track">
      <div className="score-fill" style={{ width: `${Math.min(score, 100)}%`, background: scoreColor(score) }} />
    </div>
    <span className="score-num mono" style={{ color: scoreColor(score) }}>{score.toFixed(0)}</span>
  </div>
);

// ── Terminal Modal ────────────────────────────────────────────────────────────
const TerminalModal = ({ events, onClose }) => {
  const ref = useRef(null);
  useEffect(() => { if (ref.current) ref.current.scrollTop = ref.current.scrollHeight; }, [events]);
  return (
    <div className="terminal-backdrop" onClick={e => e.target === e.currentTarget && onClose()}>
      <div className="terminal-box">
        <div className="terminal-bar">
          <div className="term-dots">
            <div className="dot dot-r" /><div className="dot dot-y" /><div className="dot dot-g" />
          </div>
          <span className="term-title">honeypot-terminal — live attacker telemetry</span>
          <button className="term-close" onClick={onClose}>✕ close</button>
        </div>
        <div className="terminal-body" ref={ref}>
          {events.length === 0
            ? <span className="term-wait">Awaiting attacker sessions…</span>
            : events.slice(0, 100).map((ev, i) => (
              <div key={i} className="term-entry">
                <span className="term-ts">[{ev.timestamp || '??:??:??'}]</span>
                <span className="term-type">{ev.event_type?.replace(/_/g, '-')}</span>
                <div className="term-path">{ev.src_ip || ev.source_ip} → {ev.path || '/'}</div>
                {ev.details?.command && <div className="term-cmd">$ {ev.details.command}</div>}
                {ev.details?.username && !ev.details?.command && <div className="term-cmd">👤 user: {ev.details.username}</div>}
                {i === events.length - 1 && <div className="term-blink">▌ STREAMING</div>}
              </div>
            ))
          }
        </div>
      </div>
    </div>
  );
};

// ── Session Grid ──────────────────────────────────────────────────────────────
const SessionGrid = ({ sessions }) => {
  const [search, setSearch] = useState('');
  const filtered = sessions.filter(s =>
    !search || (s.source_ip || '').includes(search) || (s.decision || '').includes(search)
  );
  return (
    <div className="dec-panel glass-panel">
      <div className="dec-panel-hdr">
        <div className="dec-panel-title"><Radio size={14} />Live Session Grid</div>
        <input className="dec-search" placeholder="Filter by IP or state…" value={search} onChange={e => setSearch(e.target.value)} />
      </div>
      <div className="session-table-wrap">
        <table className="session-table">
          <thead>
            <tr>
              <th>Source IP</th><th>Session</th><th>Score</th>
              <th>State</th><th>Streak</th><th>Cycles</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 && <tr><td colSpan={6} className="tbl-empty">No active sessions</td></tr>}
            {filtered.map((s, i) => {
              const { label, cls, rowCls } = decisionInfo(s.decision, s.destination);
              return (
                <tr key={s.session_key || i} className={`s-row ${rowCls}`}>
                  <td className="mono">{s.source_ip}</td>
                  <td className="mono text-muted">{(s.session_key || '').slice(0, 8)}…</td>
                  <td><ScoreBar score={s.threat_score || 0} /></td>
                  <td><span className={`act-badge ${cls}`}>{label}</span></td>
                  <td className="mono text-center">{s.hostile_streak > 0 ? `🔥 ${s.hostile_streak}` : '—'}</td>
                  <td className="mono text-center text-muted">{s.hostile_transitions || 0}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
};

// ── Honeypot Feed ─────────────────────────────────────────────────────────────
const HoneypotFeed = ({ events }) => (
  <div className="dec-panel glass-panel">
    <div className="dec-panel-hdr">
      <div className="dec-panel-title"><Bug size={14} />Live Honeypot Feed</div>
      <span className="dec-count">{events.length} events</span>
    </div>
    <div className="hp-feed-list">
      {events.length === 0
        ? <div className="feed-empty"><span>🍯</span><span>No honeypot events yet — attackers routed here when score ≥ 70</span></div>
        : events.slice(0, 60).map((ev, i) => (
          <div key={i} className={`hp-feed-row ev-${ev.event_type || 'interaction'}`}>
            <div className="ev-icon">{evIcon(ev.event_type)}</div>
            <div className="ev-content">
              <div className="ev-line1">
                <span className="mono ev-ip">{ev.src_ip}</span>
                <ArrowRight size={10} className="text-muted" />
                <span className="mono ev-path">{(ev.path || '/').slice(0, 45)}</span>
                <span className={`ev-type-badge ev-${ev.event_type}`}>
                  {(ev.event_type || 'interaction').replace(/_/g, ' ')}
                </span>
              </div>
              {ev.details?.command && <div className="ev-cmd mono">$ {ev.details.command.slice(0, 55)}</div>}
              {ev.details?.username && !ev.details?.command && <div className="ev-cmd mono">👤 {ev.details.username}</div>}
            </div>
            <span className="ev-time mono text-muted">{ev.timestamp || ''}</span>
          </div>
        ))
      }
    </div>
  </div>
);

// ── Campaigns ─────────────────────────────────────────────────────────────────
const Campaigns = ({ stats }) => {
  const campaigns = stats.active_campaigns || [];
  const phases    = stats.phase_distribution || {};
  return (
    <div className="dec-panel glass-panel">
      <div className="dec-panel-hdr">
        <div className="dec-panel-title"><AlertTriangle size={14} />Active Campaigns</div>
        <span className="dec-count">{campaigns.length} active</span>
      </div>
      <div className="phase-chips">
        {Object.entries(phases).map(([phase, count]) => {
          const pb = phaseBadge(phase);
          return (
            <div key={phase} className={`phase-chip ${pb.cls}`}>
              <span className="phase-count">{count}</span>
              <span className="phase-name">{pb.label}</span>
            </div>
          );
        })}
        {Object.keys(phases).length === 0 && <span className="text-muted" style={{ fontSize: '0.76rem' }}>No active attacker phases</span>}
      </div>
      <div className="campaign-list">
        {campaigns.length === 0 && <div className="tbl-empty">No active campaigns</div>}
        {campaigns.map((c, i) => (
          <div key={i} className="campaign-row">
            <div className="campaign-hdr">
              <span className="mono campaign-ip">{c.ip}</span>
              <span className={`phase-chip ${phaseBadge(c.phase).cls}`}>{phaseBadge(c.phase).label}</span>
            </div>
            <div className="campaign-meta">{c.request_count} reqs · {c.duration_s}s · {c.login_attempts} logins</div>
            {c.commands?.length > 0 && (
              <div className="campaign-cmds">
                {c.commands.map((cmd, j) => <span key={j} className="mono cmd-chip">$ {cmd.slice(0, 40)}</span>)}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
};

// ── All Traffic Table ─────────────────────────────────────────────────────────
const TrafficTable = ({ sessions, title, subtitle, emptyMsg }) => (
  <div className="dec-panel glass-panel">
    <div className="dec-panel-hdr">
      <div className="dec-panel-title"><Layers size={14} />{title}</div>
      <span className="dec-count">{subtitle}</span>
    </div>
    <div className="traffic-tbl-hdr">
      <span>ACTION</span><span>SOURCE IP</span><span>SESSION</span>
      <span>METHOD</span><span>SCORE</span><span>ATTACK TYPE</span>
    </div>
    {sessions.length === 0
      ? <div className="feed-empty"><Shield size={28} opacity={0.3} /><span>{emptyMsg || 'No sessions yet'}</span></div>
      : sessions.slice(0, 60).map((s, i) => {
        const { label, cls, rowCls } = decisionInfo(s.decision, s.destination);
        return (
          <div key={s.session_key || i} className={`traffic-row ${rowCls}`}>
            <span className={`act-badge ${cls}`}>{label}</span>
            <span className="mono" style={{ fontSize: '0.75rem', color: 'var(--accent-cyan)' }}>{s.source_ip || s.src_ip || '—'}</span>
            <span className="mono text-muted" style={{ fontSize: '0.68rem' }}>{(s.session_key || '—').slice(0, 8)}…</span>
            <span className="mono" style={{ fontSize: '0.75rem' }}>{s.method || 'ANY'}</span>
            <ScoreBar score={s.threat_score || 0} />
            <span className="text-muted" style={{ fontSize: '0.72rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{s.attack_type || '—'}</span>
          </div>
        );
      })
    }
  </div>
);

// ── Main Page ─────────────────────────────────────────────────────────────────
const LADDER = [
  { range: '0–39',  label: 'NORMAL',     col: 'var(--accent-green)', action: 'Forward → Backend',   key: 'normal' },
  { range: '40–69', label: 'SUSPICIOUS', col: '#f59e0b',              action: 'Monitor + Alert',     key: 'suspicious' },
  { range: '70–89', label: 'HOSTILE',    col: '#ff6b35',              action: 'Redirect → Honeypot', key: 'hostile' },
  { range: '90+',   label: 'CRITICAL',   col: 'var(--accent-red)',    action: 'Block + Quarantine',  key: 'blocked' },
];

const Deception = () => {
  const { sessionGrid, sessionSummary, honeypotStats, honeypotEvents, proxyStats, isConnected } = useNIDS();
  const [tab, setTab]         = useState('sessions');
  const [terminalOpen, setTerminalOpen] = useState(false);
  const [clock, setClock]     = useState(() => new Date().toLocaleTimeString('en-US', { hour12: false }));

  useEffect(() => {
    const id = setInterval(() => setClock(new Date().toLocaleTimeString('en-US', { hour12: false })), 1000);
    return () => clearInterval(id);
  }, []);

  const honeypotSessions = sessionGrid.filter(s => s.destination === 'honeypot');
  const normalSessions   = sessionGrid.filter(s => s.destination !== 'honeypot' && s.decision === 'normal');
  const attackSessions   = sessionGrid.filter(s => s.decision !== 'normal' || s.destination === 'honeypot');

  const TABS = [
    { id: 'sessions',  label: '🌐 Session Grid',    count: sessionGrid.length },
    { id: 'honeypot',  label: '🍯 Honeypot Feed',   count: honeypotEvents.length },
    { id: 'campaigns', label: '⚠️ Campaigns',        count: (honeypotStats.active_campaigns || []).length },
    { id: 'traffic',   label: '⚡ All Traffic',      count: sessionGrid.length },
    { id: 'attacks',   label: '🔥 Attack Sessions',  count: attackSessions.length },
    { id: 'clean',     label: '✅ Clean Traffic',    count: normalSessions.length },
  ];

  const blockRate = proxyStats.requests_total > 0
    ? ((proxyStats.requests_blocked / proxyStats.requests_total) * 100).toFixed(1)
    : '0.0';

  return (
    <div className="deception-page">
      {terminalOpen && <TerminalModal events={honeypotEvents} onClose={() => setTerminalOpen(false)} />}

      {/* ── Header ── */}
      <div className="page-header">
        <div>
          <h2>Deception Operations</h2>
          <p className="page-subtitle">HoneyProxy-X · Behavioral Engine · Session State Machine · Live Honeypot</p>
        </div>
        <div className="flex items-center gap-3">
          <div className="arch-pipeline">
            <span className="pipe-n attacker">Attacker</span><span className="pipe-arr">→</span>
            <span className="pipe-n proxy">:8080</span><span className="pipe-arr">→</span>
            <span className="pipe-n backend">:5000</span><span className="pipe-arr">↘</span>
            <span className="pipe-n honey">:8888 🍯</span>
          </div>
          <div className="dec-clock mono">{clock}</div>
          {isConnected
            ? <div className="badge badge-green flex items-center gap-2"><span className="pulse-dot" />LIVE</div>
            : <div className="badge badge-red">OFFLINE</div>
          }
        </div>
      </div>

      {/* ── Status bar ── */}
      <div className="dec-status-bar glass-panel">
        <div className="status-item"><div className={`status-dot ${isConnected ? 'green' : 'red'}`} /><strong>{isConnected ? 'WebSocket Connected' : 'Disconnected'}</strong></div>
        <div className="status-item">L7 Proxy: <strong>:8080</strong></div>
        <div className="status-item">Backend: <strong>:5000</strong></div>
        <div className="status-item">Honeypot: <strong>:8888</strong></div>
        <div className="status-item">API: <strong>:8000</strong></div>
        <div className="status-item" style={{ marginLeft: 'auto' }}>
          Block rate: <strong style={{ color: Number(blockRate) > 0 ? 'var(--accent-red)' : 'var(--accent-green)' }}>{blockRate}%</strong>
        </div>
      </div>

      {/* ── Overview cards ── */}
      <div className="dec-overview">
        {[
          { label: 'Active Sessions', value: sessionSummary.total || 0,                col: 'var(--accent-cyan)',   sub: `${sessionSummary.normal || 0} normal` },
          { label: 'Suspicious',      value: sessionSummary.suspicious || 0,           col: '#f59e0b',              sub: 'score 40–69' },
          { label: 'Hostile',         value: sessionSummary.hostile || 0,              col: '#ff6b35',              sub: 'score ≥ 70' },
          { label: 'In Honeypot',     value: sessionSummary.honeypot || 0,             col: 'var(--accent-orange)', sub: 'active deception' },
          { label: 'Shell Commands',  value: honeypotStats.total_commands || 0,        col: '#a78bfa',              sub: 'captured' },
          { label: 'Credentials',     value: honeypotStats.total_credentials || 0,     col: '#f59e0b',              sub: 'harvested' },
        ].map(({ label, value, col, sub }) => (
          <div key={label} className="dec-card glass-panel" style={{ '--card-col': col }}>
            <div className="dec-card-label">{label}</div>
            <div className="dec-card-value mono" style={{ color: col }}>{value}</div>
            <div className="dec-card-sub">{sub}</div>
          </div>
        ))}
      </div>

      {/* ── Graduated Response Ladder ── */}
      <div className="dec-ladder glass-panel">
        <div className="ladder-title">Graduated Response Model — Behavioral Score → Action</div>
        <div className="ladder-steps">
          {LADDER.map((step, i) => (
            <React.Fragment key={step.label}>
              <div className="ladder-step">
                <div className="step-range mono" style={{ color: step.col }}>{step.range}</div>
                <div className="step-label" style={{ color: step.col, borderColor: step.col }}>{step.label}</div>
                <div className="step-action text-muted">{step.action}</div>
                <div className="step-count mono" style={{ color: step.col }}>{sessionSummary[step.key] || 0}</div>
              </div>
              {i < 3 && <ArrowRight size={14} className="ladder-arrow" />}
            </React.Fragment>
          ))}
        </div>
      </div>

      {/* ── Tabs ── */}
      <div className="flex items-center" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: '10px' }}>
        <div className="dec-tabs">
          {TABS.map(t => (
            <button key={t.id} className={`dec-tab ${tab === t.id ? 'active' : ''}`} onClick={() => setTab(t.id)}>
              {t.label}
              {t.count > 0 && <span className="tab-count">{t.count}</span>}
            </button>
          ))}
        </div>
        {tab === 'honeypot' && (
          <button className="terminal-btn" onClick={() => setTerminalOpen(true)}>
            <Terminal size={13} /> Open Terminal
          </button>
        )}
      </div>

      {/* ── Tab Content ── */}
      <div className="dec-tab-content">
        {tab === 'sessions'  && <SessionGrid sessions={sessionGrid} />}
        {tab === 'honeypot'  && <HoneypotFeed events={honeypotEvents} />}
        {tab === 'campaigns' && <Campaigns stats={honeypotStats} />}
        {tab === 'traffic'   && (
          <div className="two-col">
            <TrafficTable sessions={sessionGrid}      title="All Sessions"      subtitle="All traffic"                   emptyMsg="No sessions yet" />
            <TrafficTable sessions={honeypotSessions} title="Honeypot Sessions" subtitle="Redirected attacker sessions"  emptyMsg="No attackers redirected yet" />
          </div>
        )}
        {tab === 'attacks'   && <TrafficTable sessions={attackSessions} title="Attack Sessions" subtitle="Hostile & suspicious" emptyMsg="No attack sessions" />}
        {tab === 'clean'     && <TrafficTable sessions={normalSessions} title="Clean Traffic"   subtitle="Safe — forwarded to backend" emptyMsg="No clean sessions" />}
      </div>
    </div>
  );
};

export default Deception;
