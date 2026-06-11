import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
    Shield, Bug, Terminal, Key, Eye, ArrowRight,
    Layers, AlertTriangle, RefreshCw, Activity, Zap,
    ShieldAlert, ShieldCheck, Radio, Globe
} from 'lucide-react';
import { useNIDS } from '../context/NIDSContext';
import './HoneyCommand.css';

// ── Helpers ──────────────────────────────────────────────────────────────────

const fmtClock = () => new Date().toLocaleTimeString('en-US', { hour12: false });

const scoreColor = s => {
    if (s >= 90) return 'var(--accent-red)';
    if (s >= 70) return '#ff6b35';
    if (s >= 40) return '#f59e0b';
    return 'var(--accent-green)';
};

const decisionInfo = (decision, destination) => {
    if (destination === 'honeypot') return { label: 'HONEYPOT', cls: 'act-honeypot', rowCls: 'row-honeypot' };
    if (destination === 'blocked')  return { label: 'BLOCKED',  cls: 'act-blocked',  rowCls: 'row-blocked'  };
    if (decision === 'hostile')     return { label: 'HOSTILE',  cls: 'act-blocked',  rowCls: 'row-hostile'  };
    if (decision === 'suspicious')  return { label: 'SUSPIC.',  cls: 'act-suspicious',rowCls: 'row-suspicious'};
    return { label: 'NORMAL', cls: 'act-normal', rowCls: '' };
};

const evInfo = type => {
    switch(type) {
        case 'command_attempt':  return { label: 'CMD',   cls: 'badge-cmd',  iconCls: 'ev-command',    Icon: Terminal };
        case 'credential_entry': return { label: 'CRED',  cls: 'badge-cred', iconCls: 'ev-credential', Icon: Key };
        case 'exploit_attempt':  return { label: 'EXPL',  cls: 'badge-expl', iconCls: 'ev-exploit',    Icon: Bug };
        case 'suspicious_path':  return { label: 'PATH',  cls: 'badge-susp', iconCls: 'ev-suspicious', Icon: Eye };
        default:                 return { label: 'INFO',  cls: 'badge-susp', iconCls: 'ev-suspicious', Icon: Activity };
    }
};

const LADDER = [
    { range: '0–39',  label: 'NORMAL',     col: 'var(--accent-green)', action: 'Forward → Backend',   key: 'normal' },
    { range: '40–69', label: 'SUSPICIOUS', col: '#f59e0b',              action: 'Monitor + Alert',     key: 'suspicious' },
    { range: '70–89', label: 'HOSTILE',    col: '#ff6b35',              action: 'Redirect → Honeypot', key: 'hostile' },
    { range: '90+',   label: 'CRITICAL',   col: 'var(--accent-red)',    action: 'Block + Quarantine',  key: 'blocked' },
];

// ── Sub-components ────────────────────────────────────────────────────────────

const OverviewCard = ({ label, value, col, sub }) => (
    <div className="hcmd-card" style={{ '--card-accent': col }}>
        <div className="hcmd-card-label">{label}</div>
        <div className="hcmd-card-value">{value}</div>
        {sub && <div className="hcmd-card-sub">{sub}</div>}
    </div>
);

const ScoreBar = ({ score }) => (
    <div className="score-bar-wrap">
        <div className="score-track">
            <div className="score-fill" style={{ width: `${Math.min(score, 100)}%`, background: scoreColor(score) }} />
        </div>
        <span className="score-num" style={{ color: scoreColor(score) }}>{score.toFixed(0)}</span>
    </div>
);

// ── Traffic Table ─────────────────────────────────────────────────────────────
const TrafficTable = ({ sessions, title, subtitle, emptyMsg }) => (
    <div className="hcmd-panel">
        <div className="hcmd-panel-header">
            <div className="hcmd-panel-title">
                <Layers size={15} style={{ color: 'var(--accent-cyan)' }} />
                {title}
            </div>
            <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>{subtitle}</span>
        </div>
        <div className="hcmd-panel-body" style={{ padding: '10px' }}>
            <div className="hcmd-table-header">
                <span>ACTION</span>
                <span>SOURCE IP</span>
                <span>SESSION</span>
                <span>METHOD</span>
                <span>SCORE</span>
                <span>ATTACK TYPE</span>
            </div>
            {sessions.length === 0 ? (
                <div className="hcmd-empty"><Shield size={32} opacity={0.3} /><span>{emptyMsg || 'No sessions yet'}</span></div>
            ) : sessions.slice(0, 80).map((s, i) => {
                const { label, cls, rowCls } = decisionInfo(s.decision, s.destination);
                return (
                    <div key={s.session_key || i} className={`hcmd-traffic-row ${rowCls}`}>
                        <span className={`tr2-action ${cls}`}>{label}</span>
                        <span className="mono" style={{ fontSize: '11px', color: 'var(--accent-cyan)' }}>{s.source_ip || s.src_ip || '—'}</span>
                        <span className="mono" style={{ fontSize: '10px', color: 'var(--text-muted)' }} title={s.session_key}>{(s.session_key || '—').slice(0, 8)}…</span>
                        <span className="mono" style={{ fontSize: '11px' }}>{s.method || 'ANY'}</span>
                        <ScoreBar score={s.threat_score || 0} />
                        <span style={{ fontSize: '11px', color: 'var(--text-muted)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{s.attack_type || '—'}</span>
                    </div>
                );
            })}
        </div>
    </div>
);

// ── Honeypot Feed ─────────────────────────────────────────────────────────────
const HoneypotFeed = ({ events }) => (
    <div className="hcmd-panel">
        <div className="hcmd-panel-header">
            <div className="hcmd-panel-title">
                <Bug size={15} style={{ color: '#ff6b35' }} />
                Live Honeypot Feed
            </div>
            <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>{events.length} events captured</span>
        </div>
        <div className="hcmd-feed">
            {events.length === 0 ? (
                <div className="hcmd-empty" style={{ padding: '40px 16px' }}>
                    <span style={{ fontSize: '36px' }}>🍯</span>
                    <span>No honeypot events yet</span>
                    <span style={{ color: 'var(--text-muted)', fontSize: '11px' }}>Attackers are redirected here when behavioral score ≥ 70</span>
                </div>
            ) : events.slice(0, 60).map((ev, i) => {
                const { label, cls, iconCls, Icon } = evInfo(ev.event_type);
                const cmd = ev.details?.command;
                const user = ev.details?.username;
                return (
                    <div key={i} className={`hcmd-feed-row ${iconCls}`}>
                        <div className="hcmd-ev-icon" style={{ background: 'rgba(255,255,255,0.04)' }}>
                            <Icon size={13} />
                        </div>
                        <div className="hcmd-feed-content">
                            <div className="hcmd-feed-line1">
                                <span className="hcmd-feed-ip">{ev.src_ip || ev.source_ip}</span>
                                <ArrowRight size={10} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
                                <span className="hcmd-feed-path">{(ev.path || '/').slice(0, 45)}</span>
                                <span className={`hcmd-ev-badge ${cls}`}>{label}</span>
                            </div>
                            {(cmd || user) && (
                                <div className="hcmd-feed-detail">
                                    {cmd && `$ ${cmd.slice(0, 55)}`}
                                    {user && !cmd && `👤 ${user}`}
                                </div>
                            )}
                        </div>
                        <span className="hcmd-feed-time">{ev.timestamp || ''}</span>
                    </div>
                );
            })}
        </div>
    </div>
);

// ── Session Grid ──────────────────────────────────────────────────────────────
const SessionGrid = ({ sessions }) => {
    const [search, setSearch] = useState('');
    const filtered = sessions.filter(s =>
        !search || (s.source_ip || '').includes(search) || (s.decision || '').includes(search)
    );

    return (
        <div className="hcmd-panel" style={{ gridColumn: '1 / -1' }}>
            <div className="hcmd-panel-header">
                <div className="hcmd-panel-title">
                    <Radio size={15} style={{ color: 'var(--accent-cyan)' }} />
                    Behavioral Session Grid
                </div>
                <input
                    className="hcmd-search"
                    placeholder="Filter by IP or state…"
                    value={search}
                    onChange={e => setSearch(e.target.value)}
                />
            </div>
            <div className="hcmd-session-list">
                {filtered.length === 0 ? (
                    <div className="hcmd-empty"><Activity size={28} opacity={0.3} /><span>No active sessions</span></div>
                ) : filtered.map((s, i) => {
                    const { label, cls, rowCls } = decisionInfo(s.decision, s.destination);
                    return (
                        <div key={s.session_key || i} className={`hcmd-session-row ${rowCls}`}>
                            <span className="hcmd-session-ip">{s.source_ip}</span>
                            <span className="hcmd-session-key" title={s.session_key}>{(s.session_key||'').slice(0,10)}…</span>
                            <ScoreBar score={s.threat_score || 0} />
                            <span className={`tr2-action ${cls}`}>{label}</span>
                            <span className="streak-cell">{s.hostile_streak > 0 ? `🔥 ${s.hostile_streak}` : '—'}</span>
                        </div>
                    );
                })}
            </div>
        </div>
    );
};

// ── Terminal Modal ────────────────────────────────────────────────────────────
const TerminalModal = ({ events, onClose }) => {
    const bodyRef = useRef(null);

    useEffect(() => {
        if (bodyRef.current) bodyRef.current.scrollTop = bodyRef.current.scrollHeight;
    }, [events]);

    return (
        <div className="hcmd-terminal-backdrop" onClick={e => e.target === e.currentTarget && onClose()}>
            <div className="hcmd-terminal-box">
                <div className="hcmd-terminal-bar">
                    <div className="hcmd-terminal-dots">
                        <div className="dot dot-red" />
                        <div className="dot dot-yellow" />
                        <div className="dot dot-green" />
                    </div>
                    <span className="hcmd-terminal-title">honeypot-command-terminal — live attacker telemetry</span>
                    <button className="hcmd-terminal-close" onClick={onClose}>✕ close</button>
                </div>
                <div className="hcmd-terminal-body" ref={bodyRef}>
                    {events.length === 0 ? (
                        <span style={{ color: '#64748b' }}>Awaiting attacker sessions...</span>
                    ) : events.slice(0, 100).map((ev, i) => {
                        const cmd = ev.details?.command;
                        const user = ev.details?.username;
                        return (
                            <div key={i} className="term-entry">
                                <span className="term-ts">[{ev.timestamp || '??:??:??'}]</span>
                                <span className="term-type">{ev.event_type?.replace(/_/g, '-')}</span>
                                <div className="term-path">{ev.src_ip || ev.source_ip} → {ev.path || '/'}</div>
                                {cmd && <div className="term-cmd">$ {cmd}</div>}
                                {user && !cmd && <div className="term-cmd">👤 user: {user}</div>}
                                {i === events.length - 1 && <div className="term-blink">▌ STREAMING</div>}
                            </div>
                        );
                    })}
                </div>
            </div>
        </div>
    );
};

// ── Main Page ─────────────────────────────────────────────────────────────────
const HoneyCommand = () => {
    const { sessionGrid, sessionSummary, honeypotStats, honeypotEvents, proxyEvents, proxyStats, isConnected } = useNIDS();
    const [clock, setClock] = useState(fmtClock);
    const [activeTab, setActiveTab] = useState('traffic');
    const [terminalOpen, setTerminalOpen] = useState(false);

    useEffect(() => {
        const id = setInterval(() => setClock(fmtClock()), 1000);
        return () => clearInterval(id);
    }, []);

    const honeypotSessions = sessionGrid.filter(s => s.destination === 'honeypot');
    const normalSessions   = sessionGrid.filter(s => s.destination !== 'honeypot' && s.decision === 'normal');
    const attackSessions   = sessionGrid.filter(s => s.decision !== 'normal' || s.destination === 'honeypot');

    const TABS = [
        { id: 'traffic',   label: '⚡ All Traffic',      count: sessionGrid.length,     cls: 'count-cyan' },
        { id: 'sessions',  label: '🌐 Session Grid',     count: sessionGrid.length,     cls: 'count-cyan' },
        { id: 'honeypot',  label: '🍯 Honeypot Feed',    count: honeypotEvents.length,  cls: '' },
        { id: 'normal',    label: '✅ Clean Traffic',    count: normalSessions.length,  cls: 'count-cyan' },
        { id: 'attacks',   label: '🔥 Attack Sessions',  count: attackSessions.length,  cls: '' },
    ];

    return (
        <div className="hcmd-page">
            {terminalOpen && <TerminalModal events={honeypotEvents} onClose={() => setTerminalOpen(false)} />}

            {/* ── Header ── */}
            <div className="hcmd-header">
                <div className="hcmd-title-row">
                    <div className="hcmd-brand-icon"><Shield size={22} /></div>
                    <div className="hcmd-title">
                        <h2>HoneyProxy-X Command Center</h2>
                        <div className="hcmd-subtitle">Behavioral Engine · Graduated Response · Real-Time Deception</div>
                    </div>
                </div>
                <div className="hcmd-header-right">
                    <div className="hcmd-pipeline">
                        <span className="pipe-node attacker">Attacker</span>
                        <span className="pipe-arrow">→</span>
                        <span className="pipe-node proxy">:8080 Proxy</span>
                        <span className="pipe-arrow">→</span>
                        <span className="pipe-node backend">:5000 App</span>
                        <span className="pipe-arrow down">↘</span>
                        <span className="pipe-node honeypot">:8888 🍯</span>
                    </div>
                    <div className="hcmd-clock">{clock}</div>
                    {isConnected
                        ? <div className="badge badge-green flex items-center gap-2 hcmd-conn-badge"><span className="pulse-dot-sm" />LIVE</div>
                        : <div className="badge badge-red hcmd-conn-badge">OFFLINE</div>
                    }
                </div>
            </div>

            {/* ── Status Bar ── */}
            <div className="hcmd-status-bar">
                <div className="hcmd-status-item">
                    <div className={`hcmd-status-dot ${isConnected ? 'green' : 'red'}`} />
                    <strong>{isConnected ? 'WebSocket Connected' : 'WebSocket Disconnected'}</strong>
                </div>
                <div className="hcmd-status-item">L7 Proxy: <strong>:8080</strong></div>
                <div className="hcmd-status-item">Backend: <strong>:5000</strong></div>
                <div className="hcmd-status-item">Honeypot: <strong>:8888</strong></div>
                <div className="hcmd-status-item">API: <strong>:8000</strong></div>
                <div className="hcmd-status-item" style={{ marginLeft: 'auto', color: 'var(--text-muted)' }}>
                    Block rate: <strong style={{ color: proxyStats.requests_blocked > 0 ? 'var(--accent-red)' : 'var(--accent-green)' }}>
                        {proxyStats.requests_total > 0 ? ((proxyStats.requests_blocked / proxyStats.requests_total) * 100).toFixed(1) : 0}%
                    </strong>
                </div>
            </div>

            {/* ── Overview Cards ── */}
            <div className="hcmd-overview">
                <OverviewCard label="Active Sessions"  value={sessionSummary.total || 0}      col="var(--accent-cyan)"   sub={`${sessionSummary.normal || 0} normal`} />
                <OverviewCard label="Suspicious"       value={sessionSummary.suspicious || 0} col="#f59e0b"              sub="score 40–69" />
                <OverviewCard label="Hostile"          value={sessionSummary.hostile || 0}    col="#ff6b35"              sub="score ≥ 70" />
                <OverviewCard label="In Honeypot"      value={sessionSummary.honeypot || 0}   col="var(--accent-orange)" sub="active deception" />
                <OverviewCard label="Shell Commands"   value={honeypotStats.total_commands || 0}    col="#a78bfa"     sub="captured" />
                <OverviewCard label="Credentials"      value={honeypotStats.total_credentials || 0} col="#f59e0b"     sub="harvested" />
            </div>

            {/* ── Graduated Response Ladder ── */}
            <div className="hcmd-ladder">
                <div className="hcmd-ladder-title">Graduated Response Model — Behavioral Score → Action</div>
                <div className="hcmd-ladder-steps">
                    {LADDER.map((step, i) => (
                        <React.Fragment key={step.label}>
                            <div className="hcmd-step">
                                <div className="hcmd-step-range">{step.range}</div>
                                <div className="hcmd-step-label" style={{ color: step.col, borderColor: step.col }}>{step.label}</div>
                                <div className="hcmd-step-action">{step.action}</div>
                                <div className="hcmd-step-count" style={{ color: step.col }}>
                                    {sessionSummary[step.key] || 0}
                                </div>
                            </div>
                            {i < 3 && <ArrowRight size={14} className="hcmd-ladder-arrow" />}
                        </React.Fragment>
                    ))}
                </div>
            </div>

            {/* ── Tabs ── */}
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: '10px' }}>
                <div className="hcmd-tabs">
                    {TABS.map(t => (
                        <button key={t.id} className={`hcmd-tab ${activeTab === t.id ? 'active' : ''}`} onClick={() => setActiveTab(t.id)}>
                            {t.label}
                            {t.count > 0 && <span className={`hcmd-tab-count ${t.cls}`}>{t.count}</span>}
                        </button>
                    ))}
                </div>
                {activeTab === 'honeypot' && (
                    <button
                        className="badge badge-orange flex items-center gap-2"
                        style={{ cursor: 'pointer', border: 'none', background: 'rgba(255,153,0,0.12)', color: 'var(--accent-orange)', borderRadius: '8px', padding: '6px 12px', fontSize: '11px', fontWeight: 700 }}
                        onClick={() => setTerminalOpen(true)}
                    >
                        <Terminal size={13} /> Open Terminal
                    </button>
                )}
            </div>

            {/* ── Tab Content ── */}
            {activeTab === 'traffic' && (
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px' }}>
                    <TrafficTable sessions={sessionGrid} title="All Sessions" subtitle="Common traffic panel" emptyMsg="No sessions yet — start the NIPS backend" />
                    <TrafficTable sessions={honeypotSessions} title="Honeypot Sessions" subtitle="Redirected attacker sessions" emptyMsg="No attackers redirected yet" />
                </div>
            )}

            {activeTab === 'sessions' && <SessionGrid sessions={sessionGrid} />}

            {activeTab === 'honeypot' && (
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px' }}>
                    <HoneypotFeed events={honeypotEvents} />
                    {/* Campaign Stats */}
                    <div className="hcmd-panel">
                        <div className="hcmd-panel-header">
                            <div className="hcmd-panel-title">
                                <AlertTriangle size={15} style={{ color: '#f59e0b' }} />
                                Active Campaigns
                            </div>
                            <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>{(honeypotStats.active_campaigns || []).length} campaigns</span>
                        </div>
                        <div className="hcmd-panel-body">
                            {(honeypotStats.active_campaigns || []).length === 0 ? (
                                <div className="hcmd-empty"><AlertTriangle size={28} opacity={0.3} /><span>No active campaigns</span></div>
                            ) : (honeypotStats.active_campaigns || []).map((c, i) => (
                                <div key={i} style={{ padding: '10px 12px', borderRadius: '8px', border: '1px solid var(--border-color)', marginBottom: '6px', background: 'rgba(255,255,255,0.02)' }}>
                                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                                        <span className="mono" style={{ color: 'var(--accent-cyan)', fontSize: '12px' }}>{c.ip}</span>
                                        <span style={{ fontSize: '10px', color: 'var(--text-muted)' }}>Phase: <strong style={{ color: '#f59e0b' }}>{c.phase}</strong></span>
                                    </div>
                                    <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                                        {c.request_count} reqs · {c.duration_s}s · {c.login_attempts} logins
                                    </div>
                                    {c.commands?.length > 0 && (
                                        <div style={{ marginTop: '6px', display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
                                            {c.commands.map((cmd, j) => (
                                                <span key={j} className="mono" style={{ fontSize: '10px', background: 'rgba(167,139,250,0.1)', color: '#a78bfa', padding: '2px 6px', borderRadius: '4px', border: '1px solid rgba(167,139,250,0.2)' }}>$ {cmd.slice(0, 35)}</span>
                                            ))}
                                        </div>
                                    )}
                                </div>
                            ))}
                        </div>
                    </div>
                </div>
            )}

            {activeTab === 'normal' && (
                <TrafficTable sessions={normalSessions} title="Clean Production Traffic" subtitle="Safe sessions — forwarded to real backend" emptyMsg="No normal sessions yet — send clean requests through :8080" />
            )}

            {activeTab === 'attacks' && (
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px' }}>
                    <TrafficTable sessions={attackSessions} title="Attack Sessions" subtitle="Hostile & suspicious sessions" emptyMsg="No attack sessions detected yet" />
                    <div className="hcmd-panel">
                        <div className="hcmd-panel-header">
                            <div className="hcmd-panel-title">
                                <ShieldAlert size={15} style={{ color: 'var(--accent-red)' }} />
                                Phase Distribution
                            </div>
                        </div>
                        <div className="hcmd-panel-body">
                            {Object.entries(honeypotStats.phase_distribution || {}).length === 0 ? (
                                <div className="hcmd-empty"><ShieldAlert size={28} opacity={0.3} /><span>No phase data yet</span></div>
                            ) : Object.entries(honeypotStats.phase_distribution || {}).map(([phase, count]) => (
                                <div key={phase} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 12px', borderRadius: '8px', border: '1px solid var(--border-color)', marginBottom: '5px', background: 'rgba(255,255,255,0.02)' }}>
                                    <span style={{ fontSize: '12px', textTransform: 'capitalize' }}>{phase.replace(/_/g, ' ')}</span>
                                    <span className="mono" style={{ fontSize: '14px', color: 'var(--accent-orange)', fontWeight: 700 }}>{count}</span>
                                </div>
                            ))}
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

export default HoneyCommand;
