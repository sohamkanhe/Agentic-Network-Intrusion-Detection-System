import React, { useState } from 'react';
import { useNIDS } from '../context/NIDSContext';
import {
    Bug, Shield, ShieldAlert, Terminal, Key, Eye,
    AlertTriangle, CheckCircle, XCircle, RefreshCw, Activity,
    ArrowRight, Layers, Cpu
} from 'lucide-react';
import './DeceptionOps.css';

// ── Helpers ─────────────────────────────────────────────────────────────────

const scoreColor = (score) => {
    if (score >= 90) return 'var(--accent-red)';
    if (score >= 70) return '#ff6b35';
    if (score >= 40) return 'var(--accent-yellow, #f59e0b)';
    return 'var(--accent-green)';
};

const decisionBadge = (decision, destination) => {
    if (destination === 'blocked')  return { label: 'BLOCKED',   cls: 'badge-red' };
    if (destination === 'honeypot') return { label: 'HONEYPOT',  cls: 'badge-orange' };
    if (decision === 'hostile')     return { label: 'HOSTILE',   cls: 'badge-red' };
    if (decision === 'suspicious')  return { label: 'SUSPICIOUS', cls: 'badge-yellow' };
    return { label: 'NORMAL', cls: 'badge-green' };
};

const phaseBadge = (phase) => {
    const map = {
        initial:                  { label: 'Initial',     cls: 'phase-initial' },
        authenticated:            { label: 'Authenticated', cls: 'phase-auth' },
        post_auth_exploration:    { label: 'Exploring',   cls: 'phase-explore' },
        staging:                  { label: 'Staging',     cls: 'phase-staging' },
    };
    return map[phase] || { label: phase || 'Unknown', cls: 'phase-initial' };
};

const eventTypeIcon = (type) => {
    switch (type) {
        case 'command_attempt':  return <Terminal size={13} />;
        case 'credential_entry': return <Key size={13} />;
        case 'exploit_attempt':  return <Bug size={13} />;
        case 'suspicious_path':  return <Eye size={13} />;
        default:                 return <Activity size={13} />;
    }
};

const ScoreBar = ({ score }) => (
    <div className="score-bar-wrapper">
        <div className="score-bar-track">
            <div
                className="score-bar-fill"
                style={{ width: `${Math.min(score, 100)}%`, backgroundColor: scoreColor(score) }}
            />
        </div>
        <span className="score-label mono" style={{ color: scoreColor(score) }}>
            {score.toFixed(1)}
        </span>
    </div>
);

// ── Sub-components ───────────────────────────────────────────────────────────

const SummaryCard = ({ icon: Icon, label, value, color, sub }) => (
    <div className="dop-summary-card glass-panel">
        <div className="dop-summary-icon" style={{ color }}>
            <Icon size={22} />
        </div>
        <div className="dop-summary-body">
            <div className="dop-summary-value mono" style={{ color }}>{value}</div>
            <div className="dop-summary-label">{label}</div>
            {sub && <div className="dop-summary-sub">{sub}</div>}
        </div>
    </div>
);

const SessionGrid = ({ sessions }) => {
    const [search, setSearch] = useState('');
    const filtered = sessions.filter(s =>
        !search || s.source_ip?.includes(search) || s.decision?.includes(search) || s.destination?.includes(search)
    );

    return (
        <div className="dop-panel glass-panel">
            <div className="dop-panel-header">
                <div className="dop-panel-title">
                    <Layers size={16} />
                    Live Session Grid
                </div>
                <input
                    className="dop-search"
                    placeholder="Filter by IP or state…"
                    value={search}
                    onChange={e => setSearch(e.target.value)}
                />
            </div>
            <div className="dop-table-wrap">
                <table className="dop-table">
                    <thead>
                        <tr>
                            <th>Source IP</th>
                            <th>Session</th>
                            <th>Behavioral Score</th>
                            <th>State</th>
                            <th>Streak</th>
                            <th>Cycles</th>
                        </tr>
                    </thead>
                    <tbody>
                        {filtered.length === 0 && (
                            <tr><td colSpan={6} className="dop-empty">No active sessions</td></tr>
                        )}
                        {filtered.map((s, i) => {
                            const badge = decisionBadge(s.decision, s.destination);
                            return (
                                <tr key={s.session_key || i} className={`dop-row dop-row-${s.destination}`}>
                                    <td className="mono">{s.source_ip}</td>
                                    <td className="mono text-muted" title={s.session_key}>{s.session_key?.slice(0, 8)}…</td>
                                    <td><ScoreBar score={s.threat_score || 0} /></td>
                                    <td>
                                        <span className={`dop-badge ${badge.cls}`}>{badge.label}</span>
                                    </td>
                                    <td className="mono text-center">
                                        {s.hostile_streak > 0
                                            ? <span style={{ color: 'var(--accent-red)' }}>🔥 {s.hostile_streak}</span>
                                            : <span className="text-muted">—</span>
                                        }
                                    </td>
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

const HoneypotFeed = ({ events }) => (
    <div className="dop-panel glass-panel">
        <div className="dop-panel-header">
            <div className="dop-panel-title">
                <Bug size={16} />
                Live Honeypot Feed
            </div>
            <span className="dop-count">{events.length} events</span>
        </div>
        <div className="dop-feed">
            {events.length === 0 && (
                <div className="dop-empty-feed">No honeypot events yet — waiting for redirected attackers</div>
            )}
            {events.slice(0, 60).map((ev, i) => (
                <div key={i} className={`dop-feed-row dop-ev-${ev.event_type || 'interaction'}`}>
                    <div className="dop-feed-icon">
                        {eventTypeIcon(ev.event_type)}
                    </div>
                    <div className="dop-feed-content">
                        <div className="dop-feed-line1">
                            <span className="mono dop-ip">{ev.src_ip}</span>
                            <ArrowRight size={11} className="text-muted" />
                            <span className="mono dop-path">{ev.path?.slice(0, 45)}</span>
                        </div>
                        <div className="dop-feed-meta">
                            <span className={`dop-ev-type dop-ev-label-${ev.event_type}`}>
                                {(ev.event_type || 'interaction').replace(/_/g, ' ')}
                            </span>
                            {ev.details?.command && (
                                <span className="mono dop-cmd">$ {ev.details.command.slice(0, 50)}</span>
                            )}
                            {ev.details?.username && (
                                <span className="mono dop-cred">👤 {ev.details.username}</span>
                            )}
                        </div>
                    </div>
                    <div className="dop-feed-time mono text-muted">{ev.timestamp}</div>
                </div>
            ))}
        </div>
    </div>
);

const CampaignPanel = ({ stats }) => {
    const campaigns = stats.active_campaigns || [];
    const phases    = stats.phase_distribution || {};

    return (
        <div className="dop-panel glass-panel">
            <div className="dop-panel-header">
                <div className="dop-panel-title">
                    <AlertTriangle size={16} />
                    Active Campaigns
                </div>
            </div>

            {/* Phase Distribution */}
            <div className="dop-phase-row">
                {Object.entries(phases).map(([phase, count]) => {
                    const pb = phaseBadge(phase);
                    return (
                        <div key={phase} className={`dop-phase-chip ${pb.cls}`}>
                            <span className="dop-phase-count">{count}</span>
                            <span className="dop-phase-name">{pb.label}</span>
                        </div>
                    );
                })}
                {Object.keys(phases).length === 0 && (
                    <span className="text-muted" style={{ fontSize: '12px' }}>No active attacker phases</span>
                )}
            </div>

            {/* Campaign List */}
            <div className="dop-campaigns">
                {campaigns.length === 0 && (
                    <div className="dop-empty" style={{ padding: '20px 0' }}>No active campaigns</div>
                )}
                {campaigns.map((c, i) => (
                    <div key={i} className="dop-campaign-row">
                        <div className="dop-campaign-header">
                            <span className="mono dop-ip">{c.ip}</span>
                            <span className={`dop-phase-chip ${phaseBadge(c.phase).cls}`}>{phaseBadge(c.phase).label}</span>
                        </div>
                        <div className="dop-campaign-meta">
                            <span className="text-muted">{c.request_count} reqs · {c.duration_s}s · {c.login_attempts} login attempts</span>
                        </div>
                        {c.commands.length > 0 && (
                            <div className="dop-campaign-cmds">
                                {c.commands.map((cmd, j) => (
                                    <span key={j} className="mono dop-cmd-chip">$ {cmd.slice(0, 40)}</span>
                                ))}
                            </div>
                        )}
                    </div>
                ))}
            </div>
        </div>
    );
};

// ── Main Page ────────────────────────────────────────────────────────────────

const DeceptionOps = () => {
    const { sessionGrid, sessionSummary, honeypotStats, honeypotEvents, isConnected } = useNIDS();
    const [activeTab, setActiveTab] = useState('sessions');

    const total        = sessionSummary.total || 0;
    const inHoneypot   = sessionSummary.honeypot || 0;
    const hostile      = sessionSummary.hostile || 0;
    const blocked      = sessionSummary.blocked || 0;
    const suspicious   = sessionSummary.suspicious || 0;

    return (
        <div className="dop-page">
            <div className="page-header">
                <div>
                    <h2>Deception Operations</h2>
                    <p className="page-subtitle">HoneyProxy-X · Behavioral Intelligence · Session State Machine</p>
                </div>
                <div className="flex items-center gap-3">
                    {isConnected
                        ? <div className="badge badge-green flex items-center gap-2"><span className="pulse-dot" />LIVE</div>
                        : <div className="badge badge-red">OFFLINE</div>
                    }
                </div>
            </div>

            {/* Summary Cards */}
            <div className="dop-summary-grid">
                <SummaryCard icon={Layers}      label="Active Sessions"  value={total}      color="var(--accent-cyan)"  sub={`${sessionSummary.normal || 0} normal`} />
                <SummaryCard icon={Eye}         label="In Honeypot"      value={inHoneypot} color="#ff6b35"              sub="active deception" />
                <SummaryCard icon={ShieldAlert} label="Hostile Sessions" value={hostile}    color="var(--accent-red)"   sub={`${suspicious} suspicious`} />
                <SummaryCard icon={XCircle}     label="Hard Blocked"     value={blocked}    color="var(--accent-red)"   sub="quarantined" />
                <SummaryCard icon={Terminal}    label="Shell Commands"   value={honeypotStats.total_commands || 0}     color="var(--accent-purple, #a78bfa)" sub="captured" />
                <SummaryCard icon={Key}         label="Credentials"      value={honeypotStats.total_credentials || 0} color="var(--accent-yellow, #f59e0b)" sub="harvested" />
            </div>

            {/* Graduated Response Ladder */}
            <div className="dop-ladder glass-panel">
                <div className="dop-ladder-title">Graduated Response Model</div>
                <div className="dop-ladder-steps">
                    {[
                        { range: '0–39',  label: 'NORMAL',     color: 'var(--accent-green)', action: 'Forward → Backend',   count: sessionSummary.normal || 0 },
                        { range: '40–69', label: 'SUSPICIOUS', color: '#f59e0b',              action: 'Monitor + Alert',     count: sessionSummary.suspicious || 0 },
                        { range: '70–89', label: 'HOSTILE',    color: '#ff6b35',              action: 'Redirect → Honeypot', count: sessionSummary.hostile || 0 },
                        { range: '90+',   label: 'CRITICAL',   color: 'var(--accent-red)',    action: 'Block + Quarantine',  count: sessionSummary.blocked || 0 },
                    ].map((step, i) => (
                        <React.Fragment key={step.label}>
                            <div className="dop-step">
                                <div className="dop-step-score mono" style={{ color: step.color }}>{step.range}</div>
                                <div className="dop-step-badge" style={{ borderColor: step.color, color: step.color }}>{step.label}</div>
                                <div className="dop-step-action text-muted">{step.action}</div>
                                <div className="dop-step-count mono" style={{ color: step.color }}>{step.count}</div>
                            </div>
                            {i < 3 && <ArrowRight size={14} className="dop-ladder-arrow" />}
                        </React.Fragment>
                    ))}
                </div>
            </div>

            {/* Tabs */}
            <div className="dop-tabs">
                {[
                    { id: 'sessions',  label: 'Session Grid',     icon: Layers },
                    { id: 'honeypot',  label: 'Honeypot Feed',    icon: Bug },
                    { id: 'campaigns', label: 'Campaigns',         icon: AlertTriangle },
                ].map(tab => (
                    <button
                        key={tab.id}
                        className={`dop-tab ${activeTab === tab.id ? 'active' : ''}`}
                        onClick={() => setActiveTab(tab.id)}
                        id={`dop-tab-${tab.id}`}
                    >
                        <tab.icon size={15} />
                        {tab.label}
                    </button>
                ))}
            </div>

            <div className="dop-tab-content">
                {activeTab === 'sessions'  && <SessionGrid sessions={sessionGrid} />}
                {activeTab === 'honeypot'  && <HoneypotFeed events={honeypotEvents} />}
                {activeTab === 'campaigns' && <CampaignPanel stats={honeypotStats} />}
            </div>
        </div>
    );
};

export default DeceptionOps;
