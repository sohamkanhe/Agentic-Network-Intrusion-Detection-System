import React, { useState, useEffect } from 'react';
import './ProxyShield.css';
import {
    Shield, ShieldX, ShieldCheck, Zap, Eye,
    Lock, Unlock, Activity, GitBranch, Plus, RefreshCw,
    Radio, Globe, Fingerprint, AlertTriangle
} from 'lucide-react';
import { useNIDS } from '../context/NIDSContext';

const HoneypotIcon = () => <span style={{ fontSize: '16px' }}>🍯</span>;
const BlockIcon    = () => <ShieldX size={14} style={{ color: 'var(--accent-red)' }} />;
const AllowIcon    = () => <ShieldCheck size={14} style={{ color: 'var(--accent-green)' }} />;

const EVENT_TYPE_CONFIG = {
    BLOCKED:     { label: 'BLOCKED',  className: 'ev-blocked',  Icon: BlockIcon       },
    ALLOWED:     { label: 'ALLOWED',  className: 'ev-allowed',  Icon: AllowIcon       },
    HONEYPOTTED: { label: 'HONEYPOT', className: 'ev-honeypot', Icon: HoneypotIcon    },
    DETECTED:    { label: 'FLAGGED',  className: 'ev-detected', Icon: Eye             },
};

// ─── Stat Tile ────────────────────────────────────────────────────────────────
const ProxyTile = ({ label, value, colorClass, icon: Icon }) => (
    <div className={`proxy-tile glass-panel ${colorClass}`}>
        <div className="proxy-tile-icon"><Icon size={20} /></div>
        <div className="proxy-tile-body">
            <div className="proxy-tile-value mono">{value?.toLocaleString?.() ?? value}</div>
            <div className="proxy-tile-label">{label}</div>
        </div>
    </div>
);

// ─── Traffic Row ──────────────────────────────────────────────────────────────
const TrafficRow = ({ ev }) => {
    const cfg = EVENT_TYPE_CONFIG[ev.event_type] || EVENT_TYPE_CONFIG['ALLOWED'];
    const { Icon } = cfg;
    const isDistributed = ev.is_distributed || ev.attack_type?.includes('Distributed');
    return (
        <div className={`traffic-row ${cfg.className} ${isDistributed ? 'distributed-row' : ''}`}>
            <span className="tr-icon"><Icon /></span>
            <span className="tr-badge mono">{cfg.label}</span>
            <span className="tr-time mono">{ev.timestamp}</span>
            <span className="tr-ip mono">{ev.src_ip}</span>
            <span className="tr-method mono">{ev.method || 'L4'}</span>
            <span className="tr-path mono">{(ev.path || ev.payload || '—').substring(0, 50)}</span>
            {ev.attack_type && (
                <span className="tr-attack">
                    {isDistributed && <AlertTriangle size={11} style={{ marginRight: 4, color: '#f59e0b' }} />}
                    {ev.attack_type}
                </span>
            )}
        </div>
    );
};

// ─── Distributed Attack Card ──────────────────────────────────────────────────
const DistributedCard = ({ ev }) => {
    const fp = ev.l4_flow_profile || {};
    const swarmIps = fp.swarm_ips || [];
    const subnets  = fp.swarm_subnets || [];
    return (
        <div className="dist-card glass-panel">
            <div className="dist-card-header">
                <AlertTriangle size={16} className="text-orange" />
                <span className="dist-badge">DISTRIBUTED ATTACK</span>
                <span className="dist-attack-type">{ev.attack_type}</span>
                <span className="dist-time mono">{ev.timestamp || '—'}</span>
            </div>
            <div className="dist-stats-row">
                <div className="dist-stat">
                    <Radio size={12} />
                    <span>{fp.total_alerts || swarmIps.length} source IPs</span>
                </div>
                <div className="dist-stat">
                    <Globe size={12} />
                    <span>{subnets.length > 0 ? subnets.join(', ') : 'various subnets'}</span>
                </div>
                <div className="dist-stat">
                    <span className={`dist-sev sev-${(ev.severity || 'critical').toLowerCase()}`}>
                        {ev.severity || 'CRITICAL'}
                    </span>
                </div>
            </div>
            {swarmIps.length > 0 && (
                <div className="dist-ips">
                    {swarmIps.slice(0, 12).map((ip, i) => (
                        <span key={i} className="dist-ip-chip mono">{ip}</span>
                    ))}
                    {swarmIps.length > 12 && (
                        <span className="dist-ip-chip dist-ip-more">+{swarmIps.length - 12} more</span>
                    )}
                </div>
            )}
            {fp.attack_summary && (
                <div className="dist-summary mono">{fp.attack_summary}</div>
            )}
        </div>
    );
};

// ─── Honeypot Session Row ─────────────────────────────────────────────────────
const HoneypotRow = ({ ev }) => (
    <div className="honeypot-row glass-panel">
        <div className="hp-header">
            <span className="hp-icon">🍯</span>
            <span className="hp-ip mono">{ev.src_ip}</span>
            <span className="hp-time mono">{ev.timestamp}</span>
            <span className="hp-badge">DECEIVED</span>
        </div>
        <div className="hp-details">
            <span className="hp-detail-item"><strong>Method:</strong> {ev.method || 'GET'}</span>
            <span className="hp-detail-item"><strong>Path:</strong> {ev.path || '/'}</span>
            {ev.session_stats && (
                <>
                    <span className="hp-detail-item"><strong>Req #{ev.session_stats.total_requests}</strong></span>
                    <span className="hp-detail-item"><strong>Duration:</strong> {ev.session_stats.session_duration}s</span>
                    {ev.session_stats.new_tools?.length > 0 && (
                        <span className="hp-detail-item hp-new-tool">
                            🔍 New Tool: {ev.session_stats.new_tools[0]}
                        </span>
                    )}
                </>
            )}
        </div>
        {ev.payload && <div className="hp-payload mono">{ev.payload.substring(0, 120)}</div>}
    </div>
);

// ─── Signature Push Form ──────────────────────────────────────────────────────
const SignaturePushPanel = ({ onPush }) => {
    const [pattern, setPattern]     = useState('');
    const [attackType, setAttackType] = useState('');
    const [severity, setSeverity]   = useState('HIGH');
    const [result, setResult]       = useState(null);
    const [loading, setLoading]     = useState(false);

    const handleSubmit = async (e) => {
        e.preventDefault();
        if (!pattern || !attackType) return;
        setLoading(true);
        try {
            const res = await onPush(pattern, attackType, severity);
            setResult(res?.status === 'ok' ? '✅ Signature pushed to live proxy' : '⚠️ Partial — check Redis');
            setPattern(''); setAttackType('');
        } catch {
            setResult('❌ Failed to push signature');
        } finally {
            setLoading(false);
            setTimeout(() => setResult(null), 4000);
        }
    };

    return (
        <div className="sig-push-panel glass-panel">
            <div className="sig-push-header">
                <GitBranch size={16} className="text-cyan" />
                <span>Push Dynamic Signature</span>
                <span className="sig-push-hint">Inject a new regex rule into the live proxy</span>
            </div>
            <form className="sig-push-form" onSubmit={handleSubmit}>
                <input className="sig-input mono" value={pattern}
                    onChange={e => setPattern(e.target.value)}
                    placeholder="Regex pattern e.g. exec\s*\(" spellCheck={false} />
                <input className="sig-input" value={attackType}
                    onChange={e => setAttackType(e.target.value)}
                    placeholder="Attack type label e.g. Custom SQLi Bypass" />
                <select className="sig-select" value={severity} onChange={e => setSeverity(e.target.value)}>
                    {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(s => (
                        <option key={s} value={s}>{s}</option>
                    ))}
                </select>
                <button type="submit" className="sig-push-btn" disabled={loading || !pattern || !attackType}>
                    {loading ? <RefreshCw size={14} className="spin" /> : <Plus size={14} />}
                    {loading ? 'Pushing...' : 'Push to Proxy'}
                </button>
            </form>
            {result && <div className="sig-result">{result}</div>}
        </div>
    );
};

// ─── Behavioral Block Push Form ───────────────────────────────────────────────
const BehavioralBlockPanel = () => {
    const [pattern,     setPattern]     = useState('');
    const [blockType,   setBlockType]   = useState('user_agent');
    const [description, setDescription] = useState('');
    const [duration,    setDuration]    = useState(60);
    const [result,      setResult]      = useState(null);
    const [loading,     setLoading]     = useState(false);

    const handleSubmit = async (e) => {
        e.preventDefault();
        if (!pattern) return;
        setLoading(true);
        try {
            const res = await fetch('http://localhost:8000/api/proxy/behavioral-block', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ pattern, block_type: blockType, description, duration_minutes: duration }),
            });
            const json = await res.json();
            setResult(json.status === 'ok' ? '✅ Behavioral block active' : `⚠️ ${json.message || 'Check backend'}`);
            setPattern(''); setDescription('');
        } catch {
            setResult('❌ Failed — is the API running?');
        } finally {
            setLoading(false);
            setTimeout(() => setResult(null), 4000);
        }
    };

    return (
        <div className="sig-push-panel glass-panel">
            <div className="sig-push-header">
                <Fingerprint size={16} className="text-orange" />
                <span>Behavioral Block</span>
                <span className="sig-push-hint">Block by fingerprint — IP-agnostic, stops botnets</span>
            </div>
            <form className="sig-push-form" onSubmit={handleSubmit}>
                <select className="sig-select" value={blockType} onChange={e => setBlockType(e.target.value)}>
                    <option value="user_agent">User-Agent substring</option>
                    <option value="path_pattern">URL path regex</option>
                    <option value="header_pattern">Any header regex</option>
                </select>
                <input className="sig-input mono" value={pattern}
                    onChange={e => setPattern(e.target.value)}
                    placeholder={blockType === 'user_agent' ? 'e.g. sqlmap, python-requests, curl/7' : 'e.g. \\.env|\\.git'}
                    spellCheck={false} />
                <input className="sig-input" value={description}
                    onChange={e => setDescription(e.target.value)}
                    placeholder="Description e.g. SQLMap attack tool" />
                <input className="sig-input" type="number" value={duration}
                    onChange={e => setDuration(Number(e.target.value))}
                    placeholder="Duration (minutes)" min={1} max={1440} />
                <button type="submit" className="sig-push-btn sig-push-btn-orange"
                    disabled={loading || !pattern}>
                    {loading ? <RefreshCw size={14} className="spin" /> : <Fingerprint size={14} />}
                    {loading ? 'Blocking...' : 'Apply Block'}
                </button>
            </form>
            {result && <div className="sig-result">{result}</div>}
        </div>
    );
};

// ─── Main Page ────────────────────────────────────────────────────────────────
const ProxyShield = () => {
    const { proxyEvents, proxyStats, honeypotEvents, alerts, isConnected, pushSignature } = useNIDS();
    const [tab, setTab]             = useState('traffic');
    const [filterType, setFilterType] = useState('ALL');

    // Collect distributed L4 swarm events from the main alerts feed
    const distributedEvents = alerts.filter(a =>
        a.is_distributed || (a.attack_type || '').includes('Distributed')
    );

    const total     = proxyStats.requests_total || 1;
    const blockRate = ((proxyStats.requests_blocked / total) * 100).toFixed(1);

    const filteredEvents = filterType === 'ALL'
        ? proxyEvents
        : proxyEvents.filter(e => e.event_type === filterType);

    const tabs = [
        { id: 'traffic',      label: '🛡️ Live Traffic',         count: proxyEvents.length },
        { id: 'distributed',  label: '🌐 Distributed Attacks',   count: distributedEvents.length },
        { id: 'honeypot',     label: '🍯 Honeypot Sessions',     count: honeypotEvents.length },
        { id: 'signatures',   label: '⚡ Signatures & Blocks',   count: null },
    ];

    return (
        <div className="proxy-page">
            {/* ── Header ── */}
            <div className="page-header">
                <div className="flex items-center gap-3">
                    <Shield size={22} className="text-cyan" />
                    <h2>L7 Proxy Shield</h2>
                    <span className="proxy-sub-label">Intrusion Prevention · Transparent Reverse Proxy</span>
                </div>
                <div className="flex items-center gap-3">
                    <div className="proxy-arch-pill">
                        <span className="arch-node attacker">Attacker</span>
                        <span className="arch-arrow">→</span>
                        <span className="arch-node proxy">:8080 Proxy</span>
                        <span className="arch-arrow">→</span>
                        <span className="arch-node backend">:5000 App</span>
                        <span className="arch-arrow arch-honeypot-arrow">↘</span>
                        <span className="arch-node honeypot">:8888 🍯</span>
                    </div>
                    {isConnected
                        ? <div className="badge badge-green flex items-center gap-2"><span className="pulse-dot" /> LIVE</div>
                        : <div className="badge badge-red">OFFLINE</div>}
                </div>
            </div>

            {/* ── Stats Bar ── */}
            <div className="proxy-stats-bar">
                <ProxyTile label="Total Intercepted"   value={proxyStats.requests_total   || 0} colorClass="tile-cyan"   icon={Activity}    />
                <ProxyTile label="Blocked (403)"        value={proxyStats.requests_blocked || 0} colorClass="tile-red"    icon={ShieldX}     />
                <ProxyTile label="Forwarded"            value={proxyStats.requests_allowed || 0} colorClass="tile-green"  icon={ShieldCheck} />
                <ProxyTile label="Honeypotted"          value={proxyStats.requests_honeypot|| 0} colorClass="tile-orange" icon={Zap}         />
                <ProxyTile label="Distributed Swarms"   value={distributedEvents.length}         colorClass="tile-yellow" icon={Radio}       />
                <div className="proxy-tile glass-panel tile-stat">
                    <div className="proxy-tile-body">
                        <div className="proxy-tile-value mono">{blockRate}%</div>
                        <div className="proxy-tile-label">Block Rate</div>
                    </div>
                    <div className="block-bar">
                        <div className="block-bar-fill" style={{ width: `${blockRate}%` }} />
                    </div>
                </div>
            </div>

            {/* ── Tabs ── */}
            <div className="proxy-tabs">
                {tabs.map(t => (
                    <button key={t.id} className={`proxy-tab ${tab === t.id ? 'active' : ''}`}
                        onClick={() => setTab(t.id)}>
                        {t.label}
                        {t.count != null && t.count > 0 && (
                            <span className={`tab-count ${t.id === 'distributed' && t.count > 0 ? 'tab-count-warning' : ''}`}>
                                {t.count}
                            </span>
                        )}
                    </button>
                ))}
            </div>

            {/* ── Traffic Tab ── */}
            {tab === 'traffic' && (
                <div className="proxy-tab-content">
                    <div className="traffic-filter-bar">
                        {['ALL', 'BLOCKED', 'ALLOWED', 'HONEYPOTTED', 'DETECTED'].map(f => (
                            <button key={f}
                                className={`filter-btn ${filterType === f ? 'active' : ''} filter-${f.toLowerCase()}`}
                                onClick={() => setFilterType(f)}>
                                {f}
                            </button>
                        ))}
                    </div>
                    <div className="traffic-table-header glass-panel">
                        <span style={{ width: '20px' }} />
                        <span className="tr-badge">ACTION</span>
                        <span className="tr-time">TIME</span>
                        <span className="tr-ip">SOURCE IP</span>
                        <span className="tr-method">METHOD</span>
                        <span className="tr-path">PATH</span>
                        <span className="tr-attack">ATTACK TYPE</span>
                    </div>
                    <div className="traffic-feed">
                        {filteredEvents.length === 0 ? (
                            <div className="proxy-empty glass-panel">
                                <Shield size={40} className="text-muted" />
                                <p>No traffic intercepted yet.</p>
                                <span className="text-muted mono" style={{ fontSize: '12px' }}>
                                    Send requests through port 8080 (the proxy) to see live filtering
                                </span>
                            </div>
                        ) : (
                            filteredEvents.map((ev, i) => <TrafficRow key={i} ev={ev} />)
                        )}
                    </div>
                </div>
            )}

            {/* ── Distributed Attacks Tab ── */}
            {tab === 'distributed' && (
                <div className="proxy-tab-content">
                    <div className="dist-info-banner glass-panel">
                        <Radio size={18} className="text-orange" />
                        <div>
                            <strong>Distributed Attack Correlator</strong>
                            <p>
                                When ≥3 distinct IPs trigger the same attack type within 30s, VANGUARD flags
                                it as a distributed swarm. The AI agent responds with subnet blocks, behavioral
                                fingerprint blocks, and global rate limits — not just per-IP rules.
                            </p>
                        </div>
                    </div>
                    <div className="dist-feed">
                        {distributedEvents.length === 0 ? (
                            <div className="proxy-empty glass-panel">
                                <Globe size={40} className="text-muted" />
                                <p>No distributed attacks detected yet.</p>
                                <span className="text-muted mono" style={{ fontSize: '12px' }}>
                                    Triggered when ≥3 IPs fire the same attack type within 30s
                                </span>
                            </div>
                        ) : (
                            distributedEvents.map((ev, i) => <DistributedCard key={i} ev={ev} />)
                        )}
                    </div>
                </div>
            )}

            {/* ── Honeypot Tab ── */}
            {tab === 'honeypot' && (
                <div className="proxy-tab-content">
                    <div className="honeypot-info-banner glass-panel">
                        <span>🍯</span>
                        <div>
                            <strong>Generative Deception Layer</strong>
                            <p>Attackers redirected here receive believable fake responses while their
                               behaviour is recorded. Novel patterns are automatically pushed as new
                               detection signatures.</p>
                        </div>
                    </div>
                    <div className="honeypot-feed">
                        {honeypotEvents.length === 0 ? (
                            <div className="proxy-empty glass-panel">
                                <span style={{ fontSize: '48px' }}>🍯</span>
                                <p>No attacker has been lured yet.</p>
                                <span className="text-muted mono" style={{ fontSize: '12px' }}>
                                    The agent issues VERDICT_DECEIVE to redirect attackers here
                                </span>
                            </div>
                        ) : (
                            honeypotEvents.map((ev, i) => <HoneypotRow key={i} ev={ev} />)
                        )}
                    </div>
                </div>
            )}

            {/* ── Signatures & Blocks Tab ── */}
            {tab === 'signatures' && (
                <div className="proxy-tab-content">
                    <div className="sig-two-col">
                        <SignaturePushPanel onPush={pushSignature} />
                        <BehavioralBlockPanel />
                    </div>
                    <div className="sig-builtin-list glass-panel">
                        <div className="sig-list-header">
                            <Lock size={14} className="text-cyan" />
                            <span>Built-in Signature Families</span>
                        </div>
                        {[
                            { name: 'SQL Injection',     sev: 'CRITICAL', count: 8 },
                            { name: 'XSS',               sev: 'HIGH',     count: 6 },
                            { name: 'Path Traversal',    sev: 'HIGH',     count: 4 },
                            { name: 'Command Injection', sev: 'CRITICAL', count: 5 },
                            { name: 'SSRF',              sev: 'HIGH',     count: 3 },
                            { name: 'XXE Injection',     sev: 'HIGH',     count: 3 },
                            { name: 'LDAP Injection',    sev: 'MEDIUM',   count: 3 },
                        ].map((sig, i) => (
                            <div key={i} className="sig-row">
                                <span className={`sig-sev sev-${sig.sev.toLowerCase()}`}>{sig.sev}</span>
                                <span className="sig-name">{sig.name}</span>
                                <span className="sig-count mono">{sig.count} patterns</span>
                                <span className="sig-source">builtin</span>
                            </div>
                        ))}
                    </div>
                    <div className="sig-dynamic-note glass-panel">
                        <Unlock size={14} className="text-orange" />
                        <span>
                            Dynamic signatures and behavioral blocks pushed by the AI Agent or via the
                            forms above are enforced immediately. The proxy reloads them every 30s from Redis.
                        </span>
                    </div>
                </div>
            )}
        </div>
    );
};

export default ProxyShield;
