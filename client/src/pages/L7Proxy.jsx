import React, { useState } from 'react';
import './L7Proxy.css';
import {
  Layers, Shield, ShieldX, ShieldCheck, Zap, Eye,
  AlertTriangle, Lock, Unlock, GitBranch, Fingerprint,
  Plus, RefreshCw, Radio, Globe, ChevronDown, ChevronUp,
  Cpu, Loader2
} from 'lucide-react';
import { useNIDS } from '../context/NIDSContext';
import ThreatReport from '../components/ThreatReport';

// ── Helpers ───────────────────────────────────────────────────────────────────
const SEV = {
  CRITICAL: { cls: 'sev-critical', label: 'CRITICAL' },
  HIGH:     { cls: 'sev-high',     label: 'HIGH' },
  MEDIUM:   { cls: 'sev-medium',   label: 'MEDIUM' },
  LOW:      { cls: 'sev-low',      label: 'LOW' },
};

const ATTACK_ICONS = {
  'SQL Injection': '💉', 'XSS': '👾', 'Path Traversal': '🗂️',
  'Command Injection': '💀', 'SSRF': '🔄', 'XXE Injection': '📄',
  'LDAP Injection': '🔗', 'HTTP Flood': '🌊',
};

const EV_CFG = {
  BLOCKED:     { label: 'BLOCKED',  cls: 'ev-blocked',  Icon: () => <ShieldX size={13} /> },
  ALLOWED:     { label: 'ALLOWED',  cls: 'ev-allowed',  Icon: () => <ShieldCheck size={13} /> },
  HONEYPOTTED: { label: 'HONEYPOT', cls: 'ev-honeypot', Icon: () => <span>🍯</span> },
  DETECTED:    { label: 'FLAGGED',  cls: 'ev-detected', Icon: () => <Eye size={13} /> },
};

// ── L7 Threat Row ─────────────────────────────────────────────────────────────
const L7Row = ({ log, onAnalyze }) => {
  const [expanded, setExpanded] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const sev  = SEV[log.severity] || SEV.MEDIUM;
  const icon = ATTACK_ICONS[log.attack_type] || '⚠️';

  const handleAnalyze = async (e) => {
    e.stopPropagation();
    if (analyzing) return;
    setAnalyzing(true);
    try { await onAnalyze(log); } finally { setAnalyzing(false); }
  };

  return (
    <div className={`l7-row glass-panel ${sev.cls}`}>
      <div className="l7-row-main" onClick={() => setExpanded(v => !v)}>
        <span className="l7-icon">{icon}</span>
        <span className="l7-col mono l7-time">{log.timestamp}</span>
        <span className="l7-col mono">{log.src_ip}</span>
        <span className={`l7-badge ${sev.cls}`}>{sev.label}</span>
        <span className="l7-col l7-type">{log.attack_type}</span>
        <span className="l7-col mono l7-method">{log.method || 'GET'}</span>
        <span className="l7-col mono l7-path">{log.path}</span>
        <span className="l7-expand">{expanded ? <ChevronUp size={14} /> : <ChevronDown size={14} />}</span>
      </div>
      {expanded && (
        <div className="l7-details">
          <div className="detail-row">
            <span className="detail-label">Payload Snippet</span>
            <code className="detail-val payload-text">{log.payload || 'N/A'}</code>
          </div>
          {log.l4_context?.length > 0 && (
            <div className="detail-row">
              <span className="detail-label">L4 Cross-Layer Context</span>
              <div className="tag-row">
                {log.l4_context.map((c, i) => <span key={i} className="l4-tag">{c}</span>)}
              </div>
            </div>
          )}
          <div className="detail-actions">
            <button className="btn-analyze" disabled={analyzing} onClick={handleAnalyze}>
              {analyzing ? <><Loader2 size={14} className="spin" /> Analyzing…</> : <><Cpu size={14} /> Analyse with AI</>}
            </button>
          </div>
        </div>
      )}
    </div>
  );
};

// ── Proxy Traffic Row ─────────────────────────────────────────────────────────
const ProxyRow = ({ ev }) => {
  const cfg = EV_CFG[ev.event_type] || EV_CFG.ALLOWED;
  const { Icon } = cfg;
  const isDist = ev.is_distributed || (ev.attack_type || '').includes('Distributed');
  return (
    <div className={`proxy-row ${cfg.cls} ${isDist ? 'dist-row' : ''}`}>
      <span className="proxy-icon"><Icon /></span>
      <span className={`proxy-badge ${cfg.cls}`}>{cfg.label}</span>
      <span className="mono proxy-time">{ev.timestamp}</span>
      <span className="mono proxy-ip">{ev.src_ip}</span>
      <span className="mono proxy-method">{ev.method || 'L4'}</span>
      <span className="mono proxy-path">{(ev.path || ev.payload || '—').substring(0, 52)}</span>
      {ev.attack_type && (
        <span className="proxy-attack">
          {isDist && <AlertTriangle size={10} style={{ marginRight: 3, color: '#f59e0b' }} />}
          {ev.attack_type}
        </span>
      )}
    </div>
  );
};

// ── Distributed Card ──────────────────────────────────────────────────────────
const DistCard = ({ ev }) => {
  const fp = ev.l4_flow_profile || {};
  const swarm = fp.swarm_ips || [];
  return (
    <div className="dist-card glass-panel">
      <div className="dist-header">
        <AlertTriangle size={15} className="text-orange" />
        <span className="dist-badge">DISTRIBUTED ATTACK</span>
        <span className="dist-type">{ev.attack_type}</span>
        <span className="mono dist-time">{ev.timestamp || '—'}</span>
      </div>
      <div className="dist-stats">
        <div className="dist-stat"><Radio size={11} />{fp.total_alerts || swarm.length} source IPs</div>
        <div className="dist-stat"><Globe size={11} />{(fp.swarm_subnets || []).join(', ') || 'various'}</div>
        <span className={`dist-sev sev-${(ev.severity || 'critical').toLowerCase()}`}>{ev.severity || 'CRITICAL'}</span>
      </div>
      {swarm.length > 0 && (
        <div className="swarm-chips">
          {swarm.slice(0, 12).map((ip, i) => <span key={i} className="mono ip-chip">{ip}</span>)}
          {swarm.length > 12 && <span className="ip-chip more">+{swarm.length - 12}</span>}
        </div>
      )}
    </div>
  );
};

// ── Signature Push Panel ──────────────────────────────────────────────────────
const SigPushPanel = ({ onPush }) => {
  const [pattern, setPattern]     = useState('');
  const [type, setType]           = useState('');
  const [severity, setSeverity]   = useState('HIGH');
  const [result, setResult]       = useState(null);
  const [loading, setLoading]     = useState(false);

  const handle = async (e) => {
    e.preventDefault();
    if (!pattern || !type) return;
    setLoading(true);
    try {
      const res = await onPush(pattern, type, severity);
      setResult(res?.status === 'ok' ? '✅ Signature pushed to live proxy' : '⚠️ Partial — check Redis');
      setPattern(''); setType('');
    } catch { setResult('❌ Failed to push signature'); }
    finally { setLoading(false); setTimeout(() => setResult(null), 4000); }
  };

  return (
    <div className="sig-panel glass-panel">
      <div className="sig-header">
        <GitBranch size={14} className="text-cyan" />
        <span>Push Dynamic Signature</span>
        <span className="sig-hint">Inject regex rule into live proxy</span>
      </div>
      <form className="sig-form" onSubmit={handle}>
        <input className="sig-input mono" value={pattern} onChange={e => setPattern(e.target.value)} placeholder='Regex e.g. exec\s*\(' />
        <input className="sig-input"      value={type}    onChange={e => setType(e.target.value)}    placeholder='Label e.g. Custom SQLi Bypass' />
        <select className="sig-select" value={severity} onChange={e => setSeverity(e.target.value)}>
          {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(s => <option key={s}>{s}</option>)}
        </select>
        <button className="sig-btn" type="submit" disabled={loading || !pattern || !type}>
          {loading ? <RefreshCw size={13} className="spin" /> : <Plus size={13} />}
          {loading ? 'Pushing…' : 'Push to Proxy'}
        </button>
      </form>
      {result && <div className="sig-result">{result}</div>}
    </div>
  );
};

// ── Behavioral Block Panel ────────────────────────────────────────────────────
const BehaviorBlockPanel = () => {
  const [pattern, setPattern]     = useState('');
  const [blockType, setBlockType] = useState('user_agent');
  const [desc, setDesc]           = useState('');
  const [duration, setDuration]   = useState(60);
  const [result, setResult]       = useState(null);
  const [loading, setLoading]     = useState(false);

  const handle = async (e) => {
    e.preventDefault();
    if (!pattern) return;
    setLoading(true);
    try {
      const res = await fetch('http://localhost:8000/api/proxy/behavioral-block', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pattern, block_type: blockType, description: desc, duration_minutes: duration }),
      });
      const j = await res.json();
      setResult(j.status === 'ok' ? '✅ Behavioral block active' : `⚠️ ${j.message || 'Check backend'}`);
      setPattern(''); setDesc('');
    } catch { setResult('❌ Failed — is the API running?'); }
    finally { setLoading(false); setTimeout(() => setResult(null), 4000); }
  };

  return (
    <div className="sig-panel glass-panel">
      <div className="sig-header">
        <Fingerprint size={14} className="text-orange" />
        <span>Behavioral Block</span>
        <span className="sig-hint">Block by fingerprint — stops botnets</span>
      </div>
      <form className="sig-form" onSubmit={handle}>
        <select className="sig-select" value={blockType} onChange={e => setBlockType(e.target.value)}>
          <option value="user_agent">User-Agent substring</option>
          <option value="path_pattern">URL path regex</option>
          <option value="header_pattern">Any header regex</option>
        </select>
        <input className="sig-input mono" value={pattern} onChange={e => setPattern(e.target.value)}
          placeholder={blockType === 'user_agent' ? 'e.g. sqlmap, python-requests' : 'e.g. \\.env|\\.git'} />
        <input className="sig-input" value={desc} onChange={e => setDesc(e.target.value)} placeholder="Description" />
        <input className="sig-input" type="number" value={duration} onChange={e => setDuration(Number(e.target.value))} min={1} max={1440} placeholder="Duration (minutes)" />
        <button className="sig-btn sig-btn-orange" type="submit" disabled={loading || !pattern}>
          {loading ? <RefreshCw size={13} className="spin" /> : <Fingerprint size={13} />}
          {loading ? 'Blocking…' : 'Apply Block'}
        </button>
      </form>
      {result && <div className="sig-result">{result}</div>}
    </div>
  );
};

// ── Built-in Signatures ───────────────────────────────────────────────────────
const BUILTIN_SIGS = [
  { name: 'SQL Injection',     sev: 'CRITICAL', count: 8 },
  { name: 'XSS',               sev: 'HIGH',     count: 6 },
  { name: 'Path Traversal',    sev: 'HIGH',     count: 4 },
  { name: 'Command Injection', sev: 'CRITICAL', count: 5 },
  { name: 'SSRF',              sev: 'HIGH',     count: 3 },
  { name: 'XXE Injection',     sev: 'HIGH',     count: 3 },
  { name: 'LDAP Injection',    sev: 'MEDIUM',   count: 3 },
];

// ── Main Page ─────────────────────────────────────────────────────────────────
const L7Proxy = () => {
  const { l7Logs, proxyEvents, honeypotEvents, alerts, proxyStats, isConnected, analyzeAlertSync, pushSignature } = useNIDS();
  const [tab, setTab]         = useState('l7');
  const [filterSev, setFilterSev] = useState('ALL');
  const [filterType, setFilterType] = useState('ALL');
  const [activeReport, setActiveReport] = useState(null);

  const distributedEvents = alerts.filter(a => a.is_distributed || (a.attack_type || '').includes('Distributed'));
  const total    = proxyStats.requests_total || 1;
  const blockRate = ((proxyStats.requests_blocked / total) * 100).toFixed(1);

  const handleAnalyze = async (log) => {
    const report = await analyzeAlertSync(log);
    if (report) setActiveReport(report);
  };

  const filteredL7 = filterSev === 'ALL' ? l7Logs : l7Logs.filter(l => l.severity === filterSev);
  const filteredProxy = filterType === 'ALL' ? proxyEvents : proxyEvents.filter(e => e.event_type === filterType);

  const TABS = [
    { id: 'l7',          label: '👾 L7 Threat Feed',       count: l7Logs.length },
    { id: 'traffic',     label: '🛡️ Proxy Traffic',         count: proxyEvents.length },
    { id: 'distributed', label: '🌐 Distributed Attacks',   count: distributedEvents.length },
    { id: 'honeypot',    label: '🍯 Honeypot Sessions',     count: honeypotEvents.length },
    { id: 'signatures',  label: '⚡ Signatures & Blocks',   count: null },
  ];

  return (
    <div className="l7proxy-page">
      {/* ── Header ── */}
      <div className="page-header">
        <div className="flex items-center gap-3">
          <Layers size={20} className="text-cyan" />
          <div>
            <h2>L7 / Proxy Shield</h2>
            <p className="page-subtitle">HTTP threat detection · Reverse proxy interception · Signature management</p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <div className="arch-pill">
            <span className="arch-node attacker">Attacker</span>
            <span className="arch-arrow">→</span>
            <span className="arch-node proxy">:8080 Proxy</span>
            <span className="arch-arrow">→</span>
            <span className="arch-node backend">:5000 App</span>
            <span className="arch-arrow">↘</span>
            <span className="arch-node honeypot">:8888 🍯</span>
          </div>
          {isConnected
            ? <div className="badge badge-green flex items-center gap-2"><span className="pulse-dot" />LIVE</div>
            : <div className="badge badge-red">OFFLINE</div>
          }
        </div>
      </div>

      {/* ── Stats Bar ── */}
      <div className="proxy-stats-bar">
        {[
          { label: 'Total Intercepted',  val: proxyStats.requests_total    || 0, cls: 'tile-cyan',   Icon: Shield },
          { label: 'Blocked (403)',       val: proxyStats.requests_blocked  || 0, cls: 'tile-red',    Icon: ShieldX },
          { label: 'Forwarded',          val: proxyStats.requests_allowed  || 0, cls: 'tile-green',  Icon: ShieldCheck },
          { label: 'Honeypotted',        val: proxyStats.requests_honeypot || 0, cls: 'tile-orange', Icon: Zap },
          { label: 'Distributed Swarms', val: distributedEvents.length,          cls: 'tile-yellow', Icon: Radio },
        ].map(({ label, val, cls, Icon }) => (
          <div key={label} className={`proxy-tile glass-panel ${cls}`}>
            <Icon size={18} />
            <div className="tile-body">
              <div className="tile-val mono">{val.toLocaleString()}</div>
              <div className="tile-label">{label}</div>
            </div>
          </div>
        ))}
        <div className="proxy-tile glass-panel tile-rate">
          <div className="tile-body">
            <div className="tile-val mono">{blockRate}%</div>
            <div className="tile-label">Block Rate</div>
          </div>
          <div className="block-bar-track">
            <div className="block-bar-fill" style={{ width: `${blockRate}%` }} />
          </div>
        </div>
      </div>

      {/* ── Tabs ── */}
      <div className="l7-tabs">
        {TABS.map(t => (
          <button key={t.id} className={`l7-tab ${tab === t.id ? 'active' : ''}`} onClick={() => setTab(t.id)}>
            {t.label}
            {t.count != null && t.count > 0 && (
              <span className={`tab-count ${t.id === 'distributed' && t.count > 0 ? 'tab-warn' : ''}`}>{t.count}</span>
            )}
          </button>
        ))}
      </div>

      {/* ── L7 Tab ── */}
      {tab === 'l7' && (
        <div className="tab-content">
          <div className="flex items-center gap-8px flex-wrap">
            {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(s => (
              <button key={s} className={`filter-btn ${filterSev === s ? 'active' : ''} ${s !== 'ALL' ? `filter-${s.toLowerCase()}` : ''}`}
                onClick={() => setFilterSev(s)}>{s}</button>
            ))}
          </div>
          <div className="l7-table-hdr glass-panel">
            <span />
            <span>TIME</span><span>SOURCE IP</span><span>SEVERITY</span>
            <span>ATTACK TYPE</span><span>METHOD</span><span>PATH</span><span />
          </div>
          <div className="l7-feed">
            {filteredL7.length === 0
              ? <div className="empty-panel glass-panel"><span>No L7 alerts yet — send HTTP attacks through :8080</span></div>
              : filteredL7.map((log, i) => <L7Row key={i} log={log} onAnalyze={handleAnalyze} />)
            }
          </div>
        </div>
      )}

      {/* ── Proxy Traffic Tab ── */}
      {tab === 'traffic' && (
        <div className="tab-content">
          <div className="flex items-center gap-8px flex-wrap">
            {['ALL', 'BLOCKED', 'ALLOWED', 'HONEYPOTTED', 'DETECTED'].map(f => (
              <button key={f} className={`filter-btn ${filterType === f ? 'active' : ''} filter-${f.toLowerCase()}`}
                onClick={() => setFilterType(f)}>{f}</button>
            ))}
          </div>
          <div className="proxy-tbl-hdr glass-panel">
            <span /><span>ACTION</span><span>TIME</span><span>SOURCE IP</span>
            <span>METHOD</span><span>PATH</span><span>ATTACK TYPE</span>
          </div>
          <div className="proxy-feed">
            {filteredProxy.length === 0
              ? <div className="empty-panel glass-panel"><Shield size={36} opacity={0.3} /><span>No traffic intercepted yet</span></div>
              : filteredProxy.map((ev, i) => <ProxyRow key={i} ev={ev} />)
            }
          </div>
        </div>
      )}

      {/* ── Distributed Tab ── */}
      {tab === 'distributed' && (
        <div className="tab-content">
          <div className="info-banner glass-panel">
            <Radio size={16} className="text-orange" />
            <div>
              <strong>Distributed Attack Correlator</strong>
              <p>≥3 distinct IPs triggering same attack type within 30s → flagged as swarm. AI agent responds with subnet blocks.</p>
            </div>
          </div>
          {distributedEvents.length === 0
            ? <div className="empty-panel glass-panel"><Globe size={36} opacity={0.3} /><span>No distributed attacks detected yet</span></div>
            : distributedEvents.map((ev, i) => <DistCard key={i} ev={ev} />)
          }
        </div>
      )}

      {/* ── Honeypot Tab ── */}
      {tab === 'honeypot' && (
        <div className="tab-content">
          <div className="info-banner glass-panel">
            <span style={{ fontSize: '18px' }}>🍯</span>
            <div>
              <strong>Generative Deception Layer</strong>
              <p>Attackers redirected here receive believable fake responses while their behaviour is recorded.</p>
            </div>
          </div>
          <div className="hp-feed">
            {honeypotEvents.length === 0
              ? <div className="empty-panel glass-panel"><span style={{ fontSize: '40px' }}>🍯</span><span>No attacker lured yet — agent issues VERDICT_DECEIVE</span></div>
              : honeypotEvents.map((ev, i) => (
                <div key={i} className="hp-row glass-panel">
                  <div className="hp-top">
                    <span>🍯</span>
                    <span className="mono hp-ip">{ev.src_ip}</span>
                    <span className="mono hp-time">{ev.timestamp}</span>
                    <span className="hp-badge">DECEIVED</span>
                  </div>
                  <div className="hp-meta">
                    <span><strong>Method:</strong> {ev.method || 'GET'}</span>
                    <span><strong>Path:</strong> {ev.path || '/'}</span>
                    {ev.session_stats && <span>Req #{ev.session_stats.total_requests} · {ev.session_stats.session_duration}s</span>}
                  </div>
                  {ev.payload && <div className="hp-payload mono">{ev.payload.substring(0, 120)}</div>}
                </div>
              ))
            }
          </div>
        </div>
      )}

      {/* ── Signatures Tab ── */}
      {tab === 'signatures' && (
        <div className="tab-content">
          <div className="sig-two-col">
            <SigPushPanel onPush={pushSignature} />
            <BehaviorBlockPanel />
          </div>
          <div className="sig-builtin glass-panel">
            <div className="sig-builtin-hdr">
              <Lock size={13} className="text-cyan" />
              <span>Built-in Signature Families</span>
            </div>
            {BUILTIN_SIGS.map((sig, i) => (
              <div key={i} className="sig-row">
                <span className={`sig-sev sev-${sig.sev.toLowerCase()}`}>{sig.sev}</span>
                <span className="sig-name">{sig.name}</span>
                <span className="mono sig-count">{sig.count} patterns</span>
                <span className="sig-source">builtin</span>
              </div>
            ))}
          </div>
          <div className="sig-note glass-panel">
            <Unlock size={13} className="text-orange" />
            <span>Dynamic signatures pushed via forms above are enforced immediately. Proxy reloads from Redis every 30s.</span>
          </div>
        </div>
      )}

      {activeReport && <ThreatReport report={activeReport} onClose={() => setActiveReport(null)} />}
    </div>
  );
};

export default L7Proxy;
