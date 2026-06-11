import React, { useState } from 'react';
import './L7Threats.css';
import { ShieldX, AlertTriangle, ChevronDown, ChevronUp, Wifi, Cpu, Loader2 } from 'lucide-react';
import { useNIDS } from '../context/NIDSContext';
import ThreatReport from '../components/ThreatReport';

const SEVERITY_CONFIG = {
    CRITICAL: { class: 'sev-critical', label: 'CRITICAL' },
    HIGH: { class: 'sev-high', label: 'HIGH' },
    MEDIUM: { class: 'sev-medium', label: 'MEDIUM' },
    LOW: { class: 'sev-low', label: 'LOW' },
};

const ATTACK_ICONS = {
    'SQL Injection': '💉',
    'XSS': '👾',
    'Path Traversal': '🗂️',
    'Command Injection': '💀',
    'SSRF': '🔄',
    'XXE Injection': '📄',
    'LDAP Injection': '🔗',
    'HTTP Flood': '🌊',
};

// Each row manages its own loading state — no global freeze
const L7ThreatRow = ({ log, onAnalyze }) => {
    const [expanded, setExpanded] = useState(false);
    const [isAnalyzing, setIsAnalyzing] = useState(false);
    const sev = SEVERITY_CONFIG[log.severity] || SEVERITY_CONFIG['MEDIUM'];
    const icon = ATTACK_ICONS[log.attack_type] || '⚠️';

    const handleAnalyzeClick = async (e) => {
        e.stopPropagation();
        if (isAnalyzing) return;
        setIsAnalyzing(true);
        try {
            await onAnalyze(log);
        } finally {
            setIsAnalyzing(false);
        }
    };

    return (
        <div className={`l7-row glass-panel ${sev.class}`}>
            <div className="l7-row-main" onClick={() => setExpanded(e => !e)}>
                <div className="l7-attack-icon">{icon}</div>
                <div className="l7-col l7-time mono">{log.timestamp}</div>
                <div className="l7-col l7-ip mono">{log.src_ip}</div>
                <div className="l7-col">
                    <span className={`l7-badge ${sev.class}`}>{sev.label}</span>
                </div>
                <div className="l7-col l7-type">{log.attack_type}</div>
                <div className="l7-col l7-method mono">{log.method || 'GET'}</div>
                <div className="l7-col l7-path mono">{log.path}</div>
                <div className="l7-expand-btn">
                    {expanded ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
                </div>
            </div>
            {expanded && (
                <div className="l7-row-details">
                    <div className="detail-row">
                        <span className="detail-label">Payload Snippet</span>
                        <code className="detail-value payload-text">{log.payload || 'N/A'}</code>
                    </div>
                    {log.l4_context && log.l4_context.length > 0 && (
                        <div className="detail-row">
                            <span className="detail-label">L4 Cross-Layer Context</span>
                            <div className="l4-tags">
                                {log.l4_context.map((ctx, i) => (
                                    <span key={i} className="l4-tag">{ctx}</span>
                                ))}
                            </div>
                        </div>
                    )}
                    <div className="detail-actions" style={{ marginTop: '16px', display: 'flex', justifyContent: 'flex-end' }}>
                        <button
                            className="btn-analyze"
                            onClick={handleAnalyzeClick}
                            disabled={isAnalyzing}
                            style={{
                                display: 'flex', alignItems: 'center', gap: '8px',
                                padding: '8px 16px', borderRadius: '6px',
                                background: isAnalyzing ? 'rgba(0,212,255,0.05)' : 'rgba(0, 212, 255, 0.1)',
                                border: '1px solid rgba(0,212,255,0.3)',
                                color: 'var(--accent-cyan)', cursor: isAnalyzing ? 'wait' : 'pointer'
                            }}
                        >
                            {isAnalyzing ? <Loader2 size={16} className="spin" /> : <Cpu size={16} />}
                            {isAnalyzing ? 'Analyzing...' : 'Analyse'}
                        </button>
                    </div>
                </div>
            )}
        </div>
    );
};

const L7Threats = () => {
    const { l7Logs, isConnected, analyzeAlertSync } = useNIDS();
    const [filterSev, setFilterSev] = useState('ALL');
    const [activeReport, setActiveReport] = useState(null);

    const filtered = filterSev === 'ALL'
        ? l7Logs
        : l7Logs.filter(l => l.severity === filterSev);

    const handleAnalyze = async (log) => {
        const report = await analyzeAlertSync(log);
        if (report) {
            setActiveReport(report);
        } else {
            console.error("Analysis failed. See console for details.");
        }
    };

    return (
        <div className="l7-page">
            <div className="page-header">
                <div className="flex items-center gap-3">
                    <ShieldX size={22} className="text-red" />
                    <h2>L7 Threat Feed</h2>
                </div>
                <div className="flex items-center gap-3">
                    <div className="sev-filter">
                        {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(s => (
                            <button
                                key={s}
                                className={`filter-btn ${filterSev === s ? 'active' : ''} ${s !== 'ALL' ? `filter-${s.toLowerCase()}` : ''}`}
                                onClick={() => setFilterSev(s)}
                            >
                                {s}
                            </button>
                        ))}
                    </div>
                    {isConnected ? (
                        <div className="badge badge-green flex items-center gap-2">
                            <span className="pulse-dot"></span> LIVE
                        </div>
                    ) : (
                        <div className="badge badge-red">OFFLINE</div>
                    )}
                </div>
            </div>

            {/* Stats bar */}
            <div className="l7-stats-bar glass-panel">
                {Object.entries(ATTACK_ICONS).map(([type, icon]) => {
                    const count = l7Logs.filter(l => l.attack_type === type).length;
                    return count > 0 ? (
                        <div key={type} className="l7-stat-pill">
                            <span>{icon}</span>
                            <span className="l7-stat-label">{type}</span>
                            <span className="l7-stat-count">{count}</span>
                        </div>
                    ) : null;
                })}
                {l7Logs.length === 0 && (
                    <div className="l7-empty-stats">
                        <Wifi size={16} className="text-muted" />
                        <span className="text-muted">Monitoring HTTP traffic — no L7 events yet</span>
                    </div>
                )}
            </div>

            {/* Table */}
            <div className="l7-table-header glass-panel">
                <div className="l7-attack-icon" style={{ opacity: 0 }}>·</div>
                <div className="l7-col mono" style={{ fontSize: '11px', opacity: 0.5 }}>TIME</div>
                <div className="l7-col mono" style={{ fontSize: '11px', opacity: 0.5 }}>SOURCE IP</div>
                <div className="l7-col mono" style={{ fontSize: '11px', opacity: 0.5 }}>SEVERITY</div>
                <div className="l7-col mono" style={{ fontSize: '11px', opacity: 0.5 }}>ATTACK TYPE</div>
                <div className="l7-col mono" style={{ fontSize: '11px', opacity: 0.5 }}>METHOD</div>
                <div className="l7-col mono" style={{ fontSize: '11px', opacity: 0.5 }}>PATH</div>
                <div style={{ width: '24px' }} />
            </div>

            <div className="l7-feed">
                {filtered.length === 0 ? (
                    <div className="l7-empty glass-panel">
                        <AlertTriangle size={40} className="text-muted" />
                        <p>No L7 attacks detected yet.</p>
                        <span className="text-muted mono" style={{ fontSize: '12px' }}>
                            Run mitmproxy in reverse mode and send an attack through port 8080
                        </span>
                    </div>
                ) : (
                    filtered.map((log, i) => (
                        <L7ThreatRow key={i} log={log} onAnalyze={handleAnalyze} />
                    ))
                )}
            </div>

            {activeReport && (
                <ThreatReport report={activeReport} onClose={() => setActiveReport(null)} />
            )}
        </div>
    );
};

export default L7Threats;
