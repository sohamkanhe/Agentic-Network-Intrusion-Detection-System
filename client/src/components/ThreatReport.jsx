import React from 'react';
import './ThreatReport.css';
import { X, Download, ShieldAlert, Cpu, AlertTriangle, CheckCircle, Activity, Globe, Clock, Layers } from 'lucide-react';

const SEV_COLOR = { CRITICAL: '#ef4444', HIGH: '#f97316', MEDIUM: '#eab308', LOW: '#22c55e' };

const FieldRow = ({ label, value, mono, color }) => (
    <div className="meta-item">
        <span className="label">{label}</span>
        <span className={`value ${mono ? 'mono' : ''}`} style={color ? { color } : {}}>
            {value || '—'}
        </span>
    </div>
);

const ThreatReport = ({ report, onClose }) => {
    if (!report) return null;

    const sev      = (report.severity || '').toUpperCase();
    const sevColor = SEV_COLOR[sev] || '#94a3b8';

    // Extract all tool calls + reasoning from thought_chain
    const toolCalls  = (report.thought_chain || []).filter(s => s.role === 'tool_call');
    const thinkSteps = (report.thought_chain || []).filter(s => s.role !== 'tool_call');

    const handleDownloadJson = () => {
        const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
        const url  = URL.createObjectURL(blob);
        const a    = document.createElement('a');
        a.href     = url;
        a.download = `${report.incident_id || 'vanguard_incident'}.json`;
        a.click();
        URL.revokeObjectURL(url);
    };

    const handleDownloadPdf = () => {
        if (!report.incident_id) return;
        window.open(`http://localhost:8000/api/incidents/${report.incident_id}/pdf`, '_blank');
    };

    return (
        <div className="threat-report-overlay" onClick={e => e.target === e.currentTarget && onClose()}>
            <div className="threat-report-modal glass-panel">

                {/* ── Header ── */}
                <div className="report-header">
                    <div className="report-header-left">
                        <ShieldAlert size={20} style={{ color: sevColor }} />
                        <div>
                            <h2>Incident Report</h2>
                            <div className="report-id mono text-muted">{report.incident_id || 'PENDING'}</div>
                        </div>
                        {sev && (
                            <span className="report-sev-badge" style={{ background: sevColor + '22', color: sevColor, border: `1px solid ${sevColor}66` }}>
                                {sev}
                            </span>
                        )}
                        {report.is_distributed && (
                            <span className="report-dist-badge">
                                🌐 DISTRIBUTED
                            </span>
                        )}
                    </div>
                    <button className="close-btn" onClick={onClose}><X size={20} /></button>
                </div>

                <div className="report-body">

                    {/* ── Event Details ── */}
                    <div className="report-section">
                        <h3 className="section-title"><Activity size={14} /> Event Details</h3>
                        <div className="report-meta report-meta-grid">
                            <FieldRow label="Incident ID"  value={report.incident_id} mono />
                            <FieldRow label="Timestamp"    value={report.timestamp ? new Date(report.timestamp).toLocaleString() : null} />
                            <FieldRow label="Layer"        value={report.layer || (report.method !== 'N/A' ? 'L7' : 'L4')} />
                            <FieldRow label="Source IP"    value={report.src_ip} mono color="#f97316" />
                            <FieldRow label="Attack Type"  value={report.attack_type} />
                            <FieldRow label="Severity"     value={sev} color={sevColor} />
                            {report.method && report.method !== 'N/A' && (
                                <FieldRow label="HTTP Method" value={report.method} mono />
                            )}
                            {report.path && report.path !== 'N/A' && (
                                <FieldRow label="HTTP Path" value={report.path} mono />
                            )}
                        </div>
                    </div>

                    {/* ── Action Taken ── */}
                    <div className="report-section">
                        <h3 className="section-title"><CheckCircle size={14} /> Mitigation Applied</h3>
                        <div className="action-box">
                            <span className={`action-label ${report.action_taken && report.action_taken !== 'None' ? 'action-active' : 'action-none'}`}>
                                {report.action_taken || 'No action recorded — agent may have failed'}
                            </span>
                        </div>
                        {/* Show all tools called */}
                        {toolCalls.length > 0 && (
                            <div className="tool-calls-list">
                                {toolCalls.map((tc, i) => (
                                    <div key={i} className="tool-call-chip">
                                        <span className="tool-call-name">⚡ {tc.tool}</span>
                                        <span className="tool-call-args mono">{JSON.stringify(tc.args)}</span>
                                    </div>
                                ))}
                            </div>
                        )}
                    </div>

                    {/* ── Distributed Attack Profile ── */}
                    {report.is_distributed && report.l4_flow_profile && (
                        <div className="report-section">
                            <h3 className="section-title"><Globe size={14} /> Distributed Attack Profile</h3>
                            <div className="dist-profile-box">
                                <div className="dist-profile-stat">
                                    <span className="dp-label">Total Sources</span>
                                    <span className="dp-val mono">{report.l4_flow_profile.total_alerts}</span>
                                </div>
                                <div className="dist-profile-stat">
                                    <span className="dp-label">Window</span>
                                    <span className="dp-val mono">{report.l4_flow_profile.window_s}s</span>
                                </div>
                                <div className="dist-profile-stat">
                                    <span className="dp-label">Subnets</span>
                                    <span className="dp-val mono">{(report.l4_flow_profile.swarm_subnets || []).join(', ') || 'various'}</span>
                                </div>
                            </div>
                            {report.l4_flow_profile.swarm_ips?.length > 0 && (
                                <div className="swarm-ips-box">
                                    {report.l4_flow_profile.swarm_ips.slice(0, 15).map((ip, i) => (
                                        <span key={i} className="swarm-ip-chip mono">{ip}</span>
                                    ))}
                                </div>
                            )}
                        </div>
                    )}

                    {/* ── Agent Reasoning ── */}
                    <div className="report-section">
                        <h3 className="section-title"><Cpu size={14} /> Agent Reasoning Chain</h3>
                        {report.reasoning ? (
                            <div className="reasoning-text">{report.reasoning}</div>
                        ) : thinkSteps.length > 0 ? (
                            <div className="reasoning-chain">
                                {thinkSteps.map((step, i) => (
                                    <div key={i} className={`reasoning-step ${step.role}`}>
                                        <div className="step-role mono">{step.role?.toUpperCase()}</div>
                                        <div className="step-content"><p>{step.content}</p></div>
                                    </div>
                                ))}
                            </div>
                        ) : (
                            <p className="p-4 text-muted mono" style={{ fontSize: '13px' }}>
                                {report.action_taken
                                    ? `Agent acted (${report.action_taken}) but did not return a detailed reasoning chain.`
                                    : 'No reasoning chain available — agent may have errored. Check backend logs.'}
                            </p>
                        )}
                    </div>

                    {/* ── Raw JSON (collapsible) ── */}
                    <details className="report-raw-json">
                        <summary className="section-title" style={{ cursor: 'pointer' }}>
                            <Layers size={14} /> Raw Incident Data
                        </summary>
                        <pre className="mono raw-json-pre">{JSON.stringify(report, null, 2)}</pre>
                    </details>
                </div>

                <div className="report-actions">
                    <button className="btn-download" onClick={handleDownloadJson}>
                        <Download size={16} /> JSON
                    </button>
                    {report.incident_id && (
                        <button className="btn-download primary" onClick={handleDownloadPdf}>
                            <Download size={16} /> Download PDF
                        </button>
                    )}
                </div>
            </div>
        </div>
    );
};

export default ThreatReport;
