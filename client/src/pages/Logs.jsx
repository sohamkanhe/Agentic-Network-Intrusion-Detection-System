import React, { useState } from 'react';
import { Filter, Download, AlertTriangle, AlertOctagon, Info, Cpu, Loader2 } from 'lucide-react';
import './Logs.css';
import { useNIDS } from '../context/NIDSContext';
import ThreatReport from '../components/ThreatReport';

const LevelIcon = ({ level }) => {
    switch (level) {
        case 'Critical': return <AlertOctagon size={16} className="text-red" />;
        case 'High': return <AlertTriangle size={16} className="text-orange" />;
        case 'Medium': return <AlertTriangle size={16} className="text-cyan" />;
        default: return <Info size={16} className="text-green" />;
    }
};

const LevelBadge = ({ level }) => {
    switch (level) {
        case 'Critical': return <span className="badge badge-red">{level}</span>;
        case 'High': return <span className="badge badge-orange">{level}</span>;
        case 'Medium': return <span className="badge badge-cyan">{level}</span>;
        default: return <span className="badge" style={{ background: 'rgba(0, 255, 163, 0.1)', color: 'var(--accent-green)', border: '1px solid rgba(0, 255, 163, 0.3)' }}>{level}</span>;
    }
};

const Logs = () => {
    const { logs, isConnected, analyzeAlertSync } = useNIDS();
    const [filter, setFilter] = useState('All');
    const [activeReport, setActiveReport] = useState(null);
    // Per-row loading state: store the log id being analyzed
    const [analyzingId, setAnalyzingId] = useState(null);

    const filteredLogs = filter === 'All' ? logs : logs.filter(log => log.level === filter);

    const handleAnalyze = async (log) => {
        if (analyzingId) return; // prevent double-click
        setAnalyzingId(log.id);
        try {
            // Convert L4 log shape to the agent alert format
            const alert = {
                src_ip: log.source,
                attack_type: log.type,
                severity: log.level?.toUpperCase() || 'HIGH',
                path: '/',
                method: 'N/A',
                payload: log.details ? JSON.stringify(log.details) : `L4 attack: ${log.type}`,
                l4_context: [log.type],
                layer: 'L4',
                timestamp: log.time,
            };
            const report = await analyzeAlertSync(alert);
            if (report) {
                setActiveReport(report);
            } else {
                alert('Analysis failed. Check backend logs.');
            }
        } finally {
            setAnalyzingId(null);
        }
    };

    const handleExportCSV = () => {
        const header = 'Time,ID,Level,Source IP,Dest IP,Protocol,Port,Event Type';
        const rows = filteredLogs.map(log =>
            `${log.time},${log.id},${log.level},${log.source},${log.dest},${log.protocol},${log.port},"${log.type}"`
        );
        const csv = [header, ...rows].join('\n');
        const blob = new Blob([csv], { type: 'text/csv' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'l4_threat_logs.csv';
        a.click();
        URL.revokeObjectURL(url);
    };

    return (
        <div className="logs-page">
            <div className="page-header justify-between">
                <div className="flex items-center gap-3">
                    <h2>Threat Logs</h2>
                    {isConnected ? (
                        <div className="badge badge-green">LIVE PULLING</div>
                    ) : (
                        <div className="badge badge-red">DISCONNECTED</div>
                    )}
                </div>

                <div className="log-actions">
                    <div className="filter-group glass-panel">
                        <Filter size={16} className="text-muted" />
                        {['All', 'Critical', 'High', 'Medium', 'Low'].map(f => (
                            <button
                                key={f}
                                className={`filter-btn ${filter === f ? 'active' : ''}`}
                                onClick={() => setFilter(f)}
                            >
                                {f}
                            </button>
                        ))}
                    </div>
                    <button className="export-btn glass-panel" onClick={handleExportCSV}>
                        <Download size={16} /> Export CSV
                    </button>
                </div>
            </div>

            <div className="logs-table-container glass-panel">
                <table className="logs-table">
                    <thead>
                        <tr>
                            <th>Time</th>
                            <th>Threat ID</th>
                            <th>Level</th>
                            <th>Source IP</th>
                            <th>Dest IP</th>
                            <th>Protocol / Port</th>
                            <th>Event Type</th>
                        </tr>
                    </thead>
                    <tbody>
                        {filteredLogs.map((log) => (
                            <tr key={log.id} className={`log-row level-${log.level.toLowerCase()}`}>
                                <td className="mono text-muted">{log.time}</td>
                                <td className="mono text-main">{log.id}</td>
                                <td>
                                    <div className="flex items-center gap-2">
                                        <LevelIcon level={log.level} />
                                        <LevelBadge level={log.level} />
                                    </div>
                                </td>
                                <td className="mono">{log.source}</td>
                                <td className="mono">{log.dest}</td>
                                <td className="mono text-muted">{log.protocol} : {log.port}</td>
                                <td className="text-main">{log.type}</td>
                            </tr>
                        ))}
                        {filteredLogs.length === 0 && (
                            <tr>
                                <td colSpan="8" className="text-center p-8 text-muted">No logs matching filter.</td>
                            </tr>
                        )}
                    </tbody>
                </table>
            </div>

            {activeReport && (
                <ThreatReport report={activeReport} onClose={() => setActiveReport(null)} />
            )}
        </div>
    );
};

export default Logs;
