import React, { useState } from 'react';
import './L4Threats.css';
import {
  Network, Filter, Download, AlertOctagon, AlertTriangle,
  Info, Cpu, Loader2,
} from 'lucide-react';
import { useNIDS } from '../context/NIDSContext';
import ThreatReport from '../components/ThreatReport';

// ── Level helpers ─────────────────────────────────────────────────────────────
const LevelBadge = ({ level }) => {
  const map = { Critical: 'badge-red', High: 'badge-orange', Medium: 'badge-cyan', Low: 'badge-green-sm' };
  return <span className={`badge ${map[level] || 'badge-cyan'}`}>{level}</span>;
};

const LevelIcon = ({ level }) => {
  if (level === 'Critical') return <AlertOctagon size={14} className="text-red" />;
  if (level === 'High')     return <AlertTriangle size={14} className="text-orange" />;
  if (level === 'Medium')   return <AlertTriangle size={14} className="text-cyan" />;
  return <Info size={14} className="text-green" />;
};

// ── Main Page ─────────────────────────────────────────────────────────────────
const L4Threats = () => {
  const { logs, isConnected, analyzeAlertSync } = useNIDS();
  const [filter, setFilter]         = useState('All');
  const [activeReport, setActiveReport] = useState(null);
  const [analyzingId, setAnalyzingId]   = useState(null);

  const filteredLogs = filter === 'All' ? logs : logs.filter(l => l.level === filter);

  const handleAnalyze = async (log) => {
    if (analyzingId) return;
    setAnalyzingId(log.id);
    try {
      const alert = {
        src_ip: log.source, attack_type: log.type,
        severity: log.level?.toUpperCase() || 'HIGH',
        path: '/', method: 'N/A',
        payload: log.details ? JSON.stringify(log.details) : `L4 attack: ${log.type}`,
        l4_context: [log.type], layer: 'L4', timestamp: log.time,
      };
      const report = await analyzeAlertSync(alert);
      if (report) setActiveReport(report);
    } finally { setAnalyzingId(null); }
  };

  const handleExportCSV = () => {
    const header = 'Time,ID,Level,Source IP,Dest IP,Protocol,Port,Event Type';
    const rows = filteredLogs.map(l =>
      `${l.time},${l.id},${l.level},${l.source},${l.dest},${l.protocol},${l.port},"${l.type}"`
    );
    const blob = new Blob([[header, ...rows].join('\n')], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a'); a.href = url; a.download = 'l4_logs.csv'; a.click();
    URL.revokeObjectURL(url);
  };

  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  logs.forEach(l => { if (counts[l.level] !== undefined) counts[l.level]++; });

  return (
    <div className="l4-page">
      {/* Header */}
      <div className="page-header">
        <div className="flex items-center gap-3">
          <Network size={20} className="text-cyan" />
          <div>
            <h2>L4 Threat Logs</h2>
            <p className="page-subtitle">Live packet-level alerts streamed via WebSocket · Click a row to trigger AI analysis</p>
          </div>
        </div>
        {isConnected
          ? <div className="badge badge-green flex items-center gap-2"><span className="pulse-dot" />LIVE</div>
          : <div className="badge badge-red">DISCONNECTED</div>
        }
      </div>

      {/* Summary pills */}
      <div className="l4-summary-row">
        {Object.entries(counts).map(([lvl, cnt]) => (
          <div key={lvl} className="l4-count-pill glass-panel">
            <LevelIcon level={lvl} />
            <span className="l4-count-label">{lvl}</span>
            <span className="l4-count-val mono">{cnt}</span>
          </div>
        ))}
        <div className="l4-count-pill glass-panel" style={{ marginLeft: 'auto' }}>
          <span className="l4-count-label">Total</span>
          <span className="l4-count-val mono">{logs.length}</span>
        </div>
      </div>

      {/* Toolbar */}
      <div className="l4-toolbar">
        <div className="filter-group glass-panel">
          <Filter size={14} className="text-muted" />
          {['All', 'Critical', 'High', 'Medium', 'Low'].map(f => (
            <button
              key={f}
              className={`filter-btn ${filter === f ? 'active' : ''} ${f !== 'All' ? `filter-${f.toLowerCase()}` : ''}`}
              onClick={() => setFilter(f)}
            >
              {f}
            </button>
          ))}
        </div>
        <button className="export-btn glass-panel" onClick={handleExportCSV}>
          <Download size={14} /> Export CSV
        </button>
      </div>

      {/* Logs table */}
      <div className="logs-table-wrap glass-panel">
        <table className="logs-table">
          <thead>
            <tr>
              <th>Time</th><th>Threat ID</th><th>Level</th><th>Source IP</th>
              <th>Dest IP</th><th>Proto / Port</th><th>Event Type</th><th>AI Analysis</th>
            </tr>
          </thead>
          <tbody>
            {filteredLogs.map(log => (
              <tr key={log.id} className={`log-row level-${log.level.toLowerCase()}`}>
                <td className="mono text-muted">{log.time}</td>
                <td className="mono">{log.id}</td>
                <td>
                  <div className="flex items-center gap-2">
                    <LevelIcon level={log.level} />
                    <LevelBadge level={log.level} />
                  </div>
                </td>
                <td className="mono">{log.source}</td>
                <td className="mono text-muted">{log.dest}</td>
                <td className="mono text-muted">{log.protocol} : {log.port}</td>
                <td>{log.type}</td>
                <td>
                  <button className="btn-analyze-sm" disabled={!!analyzingId} onClick={() => handleAnalyze(log)}>
                    {analyzingId === log.id
                      ? <><Loader2 size={12} className="spin" /> Analyzing</>
                      : <><Cpu size={12} /> Analyze</>
                    }
                  </button>
                </td>
              </tr>
            ))}
            {filteredLogs.length === 0 && (
              <tr>
                <td colSpan={8} className="table-empty">
                  No L4 alerts yet — start the backend or run <code>python test_l4_aggregation.py</code> to generate traffic
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {activeReport && <ThreatReport report={activeReport} onClose={() => setActiveReport(null)} />}
    </div>
  );
};

export default L4Threats;
