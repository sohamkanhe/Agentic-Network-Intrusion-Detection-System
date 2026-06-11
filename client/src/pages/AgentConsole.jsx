import React, { useState } from 'react';
import './AgentConsole.css';
import { Bot, ChevronDown, ChevronUp, Cpu, CheckCircle, AlertOctagon, Zap, Shield } from 'lucide-react';
import { useNIDS } from '../context/NIDSContext';

const ACTION_CFG = {
  block:    { cls: 'act-block',   icon: '🔴', label: 'BLOCKED' },
  honeypot: { cls: 'act-honeypot',icon: '🍯', label: 'HONEYPOT' },
  reset:    { cls: 'act-reset',   icon: '⚡', label: 'RESET' },
  allow:    { cls: 'act-allow',   icon: '✅', label: 'ALLOWED' },
  unknown:  { cls: 'act-unknown', icon: '❓', label: 'PENDING' },
};

const getActionCfg = (actionTaken = '') => {
  const a = actionTaken.toLowerCase();
  if (a.includes('block'))    return ACTION_CFG.block;
  if (a.includes('honeypot')) return ACTION_CFG.honeypot;
  if (a.includes('reset'))    return ACTION_CFG.reset;
  if (a.includes('allow'))    return ACTION_CFG.allow;
  return ACTION_CFG.unknown;
};

const ThoughtStep = ({ step, index }) => {
  const cfg = {
    agent:       { color: 'var(--accent-cyan)',   label: 'THOUGHT',      icon: '🧠' },
    tool_call:   { color: 'var(--accent-orange)', label: 'ACTION',       icon: '🔧' },
    observation: { color: 'var(--accent-green)',  label: 'OBSERVATION',  icon: '👁️' },
  }[step.role] || { color: 'var(--text-muted)', label: step.role, icon: '·' };

  return (
    <div className="thought-step" style={{ '--step-color': cfg.color }}>
      <div className="step-connector">
        <div className="step-dot">{cfg.icon}</div>
        {index > 0 && <div className="step-line" />}
      </div>
      <div className="step-body">
        <div className="step-label" style={{ color: cfg.color }}>{cfg.label}</div>
        {step.role === 'tool_call' ? (
          <div className="step-tool">
            <span className="tool-name mono">{step.tool}</span>
            <pre className="tool-args mono">{JSON.stringify(step.args, null, 2)}</pre>
          </div>
        ) : (
          <p className="step-content">{step.content}</p>
        )}
      </div>
    </div>
  );
};

const ReportCard = ({ report }) => {
  const [expanded, setExpanded] = useState(false);
  const actionCfg = getActionCfg(report.action_taken || '');
  const hasError  = !!report.error;

  return (
    <div className={`report-card glass-panel ${actionCfg.cls}`}>
      <div className="report-header" onClick={() => setExpanded(e => !e)}>
        <div className="report-left">
          <span className="report-icon">{actionCfg.icon}</span>
          <div>
            <div className="report-title">
              <span className="mono">{report.src_ip || 'N/A'}</span>
              <span className="sep">—</span>
              <span>{report.attack_type || 'Unknown'}</span>
            </div>
            <div className="report-sub mono">
              {report.incident_id || 'PENDING'} • {report.timestamp ? new Date(report.timestamp).toLocaleTimeString() : ''}
            </div>
          </div>
        </div>
        <div className="report-right">
          <span className={`action-badge ${actionCfg.cls}`}>{actionCfg.label}</span>
          {hasError && <span className="error-badge">⚠ ERROR</span>}
          {expanded ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
        </div>
      </div>

      {expanded && (
        <div className="report-body">
          <div className="action-summary">
            <Zap size={13} className="text-orange" />
            <span className="mono">{report.action_taken || report.error || 'No action recorded'}</span>
          </div>
          {report.l4_context?.length > 0 && (
            <div className="l4-ctx-row">
              <span className="ctx-label">L4 Context</span>
              <div className="tag-row">
                {report.l4_context.map((c, i) => <span key={i} className="l4-tag">{c}</span>)}
              </div>
            </div>
          )}
          {report.thought_chain?.length > 0 ? (
            <div className="thought-chain">
              <div className="chain-title"><Cpu size={13} /> ReAct Reasoning Chain</div>
              {report.thought_chain.map((step, i) => <ThoughtStep key={i} step={step} index={i} />)}
            </div>
          ) : (
            <div className="no-chain mono text-muted">
              {hasError ? 'Agent failed — check GROQ_API_KEY.' : 'No reasoning chain available.'}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

const AgentConsole = () => {
  const { agentReports, isConnected } = useNIDS();
  const [filterAction, setFilterAction] = useState('ALL');

  const counts = {
    block:    agentReports.filter(r => r.action_taken?.toLowerCase().includes('block')).length,
    honeypot: agentReports.filter(r => r.action_taken?.toLowerCase().includes('honeypot')).length,
    allow:    agentReports.filter(r => r.action_taken?.toLowerCase().includes('allow')).length,
  };

  const filtered = filterAction === 'ALL' ? agentReports
    : agentReports.filter(r => (r.action_taken || '').toLowerCase().includes(filterAction.toLowerCase()));

  return (
    <div className="agent-page">
      <div className="page-header">
        <div className="flex items-center gap-3">
          <Bot size={20} className="text-cyan" />
          <div>
            <h2>AI Agent Console</h2>
            <p className="page-subtitle">ReAct (Reason + Act) · Autonomous threat response</p>
          </div>
        </div>
        {isConnected
          ? <div className="badge badge-green flex items-center gap-2"><span className="pulse-dot" />LIVE</div>
          : <div className="badge badge-red">OFFLINE</div>
        }
      </div>

      {/* Summary */}
      <div className="agent-summary glass-panel">
        <div className="summary-stat">
          <AlertOctagon size={15} className="text-red" />
          <span>Blocked</span>
          <strong>{counts.block}</strong>
        </div>
        <div className="summary-stat">
          <span>🍯</span>
          <span>Honeypotted</span>
          <strong>{counts.honeypot}</strong>
        </div>
        <div className="summary-stat">
          <CheckCircle size={15} className="text-green" />
          <span>Total Reports</span>
          <strong>{agentReports.length}</strong>
        </div>
        <div className="summary-stat" style={{ marginLeft: 'auto' }}>
          <span className="text-muted" style={{ fontSize: '0.78rem' }}>Agent: Groq LLM · Llama-3 70B · ReAct loop</span>
        </div>
      </div>

      {/* Filter */}
      <div className="agent-filter">
        {['ALL', 'block', 'honeypot', 'allow'].map(f => (
          <button key={f} className={`filter-btn ${filterAction === f ? 'active' : ''}`} onClick={() => setFilterAction(f)}>
            {f === 'ALL' ? 'All Reports' : f.charAt(0).toUpperCase() + f.slice(1)}
          </button>
        ))}
      </div>

      {/* Feed */}
      <div className="agent-feed">
        {filtered.length === 0 ? (
          <div className="agent-empty glass-panel">
            <Bot size={48} className="text-muted" />
            <p>The Agent is standing by.</p>
            <span className="text-muted mono">Reports appear here after L4/L7 threats trigger the ReAct loop</span>
          </div>
        ) : (
          filtered.map((r, i) => <ReportCard key={i} report={r} />)
        )}
      </div>
    </div>
  );
};

export default AgentConsole;
