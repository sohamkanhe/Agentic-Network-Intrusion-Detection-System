import React from 'react';
import './Overview.css';
import {
  Activity, ShieldAlert, Cpu, Network, Bug, Eye,
  Crosshair, Globe2
} from 'lucide-react';
import {
  AreaChart, Area, LineChart, Line,
  XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer
} from 'recharts';
import { ComposableMap, Geographies, Geography, Marker } from 'react-simple-maps';
import { useNIDS } from '../context/NIDSContext';

const GEO_URL = 'https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json';

const StatCard = ({ title, value, icon: Icon, colorClass, sub }) => (
  <div className="stat-card glass-panel">
    <div className="stat-header">
      <h3 className="stat-title">{title}</h3>
      <div className={`stat-icon ${colorClass}`}><Icon size={18} /></div>
    </div>
    <div className="stat-value mono">{value}</div>
    {sub && <div className="stat-sub">{sub}</div>}
  </div>
);

const Overview = () => {
  const { stats, trafficData, isConnected, sessionSummary, honeypotStats, logs } = useNIDS();

  const attacks = logs.slice(0, 20).map(log => ({
    id: log.id,
    coords: [log.geo?.lon || 0, log.geo?.lat || 0],
    level: log.level,
    type: log.type,
  }));

  return (
    <div className="overview-page">
      {/* ── Header ── */}
      <div className="page-header">
        <div>
          <h2>System Overview</h2>
          <p className="page-subtitle">Real-time network telemetry &amp; global threat radar</p>
        </div>
        {isConnected
          ? <div className="badge badge-green flex items-center gap-2"><span className="pulse-dot" />LIVE STREAMING</div>
          : <div className="badge badge-red">DISCONNECTED</div>
        }
      </div>

      {/* ── Stats Row 1: L4 ── */}
      <div className="stats-grid-4">
        <StatCard title="Active Threats"     value={(stats.total_alerts || 0) + (stats.l7_threats || 0)} icon={ShieldAlert} colorClass="text-red"    sub="L4 + L7 combined" />
        <StatCard title="Network Throughput" value={`${stats.pps || 0} pps`}                              icon={Activity}    colorClass="text-cyan"   sub="packets per second" />
        <StatCard title="Active Trackers"    value={stats.active_trackers || 0}                           icon={Network}     colorClass="text-green"  sub="flow trackers" />
        <StatCard title="Total Packets"      value={(stats.total_packets || 0).toLocaleString()}          icon={Cpu}         colorClass="text-orange" sub="inspected" />
      </div>

      {/* ── Stats Row 2: L7/Behavioral ── */}
      <div className="stats-grid-4">
        <StatCard title="Behavioral Sessions" value={sessionSummary.total || 0}              icon={Activity}    colorClass="text-cyan"   sub={`${sessionSummary.normal || 0} normal · ${sessionSummary.suspicious || 0} suspicious`} />
        <StatCard title="Hostile Sessions"    value={sessionSummary.hostile || 0}            icon={ShieldAlert} colorClass="text-red"    sub="behavioral score ≥ 70" />
        <StatCard title="In Honeypot"         value={sessionSummary.honeypot || 0}           icon={Eye}         colorClass="text-orange" sub="active deception" />
        <StatCard title="Shell Commands"      value={honeypotStats.total_commands || 0}      icon={Bug}         colorClass="text-purple" sub={`${honeypotStats.total_credentials || 0} credentials captured`} />
      </div>

      {/* ── Charts ── */}
      <div className="charts-grid">
        <div className="chart-card glass-panel">
          <div className="chart-header">
            <h3>Real-time Throughput (PPS)</h3>
            <span className="chart-meta mono">packets/sec</span>
          </div>
          <ResponsiveContainer width="100%" height={220}>
            <AreaChart data={trafficData}>
              <defs>
                <linearGradient id="gradCyan" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%"  stopColor="var(--accent-cyan)" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="var(--accent-cyan)" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
              <XAxis dataKey="time" stroke="var(--text-muted)" fontSize={10} tickLine={false} interval="preserveStartEnd" minTickGap={30} />
              <YAxis stroke="var(--text-muted)" fontSize={11} tickLine={false} axisLine={false} />
              <Tooltip contentStyle={{ backgroundColor: 'var(--panel-bg)', borderColor: 'var(--border-color)', borderRadius: '8px', fontSize: '12px' }} />
              <Area type="monotone" dataKey="inbound" stroke="var(--accent-cyan)" fill="url(#gradCyan)" strokeWidth={2} isAnimationActive={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        <div className="chart-card glass-panel">
          <div className="chart-header">
            <h3>Cumulative Threat Detection</h3>
            <span className="chart-meta mono">total detections</span>
          </div>
          <ResponsiveContainer width="100%" height={220}>
            <LineChart data={trafficData}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
              <XAxis dataKey="time" stroke="var(--text-muted)" fontSize={10} tickLine={false} interval="preserveStartEnd" minTickGap={30} />
              <YAxis stroke="var(--text-muted)" fontSize={11} tickLine={false} axisLine={false} />
              <Tooltip contentStyle={{ backgroundColor: 'var(--panel-bg)', borderColor: 'var(--border-color)', borderRadius: '8px', fontSize: '12px' }} />
              <Line type="stepAfter" dataKey="threats" stroke="var(--accent-red)" strokeWidth={2} dot={false} activeDot={{ r: 4 }} isAnimationActive={false} />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* ── Global Threat Radar ── */}
      <div className="globe-card glass-panel">
        <div className="globe-header">
          <div className="flex items-center gap-3">
            <Globe2 size={18} style={{ color: 'var(--accent-cyan)' }} />
            <h3>Global Threat Radar</h3>
            <span className="chart-meta mono">{attacks.length} recent origins</span>
          </div>
          <div className="radar-legend">
            <span className="legend-dot" style={{ background: 'var(--accent-red)' }} />Critical
            <span className="legend-dot" style={{ background: 'var(--accent-orange)' }} />High
            <span className="legend-dot" style={{ background: 'var(--accent-cyan)' }} />Medium/Low
          </div>
        </div>
        <div className="globe-body">
          <div className="map-container">
            <div className="radar-sweep-wrap">
              <div className="radar-sweep-anim" />
              <Crosshair className="radar-crosshair" size={40} opacity={0.2} />
            </div>
            <ComposableMap
              projectionConfig={{ scale: 140, rotation: [-11, 0, 0] }}
              width={800} height={340}
              style={{ width: '100%', height: '100%' }}
            >
              <Geographies geography={GEO_URL}>
                {({ geographies }) => geographies.map(geo => (
                  <Geography
                    key={geo.rsmKey} geography={geo}
                    fill="rgba(10,20,45,0.8)"
                    stroke="rgba(0,240,255,0.15)"
                    strokeWidth={0.5}
                    style={{
                      default: { outline: 'none' },
                      hover:   { fill: 'rgba(0,240,255,0.08)', outline: 'none' },
                      pressed: { outline: 'none' },
                    }}
                  />
                ))}
              </Geographies>
              {attacks.map((a, i) => (
                <Marker key={i} coordinates={a.coords}>
                  <circle r={10}
                    fill={a.level === 'Critical' ? 'var(--accent-red)' : a.level === 'High' ? 'var(--accent-orange)' : 'var(--accent-cyan)'}
                    opacity={0.25}
                    className="map-ping"
                  />
                  <circle r={3}
                    fill={a.level === 'Critical' ? 'var(--accent-red)' : a.level === 'High' ? 'var(--accent-orange)' : 'var(--accent-cyan)'}
                  />
                </Marker>
              ))}
            </ComposableMap>
          </div>

          <div className="attack-feed-panel">
            <div className="feed-title">RECENT DETECTIONS</div>
            <div className="attack-feed-list">
              {attacks.length === 0
                ? <div className="feed-empty">Awaiting attack data…</div>
                : attacks.slice(0, 12).map((a, i) => (
                  <div key={i} className={`feed-item feed-${(a.level || 'low').toLowerCase()}`}>
                    <span className={`feed-sev sev-dot-${(a.level || 'low').toLowerCase()}`} />
                    <div className="feed-info">
                      <span className="feed-type">{a.type}</span>
                      <span className="feed-level">{a.level}</span>
                    </div>
                  </div>
                ))
              }
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Overview;
