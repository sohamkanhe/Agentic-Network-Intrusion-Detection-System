import React from 'react';
import './Dashboard.css';
import { Activity, ShieldAlert, Cpu, Network, Bug, Eye } from 'lucide-react';
import {
    LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip,
    ResponsiveContainer, AreaChart, Area
} from 'recharts';
import { useNIDS } from '../context/NIDSContext';

const StatCard = ({ title, value, icon: Icon, colorClass, sub }) => (
    <div className="stat-card glass-panel">
        <div className="stat-header">
            <h3 className="stat-title">{title}</h3>
            <div className={`stat-icon ${colorClass}`}><Icon size={20} /></div>
        </div>
        <div className="stat-value mono">{value}</div>
        {sub && <div className="stat-sub text-muted" style={{fontSize:'11px',marginTop:'4px'}}>{sub}</div>}
    </div>
);

const Dashboard = () => {
    const { stats, trafficData, isConnected, sessionSummary, honeypotStats } = useNIDS();

    return (
        <div className="dashboard-page">
            <div className="page-header">
                <h2>System Overview</h2>
                <div className="flex items-center gap-3">
                    {isConnected
                        ? <div className="badge badge-green flex items-center gap-2"><span className="pulse-dot" />LIVE STREAMING</div>
                        : <div className="badge badge-red">DISCONNECTED</div>
                    }
                </div>
            </div>

            <div className="stats-grid">
                <StatCard title="Active Threats"     value={(stats.total_alerts||0)+(stats.l7_threats||0)} icon={ShieldAlert} colorClass="text-red" />
                <StatCard title="Network Throughput" value={`${stats.pps||0} pps`}                         icon={Activity}    colorClass="text-cyan" />
                <StatCard title="Active Trackers"    value={stats.active_trackers||0}                       icon={Network}     colorClass="text-green" />
                <StatCard title="Total Packets"      value={(stats.total_packets||0).toLocaleString()}      icon={Cpu}         colorClass="text-orange" />
            </div>

            <div className="stats-grid" style={{gridTemplateColumns:'repeat(4,1fr)'}}>
                <StatCard title="Behavioral Sessions" value={sessionSummary.total||0}               icon={Activity}    colorClass="text-cyan"   sub={`${sessionSummary.normal||0} normal · ${sessionSummary.suspicious||0} suspicious`} />
                <StatCard title="Hostile Sessions"    value={sessionSummary.hostile||0}             icon={ShieldAlert} colorClass="text-red"    sub="behavioral score ≥ 70" />
                <StatCard title="In Honeypot"         value={sessionSummary.honeypot||0}            icon={Eye}         colorClass="text-orange" sub="active deception" />
                <StatCard title="Shell Commands"      value={honeypotStats.total_commands||0}       icon={Bug}         colorClass="text-purple" sub={`${honeypotStats.total_credentials||0} credentials captured`} />
            </div>

            <div className="charts-grid">
                <div className="chart-card glass-panel">
                    <div className="flex justify-between items-center mb-4">
                        <h3>Real-time Network Throughput (PPS)</h3>
                        <span className="text-xs text-muted mono">Metric: Packets Per Second</span>
                    </div>
                    <div className="chart-container">
                        <ResponsiveContainer width="100%" height={300}>
                            <AreaChart data={trafficData}>
                                <defs>
                                    <linearGradient id="colorInbound" x1="0" y1="0" x2="0" y2="1">
                                        <stop offset="5%"  stopColor="var(--accent-cyan)" stopOpacity={0.3} />
                                        <stop offset="95%" stopColor="var(--accent-cyan)" stopOpacity={0} />
                                    </linearGradient>
                                </defs>
                                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
                                <XAxis dataKey="time" stroke="var(--text-muted)" fontSize={10} tickLine={false} interval="preserveStartEnd" minTickGap={30} />
                                <YAxis stroke="var(--text-muted)" fontSize={12} tickLine={false} axisLine={false} />
                                <Tooltip contentStyle={{backgroundColor:'var(--panel-bg)',borderColor:'var(--border-color)',borderRadius:'8px',fontSize:'12px'}} itemStyle={{color:'var(--accent-cyan)'}} cursor={{stroke:'var(--accent-cyan)',strokeWidth:1}} />
                                <Area type="monotone" dataKey="inbound" stroke="var(--accent-cyan)" fillOpacity={1} fill="url(#colorInbound)" strokeWidth={2} isAnimationActive={false} />
                            </AreaChart>
                        </ResponsiveContainer>
                    </div>
                </div>

                <div className="chart-card glass-panel">
                    <div className="flex justify-between items-center mb-4">
                        <h3>Cumulative Threat Analysis</h3>
                        <span className="text-xs text-muted mono">Metric: Total Detections</span>
                    </div>
                    <div className="chart-container">
                        <ResponsiveContainer width="100%" height={300}>
                            <LineChart data={trafficData}>
                                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
                                <XAxis dataKey="time" stroke="var(--text-muted)" fontSize={10} tickLine={false} interval="preserveStartEnd" minTickGap={30} />
                                <YAxis stroke="var(--text-muted)" fontSize={12} tickLine={false} axisLine={false} />
                                <Tooltip contentStyle={{backgroundColor:'var(--panel-bg)',borderColor:'var(--border-color)',borderRadius:'8px',fontSize:'12px'}} />
                                <Line type="stepAfter" dataKey="threats" stroke="var(--accent-red)" strokeWidth={2} dot={false} activeDot={{r:4,fill:'var(--accent-red)'}} isAnimationActive={false} />
                            </LineChart>
                        </ResponsiveContainer>
                    </div>
                </div>
            </div>
        </div>
    );
};

export default Dashboard;
