import React from 'react';
import { NavLink } from 'react-router-dom';
import { Shield, Activity, Network, Layers, Bot, Globe2 } from 'lucide-react';
import './Sidebar.css';

const NAV = [
  { to: '/',          icon: Activity, label: 'Overview',       sub: 'Stats · Charts · Radar' },
  { to: '/l4',        icon: Network,  label: 'L4 Threats',     sub: 'Logs · Attack Simulator' },
  { to: '/l7',        icon: Layers,   label: 'L7 / Proxy',     sub: 'HTTP Threats · Shield' },
  { to: '/deception', icon: Globe2,   label: 'Deception Ops',  sub: 'HoneyProxy-X · Sessions' },
  { to: '/agent',     icon: Bot,      label: 'AI Agent',       sub: 'ReAct · Decisions' },
];

const Sidebar = () => (
  <aside className="sidebar glass-panel">
    <div className="sidebar-brand">
      <Shield className="brand-icon" size={28} />
      <div>
        <h1 className="text-gradient">VANGUARD</h1>
        <span className="brand-subtitle">Agentic NIPS</span>
      </div>
    </div>

    <nav className="sidebar-nav">
      <div className="nav-section-title">NAVIGATION</div>
      {NAV.map(({ to, icon: Icon, label, sub }) => (
        <NavLink
          key={to}
          to={to}
          end={to === '/'}
          className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}
        >
          <Icon size={18} />
          <div className="nav-link-text">
            <span className="nav-label">{label}</span>
            <span className="nav-sub">{sub}</span>
          </div>
        </NavLink>
      ))}
    </nav>

    <div className="sidebar-footer">
      <div className="system-status">
        <div className="status-indicator" />
        <div>
          <div className="status-title">System Status</div>
          <div className="status-value text-gradient">ACTIVE &amp; SECURE</div>
        </div>
      </div>
    </div>
  </aside>
);

export default Sidebar;
