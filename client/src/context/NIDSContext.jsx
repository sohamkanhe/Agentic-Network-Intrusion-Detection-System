import React, { createContext, useContext, useState, useEffect, useCallback, useRef } from 'react';

const NIDSContext = createContext();

export const useNIDS = () => useContext(NIDSContext);

export const NIDSProvider = ({ children }) => {
    const [logs, setLogs]                   = useState([]);
    const [l7Logs, setL7Logs]               = useState([]);
    const [alerts, setAlerts]               = useState([]);
    const [proxyEvents, setProxyEvents]     = useState([]);
    const [honeypotEvents, setHoneypotEvents] = useState([]);
    const [agentReports, setAgentReports]   = useState([]);
    const [stats, setStats] = useState({
        pps: 0, total_packets: 0, total_alerts: 0, active_trackers: 0, l7_threats: 0,
    });
    const [proxyStats, setProxyStats] = useState({
        requests_total: 0, requests_blocked: 0, requests_allowed: 0, requests_honeypot: 0,
    });

    // ── HoneyProxy-X behavioral state ──────────────────────────────────────
    const [sessionGrid, setSessionGrid]       = useState([]);
    const [sessionSummary, setSessionSummary] = useState({
        total: 0, normal: 0, suspicious: 0, hostile: 0, honeypot: 0, blocked: 0,
    });
    const [honeypotStats, setHoneypotStats] = useState({
        active_sessions: 0, phase_distribution: {},
        total_commands: 0, total_credentials: 0, active_campaigns: [],
    });

    const [trafficData, setTrafficData]     = useState([]);
    const [isConnected, setIsConnected]     = useState(false);
    const [reportLoading, setReportLoading] = useState(false);
    const wsRef     = useRef(null);
    const l7CountRef = useRef(0);

    // ── Poll backend REST endpoints every 5s ────────────────────────────────
    useEffect(() => {
        const fetchAll = async () => {
            try {
                const [statusRes, sessionsRes, hpRes] = await Promise.allSettled([
                    fetch('http://localhost:8000/api/proxy/status'),
                    fetch('http://localhost:8000/api/proxy/sessions'),
                    fetch('http://localhost:8000/api/honeypot/stats'),
                ]);
                if (statusRes.status === 'fulfilled' && statusRes.value.ok) {
                    const d = await statusRes.value.json();
                    if (d.stats)           setProxyStats(d.stats);
                    if (d.session_summary) setSessionSummary(d.session_summary);
                }
                if (sessionsRes.status === 'fulfilled' && sessionsRes.value.ok) {
                    const d = await sessionsRes.value.json();
                    if (d.sessions) setSessionGrid(d.sessions);
                    if (d.summary)  setSessionSummary(d.summary);
                }
                if (hpRes.status === 'fulfilled' && hpRes.value.ok) {
                    const d = await hpRes.value.json();
                    setHoneypotStats(d);
                }
            } catch (_) {}
        };
        fetchAll();
        const t = setInterval(fetchAll, 5000);
        return () => clearInterval(t);
    }, []);

    const connect = useCallback(() => {
        if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) return;
        const ws = new WebSocket('ws://localhost:8000/ws/stream');

        ws.onopen = () => { setIsConnected(true); };

        ws.onmessage = (event) => {
            const msg = JSON.parse(event.data);

            if (msg.type === 'alert') {
                const d = msg.data;
                const newLog = {
                    id: `TH-${Math.floor(Math.random() * 10000)}`,
                    time: d.timestamp, source: d.src_ip, dest: d.dst_ip || '-',
                    protocol: 'ANY', port: d.dst_port || '-', type: d.attack_type,
                    geo: d.geo, layer: d.layer || 'L4',
                    is_distributed: d.is_distributed || false,
                    l4_flow_profile: d.l4_flow_profile,
                    severity: d.severity, attack_type: d.attack_type,
                    src_ip: d.src_ip, timestamp: d.timestamp,
                    level: d.severity === 'CRITICAL' ? 'Critical' : d.severity === 'HIGH' ? 'High' : d.severity === 'MEDIUM' ? 'Medium' : 'Low',
                };
                setLogs(prev => [newLog, ...prev].slice(0, 100));
                setAlerts(prev => [d, ...prev].slice(0, 200));

            } else if (msg.type === 'l7_alert') {
                const d = msg.data;
                setL7Logs(prev => [d, ...prev].slice(0, 200));
                setAlerts(prev => [d, ...prev].slice(0, 200));
                setProxyEvents(prev => [{ ...d, event_type: d.event_type || 'BLOCKED' }, ...prev].slice(0, 500));
                l7CountRef.current += 1;
                setStats(prev => ({ ...prev, l7_threats: l7CountRef.current, total_alerts: (prev.total_alerts || 0) + 1 }));
                setProxyStats(prev => ({ ...prev, requests_blocked: (prev.requests_blocked || 0) + 1, requests_total: (prev.requests_total || 0) + 1 }));

            } else if (msg.type === 'proxy_event') {
                const ev = msg.data;
                if (ev.path && (ev.path.startsWith('/api/') || ev.path.startsWith('/ws/'))) return;
                setProxyEvents(prev => [ev, ...prev].slice(0, 500));
                setProxyStats(prev => {
                    const u = { ...prev };
                    u.requests_total = (prev.requests_total || 0) + 1;
                    if (ev.event_type === 'BLOCKED')     u.requests_blocked  = (prev.requests_blocked  || 0) + 1;
                    if (ev.event_type === 'ALLOWED')     u.requests_allowed  = (prev.requests_allowed  || 0) + 1;
                    if (ev.event_type === 'HONEYPOTTED') u.requests_honeypot = (prev.requests_honeypot || 0) + 1;
                    return u;
                });
                if (ev.event_type === 'HONEYPOTTED') {
                    setSessionSummary(prev => ({ ...prev, honeypot: (prev.honeypot || 0) + 1 }));
                }

            } else if (msg.type === 'honeypot_event') {
                const hp = msg.data;
                setHoneypotEvents(prev => [hp, ...prev].slice(0, 200));
                setHoneypotStats(prev => ({
                    ...prev,
                    active_sessions: Math.max(prev.active_sessions, 1),
                    total_commands:  hp.event_type === 'command_attempt'  ? (prev.total_commands  || 0) + 1 : prev.total_commands,
                    total_credentials: hp.event_type === 'credential_entry' ? (prev.total_credentials || 0) + 1 : prev.total_credentials,
                }));

            } else if (msg.type === 'agent_report') {
                setAgentReports(prev => [msg.data, ...prev].slice(0, 100));

            } else if (msg.type === 'stats') {
                const s = msg.data;
                setStats(prev => ({ ...prev, ...s, l7_threats: l7CountRef.current }));
                setTrafficData(prev => [...prev, { time: s.timestamp, inbound: s.pps, threats: s.total_alerts + l7CountRef.current }].slice(-30));
            }
        };

        ws.onclose = () => { setIsConnected(false); setTimeout(() => connect(), 3000); };
        ws.onerror = (err) => { console.error('WS error:', err); ws.close(); };
        wsRef.current = ws;
    }, []);

    useEffect(() => {
        connect();
        return () => { if (wsRef.current) wsRef.current.close(); };
    }, [connect]);

    const analyzeAlertSync = async (alert) => {
        setReportLoading(true);
        try {
            const r = await fetch('http://localhost:8000/agent/analyze-sync', {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(alert),
            });
            const d = await r.json();
            return d.report;
        } catch (e) { console.error(e); return null; }
        finally { setReportLoading(false); }
    };

    const pushSignature = async (pattern, attackType, severity = 'HIGH') => {
        try {
            const r = await fetch('http://localhost:8000/api/proxy/signature', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ pattern, attack_type: attackType, severity }),
            });
            return await r.json();
        } catch (e) { console.error(e); return null; }
    };

    return (
        <NIDSContext.Provider value={{
            logs, stats, trafficData,
            l7Logs, alerts,
            proxyEvents, proxyStats,
            honeypotEvents,
            sessionGrid, sessionSummary, honeypotStats,
            agentReports,
            isConnected, reportLoading,
            analyzeAlertSync, pushSignature,
        }}>
            {children}
        </NIDSContext.Provider>
    );
};
