import React, { useState, useEffect } from 'react';
import { ComposableMap, Geographies, Geography, Marker } from 'react-simple-maps';
import { Target, Crosshair } from 'lucide-react';
import './GlobeView.css';

import { useNIDS } from '../context/NIDSContext';

const geoUrl = "https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json";

const GlobeView = () => {
    const { logs, isConnected } = useNIDS();
    const [attacks, setAttacks] = useState([]);

    useEffect(() => {
        // Map the real logs to globe attack format
        const recentLogs = logs.slice(0, 15); // Show up to 15 recent attacks

        const newAttacks = recentLogs.map(log => ({
            id: log.id,
            coordinates: [log.geo?.lon || 0, log.geo?.lat || 0],
            origin: log.source,
            type: log.type,
            level: log.level,
            timestamp: new Date(`1970-01-01T${log.time}Z`).getTime() || Date.now() // Fallback if time parsing fails
        }));

        setAttacks(newAttacks);
    }, [logs]);

    return (
        <div className="globe-page">
            <div className="page-header justify-between">
                <h2>Global Threat Radar</h2>
                {isConnected ? (
                    <div className="live-pill badge-red glass-panel">
                        <div className="status-indicator"></div>
                        LIVE SCANNING
                    </div>
                ) : (
                    <div className="badge badge-red glass-panel">
                        DISCONNECTED
                    </div>
                )}
            </div>

            <div className="radar-container glass-panel">
                <div className="radar-grid"></div>
                <div className="radar-sweep"></div>
                <div className="radar-center">
                    <Crosshair className="text-cyan animation-spin-slow" size={48} opacity={0.3} />
                </div>

                <div className="map-wrapper">
                    <ComposableMap
                        projectionConfig={{
                            scale: 140,
                            rotation: [-11, 0, 0],
                        }}
                        width={800}
                        height={400}
                        style={{ width: "100%", height: "100%" }}
                    >
                        <Geographies geography={geoUrl}>
                            {({ geographies }) =>
                                geographies.map((geo) => (
                                    <Geography
                                        key={geo.rsmKey}
                                        geography={geo}
                                        fill="var(--panel-bg)"
                                        stroke="var(--border-color)"
                                        strokeWidth={0.5}
                                        style={{
                                            default: { outline: "none" },
                                            hover: { fill: "rgba(0, 240, 255, 0.1)", outline: "none", stroke: "var(--accent-cyan)", zIndex: 10 },
                                            pressed: { outline: "none" },
                                        }}
                                    />
                                ))
                            }
                        </Geographies>

                        {attacks.map((attack) => (
                            <Marker key={attack.id} coordinates={attack.coordinates}>
                                <g transform="translate(-12, -24)">
                                    <circle cx="12" cy="24" r="20" fill={
                                        attack.level === 'Critical' ? 'var(--accent-red)' :
                                            attack.level === 'High' ? 'var(--accent-orange)' : 'var(--accent-cyan)'
                                    } opacity="0.3" className="ping-animation" />
                                    <circle cx="12" cy="24" r="4" fill={
                                        attack.level === 'Critical' ? 'var(--accent-red)' :
                                            attack.level === 'High' ? 'var(--accent-orange)' : 'var(--accent-cyan)'
                                    } />
                                </g>
                                <text
                                    textAnchor="middle"
                                    y={-10}
                                    style={{ fontFamily: "JetBrains Mono", fontSize: "10px", fill: "var(--text-main)", textShadow: "0 0 5px #000" }}
                                >
                                    {attack.type}
                                </text>
                            </Marker>
                        ))}
                    </ComposableMap>
                </div>

                {/* Floating overlays for attacks */}
                <div className="attack-feed">
                    <h4>RECENT DETECTIONS</h4>
                    {attacks.slice().reverse().map(a => (
                        <div key={`feed-${a.id}`} className={`feed-item border-${a.level.toLowerCase()} animate-slide-in`}>
                            <div className="mono text-muted text-xs">Origin: {a.origin}</div>
                            <div className="font-bold flex justify-between">
                                <span>{a.type}</span>
                                <span className={`text-${a.level === 'Critical' ? 'red' : a.level === 'High' ? 'orange' : 'cyan'}`}>{a.level}</span>
                            </div>
                        </div>
                    ))}
                </div>
            </div>
        </div>
    );
};

export default GlobeView;
