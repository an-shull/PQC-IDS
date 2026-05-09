import React from 'react';
import { useAnalytics } from '../context/AnalyticsContext';
import { Link } from 'react-router-dom';
import './Home.css';

const StatCard = ({ label, value, sub, accent }) => (
  <div className="stat-card" style={{ '--accent-color': accent }}>
    <div className="stat-label">{label}</div>
    <div className="stat-value">{value ?? 0}</div>
    {sub && <div className="stat-sub">{sub}</div>}
  </div>
);

const StatusDot = ({ active, label }) => (
  <div className="status-row">
    <span className={`sdot ${active ? 'on' : 'off'}`}></span>
    <span className="slabel">{label}</span>
    <span className="stag">{active ? 'RUNNING' : 'DOWN'}</span>
  </div>
);

function Home() {
  const { analyticsData } = useAnalytics();
  const { metrics, systemStatus } = analyticsData;

  return (
    <div className="home-page">
      <div className="home-hero">
        <div className="hero-eyebrow">POST-QUANTUM CRYPTOGRAPHY AWARE</div>
        <h1 className="hero-title">Network Intrusion<br /><span>Detection System</span></h1>
        <p className="hero-sub">Real-time TLS anomaly detection with ML-powered threat analysis</p>
      </div>

      <div className="stats-row">
        <StatCard label="Active Threats" value={metrics.activeThreats} sub="from detection engine" accent="var(--danger)" />
        <StatCard label="Packets Analyzed" value={metrics.packetsAnalyzed?.toLocaleString()} sub="since last restart" accent="var(--accent)" />
        <StatCard label="Anomalies Detected" value={metrics.anomaliesDetected} sub="flagged records" accent="var(--warning)" />
        <StatCard label="System" value={systemStatus === 'active' ? 'ONLINE' : 'OFFLINE'} sub="API + Database" accent={systemStatus === 'active' ? 'var(--success)' : 'var(--danger)'} />
      </div>

      <div className="home-grid">
        <div className="home-card">
          <div className="card-header">System Status</div>
          <StatusDot active={systemStatus === 'active'} label="IDS Engine" />
          <StatusDot active={metrics.databaseStatus} label="PostgreSQL" />
          <StatusDot active={metrics.networkStatus} label="Network Capture" />
          <StatusDot active={systemStatus === 'active'} label="ML Engine" />
          <StatusDot active={systemStatus === 'active'} label="PQC Detector" />
          <StatusDot active={systemStatus === 'active'} label="FastAPI :8000" />
        </div>

        <div className="home-card">
          <div className="card-header">Quick Actions</div>
          <div className="quick-actions">
            <Link to="/anomalies" className="qa-btn danger">View Anomalies →</Link>
            <Link to="/logs" className="qa-btn info">Detection Logs →</Link>
            <Link to="/analytics" className="qa-btn purple">Analytics →</Link>
            <Link to="/ingest" className="qa-btn success">Ingest Data →</Link>
          </div>
        </div>

        <div className="home-card">
          <div className="card-header">PQC Detection Capabilities</div>
          <div className="cap-list">
            {[
              ['Key share size analysis', 'Kyber / ML-KEM patterns'],
              ['Cipher suite detection', 'Hybrid & full-PQC suites'],
              ['Handshake sequencing', 'Order & timing anomalies'],
              ['Certificate size checks', 'Dilithium / Falcon certs'],
              ['Inter-arrival timing', 'PQC latency profiling'],
            ].map(([title, sub]) => (
              <div key={title} className="cap-item">
                <span className="cap-dot"></span>
                <div>
                  <div className="cap-title">{title}</div>
                  <div className="cap-sub">{sub}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

export default Home;
