import React, { useState, useEffect, useRef, useCallback } from 'react';
import API from '../services/api';
import './Analytics.css';

function Analytics() {
  const [stats, setStats] = useState(null);
  const [results, setResults] = useState([]);
  const [loading, setLoading] = useState(true);
  const canvasRef = useRef(null);

  const [lastUpdated, setLastUpdated] = useState(null);

  const fetchAll = useCallback(async () => {
    try {
      const [statsRes, detectRes] = await Promise.all([
        API.get('/analytics/traffic'),
        API.post('/detect', null, { params: { model_name: 'isolation_forest', source: 'postgres' } })
      ]);
      setStats(statsRes.data);
      setResults(detectRes.data?.results ?? []);
      setLastUpdated(new Date().toLocaleTimeString());
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAll();
    const id = setInterval(fetchAll, 15000); // auto-refresh every 15s
    return () => clearInterval(id);
  }, [fetchAll]);

  // Draw probability distribution bar chart
  useEffect(() => {
    if (!results.length || !canvasRef.current) return;
    const canvas = canvasRef.current;
    const ctx = canvas.getContext('2d');
    const W = canvas.width, H = canvas.height;
    const buckets = Array(10).fill(0);
    results.forEach(r => {
      const b = Math.min(9, Math.floor(r.anomaly_probability * 10));
      buckets[b]++;
    });
    const max = Math.max(...buckets, 1);
    ctx.clearRect(0, 0, W, H);
    const pad = 40, barW = (W - pad * 2) / 10 - 4;
    buckets.forEach((n, i) => {
      const x = pad + i * ((W - pad * 2) / 10) + 2;
      const h = ((n / max) * (H - pad * 2));
      const y = H - pad - h;
      const prob = i / 10;
      ctx.fillStyle = prob > 0.7 ? '#ff4757' : prob > 0.5 ? '#ffa502' : '#00d4ff';
      ctx.globalAlpha = 0.8;
      ctx.beginPath();
      ctx.roundRect(x, y, barW, h, [4, 4, 0, 0]);
      ctx.fill();
      ctx.globalAlpha = 1;
      ctx.fillStyle = '#4a5568';
      ctx.font = '10px JetBrains Mono';
      ctx.textAlign = 'center';
      ctx.fillText(`${i*10}%`, x + barW / 2, H - 8);
    });
  }, [results]);

  const anomalyRate = results.length > 0
    ? ((results.filter(r => r.is_anomaly).length / results.length) * 100).toFixed(1)
    : 0;
  const avgProb = results.length > 0
    ? (results.reduce((s, r) => s + r.anomaly_probability, 0) / results.length).toFixed(3)
    : 0;
  const maxScore = results.length > 0
    ? Math.max(...results.map(r => r.anomaly_probability)).toFixed(3)
    : 0;

  return (
    <div className="analytics-page">
      <div className="page-header">
        <div>
          <div className="page-eyebrow">INSIGHTS</div>
          <h1 className="page-title">Analytics
            <span className="live-badge">● LIVE</span>
            {lastUpdated && <span className="last-updated">updated {lastUpdated}</span>}
          </h1>
          <p className="page-sub">Model performance & traffic distribution</p>
        </div>
      </div>

      {loading ? <div className="loading-msg">Loading analytics...</div> : (
        <>
          <div className="analytics-stats">
            <div className="an-stat">
              <div className="an-stat-val">{results.length.toLocaleString()}</div>
              <div className="an-stat-label">Records Analyzed</div>
            </div>
            <div className="an-stat danger">
              <div className="an-stat-val">{anomalyRate}%</div>
              <div className="an-stat-label">Anomaly Rate</div>
            </div>
            <div className="an-stat warning">
              <div className="an-stat-val">{avgProb}</div>
              <div className="an-stat-label">Avg Probability</div>
            </div>
            <div className="an-stat purple">
              <div className="an-stat-val">{maxScore}</div>
              <div className="an-stat-label">Peak Score</div>
            </div>
            <div className="an-stat success">
              <div className="an-stat-val">{stats?.metadata_count ?? 0}</div>
              <div className="an-stat-label">DB Records</div>
            </div>
            <div className="an-stat">
              <div className="an-stat-val">{stats?.anomaly_count ?? 0}</div>
              <div className="an-stat-label">DB Anomalies</div>
            </div>
          </div>

          <div className="analytics-grid">
            <div className="an-card wide">
              <div className="card-header">Anomaly Probability Distribution</div>
              <p className="chart-sub">Distribution of model-assigned anomaly probabilities across all records</p>
              <canvas ref={canvasRef} width={800} height={200} className="dist-chart"></canvas>
              <div className="chart-legend">
                <span className="leg info">■ Normal (0–50%)</span>
                <span className="leg warning">■ Suspicious (50–70%)</span>
                <span className="leg danger">■ Anomalous (&gt;70%)</span>
              </div>
            </div>

            <div className="an-card">
              <div className="card-header">Score Breakdown</div>
              {[
                { label: 'Clean records', count: results.filter(r => r.anomaly_probability < 0.5).length, color: 'var(--success)' },
                { label: 'Suspicious', count: results.filter(r => r.anomaly_probability >= 0.5 && r.anomaly_probability < 0.7).length, color: 'var(--warning)' },
                { label: 'Anomalous', count: results.filter(r => r.anomaly_probability >= 0.7).length, color: 'var(--danger)' },
              ].map(({ label, count, color }) => (
                <div key={label} className="breakdown-row">
                  <span className="bd-label">{label}</span>
                  <div className="bd-bar-track">
                    <div className="bd-bar" style={{ width: `${results.length ? (count/results.length*100) : 0}%`, background: color }}></div>
                  </div>
                  <span className="bd-count">{count}</span>
                </div>
              ))}
            </div>

            <div className="an-card">
              <div className="card-header">Active Models</div>
              {[
                { name: 'Isolation Forest', type: 'Unsupervised', status: 'active' },
                { name: 'Random Forest', type: 'Supervised', status: 'active' },
                { name: 'XGBoost', type: 'Supervised', status: 'active' },
                { name: 'KNN', type: 'Supervised', status: 'ready' },
                { name: 'Autoencoder', type: 'Unsupervised', status: 'ready' },
              ].map(m => (
                <div key={m.name} className="model-row">
                  <div>
                    <div className="model-name">{m.name}</div>
                    <div className="model-type">{m.type}</div>
                  </div>
                  <span className={`model-status ${m.status}`}>{m.status}</span>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
}

export default Analytics;
