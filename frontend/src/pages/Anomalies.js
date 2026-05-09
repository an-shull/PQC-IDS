import React, { useState, useEffect } from 'react';
import API from '../services/api';
import './Anomalies.css';

function Anomalies() {
  const [anomalies, setAnomalies] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [filter, setFilter] = useState('');
  const [page, setPage] = useState(1);
  const PER_PAGE = 15;

  const [lastUpdated, setLastUpdated] = useState(null);

  useEffect(() => {
    const fetch = async () => {
      try {
        const res = await API.post('/detect', null, {
          params: { model_name: 'isolation_forest', source: 'postgres' }
        });
        const all = res.data?.results ?? [];
        setAnomalies(all.filter(r => r.is_anomaly || r.anomaly_probability > 0.6));
        setLastUpdated(new Date().toLocaleTimeString());
        setError(null);
      } catch {
        setError('Failed to load anomalies.');
      } finally {
        setLoading(false);
      }
    };
    fetch();
    const id = setInterval(fetch, 15000); // auto-refresh every 15s
    return () => clearInterval(id);
  }, []);

  const severity = (prob) => {
    if (prob > 0.85) return 'critical';
    if (prob > 0.75) return 'high';
    if (prob > 0.6) return 'medium';
    return 'low';
  };

  const filtered = anomalies.filter(a =>
    !filter || Object.values(a).some(v => String(v).toLowerCase().includes(filter.toLowerCase()))
  );
  const totalPages = Math.max(1, Math.ceil(filtered.length / PER_PAGE));
  const paged = filtered.slice((page - 1) * PER_PAGE, page * PER_PAGE);

  const exportCSV = () => {
    const rows = [
      ['Label','Score','Probability','Confidence','Severity','Reasons'],
      ...filtered.map(a => [a.label, a.anomaly_score, a.anomaly_probability, a.confidence, severity(a.anomaly_probability), (a.reasons||[]).join('; ')])
    ];
    const blob = new Blob([rows.map(r => r.join(',')).join('\n')], { type: 'text/csv' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
    a.download = 'anomalies.csv'; a.click();
  };

  return (
    <div className="anomalies-page">
      <div className="page-header">
        <div>
          <div className="page-eyebrow">THREAT DETECTION</div>
          <h1 className="page-title">Anomalies</h1>
          <p className="page-sub">{filtered.length} flagged records</p>
        </div>
        <button className="export-btn" onClick={exportCSV}>Export CSV</button>
      </div>

      <div className="summary-bar">
        {['critical','high','medium','low'].map(sev => (
          <div key={sev} className={`sev-count sev-${sev}`}>
            <span className="sev-n">{anomalies.filter(a => severity(a.anomaly_probability) === sev).length}</span>
            <span className="sev-label">{sev.toUpperCase()}</span>
          </div>
        ))}
      </div>

      <div className="toolbar">
        <input className="search-input" placeholder="Filter anomalies..." value={filter}
          onChange={e => { setFilter(e.target.value); setPage(1); }} />
      </div>

      {error && <div className="err-msg">{error}</div>}

      {loading ? <div className="loading-msg">Scanning for anomalies...</div> : (
        <>
          {paged.length === 0 ? (
            <div className="empty-msg">No anomalies detected — system looks clean.</div>
          ) : (
            <div className="anomaly-list">
              {paged.map((a, i) => {
                const sev = severity(a.anomaly_probability);
                return (
                  <div key={i} className={`anomaly-card sev-border-${sev}`}>
                    <div className="anomaly-left">
                      <span className={`sev-badge sev-${sev}`}>{sev.toUpperCase()}</span>
                      <span className="anomaly-label">{a.label}</span>
                    </div>
                    <div className="anomaly-scores">
                      <div className="score-item">
                        <span className="score-label">Score</span>
                        <span className="score-val">{Number(a.anomaly_score).toFixed(4)}</span>
                      </div>
                      <div className="score-item">
                        <span className="score-label">Probability</span>
                        <span className={`score-val ${sev}`}>{(a.anomaly_probability * 100).toFixed(1)}%</span>
                      </div>
                      <div className="score-item">
                        <span className="score-label">Confidence</span>
                        <span className="score-val">{(a.confidence * 100).toFixed(1)}%</span>
                      </div>
                    </div>
                    <div className="anomaly-reasons">
                      {(a.reasons?.length > 0) ? a.reasons.map((r, j) => (
                        <span key={j} className="reason-tag">{r}</span>
                      )) : <span className="reason-empty">No specific reason flags</span>}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
          <div className="pagination">
            <button onClick={() => setPage(p => p - 1)} disabled={page === 1}>← Prev</button>
            <span>Page {page} of {totalPages}</span>
            <button onClick={() => setPage(p => p + 1)} disabled={page >= totalPages}>Next →</button>
          </div>
        </>
      )}
    </div>
  );
}

export default Anomalies;
