import React, { useState, useEffect, useCallback, useRef } from "react";
import API from "../services/api";
import "../styles/Logs.css";

function Logs() {
  const [logs, setLogs] = useState([]);
  const [filter, setFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [newCount, setNewCount] = useState(0);
  const [page, setPage] = useState(1);
  const PER_PAGE = 20;
  const prevIdsRef = useRef(new Set());

  const fetchLogs = useCallback(async () => {
    try {
      const response = await API.post("/detect", null, {
        params: {
          model_name: "isolation_forest",
          source: "postgres",
          location: "SELECT * FROM traffic_metadata ORDER BY id DESC LIMIT 100",
        },
      });
      const results = response.data?.results ?? [];

      // Track which ones are new since last fetch
      const currentIds = new Set(results.map((_, i) => i));
      const newOnes = results.filter((_, i) => !prevIdsRef.current.has(i)).length;
      if (prevIdsRef.current.size > 0 && newOnes > 0) {
        setNewCount(newOnes);
        setTimeout(() => setNewCount(0), 3000);
      }
      prevIdsRef.current = currentIds;

      setLogs(results);
      setLastUpdated(new Date().toLocaleTimeString());
      setError(null);
    } catch (err) {
      setError("Failed to fetch logs.");
      console.error(err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchLogs();
    const id = setInterval(fetchLogs, 10000); // refresh every 10 seconds
    return () => clearInterval(id);
  }, [fetchLogs]);

  const filtered = logs.filter((r) =>
    !filter || Object.values(r).some((v) => String(v).toLowerCase().includes(filter.toLowerCase()))
  );
  const totalPages = Math.max(1, Math.ceil(filtered.length / PER_PAGE));
  const paged = filtered.slice((page - 1) * PER_PAGE, page * PER_PAGE);
  const anomalyCount = logs.filter((l) => l.is_anomaly).length;

  const handleExport = () => {
    const headers = ["label", "anomaly_score", "anomaly_probability", "confidence", "is_anomaly", "reasons"];
    const csv = [
      headers.join(","),
      ...logs.map((r) => headers.map((h) => JSON.stringify(r[h] ?? "")).join(",")),
    ].join("\n");
    const blob = new Blob([csv], { type: "text/csv" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `nids_logs_${Date.now()}.csv`;
    a.click();
  };

  const scoreColor = (prob) => {
    if (prob > 0.85) return "#ff4757";
    if (prob > 0.7) return "#ffa502";
    if (prob > 0.5) return "#f9ca24";
    return "#2ed573";
  };

  return (
    <div className="logs-container">
      <div className="logs-header">
        <div>
          <h2>
            Detection Logs
            <span className="live-badge">● LIVE</span>
            {lastUpdated && <span className="last-updated">updated {lastUpdated}</span>}
            {newCount > 0 && <span className="new-badge">+{newCount} new</span>}
          </h2>
          <div className="logs-stats">
            <span className="stat-chip accent">{logs.length} records</span>
            <span className="stat-chip danger">{anomalyCount} anomalies</span>
            <span className="stat-chip muted">refreshes every 10s</span>
          </div>
        </div>
        <div className="logs-actions">
          <input
            type="text"
            placeholder="Filter logs..."
            onChange={(e) => { setFilter(e.target.value); setPage(1); }}
            className="search-input"
          />
          <button onClick={handleExport} className="export-button">Export</button>
        </div>
      </div>

      {error && <div className="error-message">{error}</div>}

      {loading ? (
        <div className="loading-spinner">
          <span className="spin-dot"></span> Scanning traffic...
        </div>
      ) : (
        <>
          <div className="feed-table">
            <div className="feed-header-row">
              <span>STATUS</span>
              <span>SCORE</span>
              <span>PROBABILITY</span>
              <span>CONFIDENCE</span>
              <span>PQC DETECTION REASONS</span>
            </div>

            {paged.map((log, i) => (
              <div
                key={i}
                className={`feed-row ${log.is_anomaly ? "feed-anomaly" : "feed-benign"} ${i === 0 && page === 1 ? "feed-newest" : ""}`}
              >
                <span className={`status-pill ${log.is_anomaly ? "pill-anomaly" : "pill-benign"}`}>
                  {log.is_anomaly ? "⚠ ANOMALY" : "✓ BENIGN"}
                </span>
                <span className="mono-val" style={{ color: scoreColor(log.anomaly_probability) }}>
                  {Number(log.anomaly_score).toFixed(4)}
                </span>
                <span>
                  <div className="prob-bar-wrap">
                    <div
                      className="prob-bar"
                      style={{
                        width: `${Math.round(log.anomaly_probability * 100)}%`,
                        background: scoreColor(log.anomaly_probability),
                      }}
                    />
                    <span className="prob-label">{(log.anomaly_probability * 100).toFixed(1)}%</span>
                  </div>
                </span>
                <span className="mono-val">{(log.confidence * 100).toFixed(1)}%</span>
                <span className="reasons-cell">
                  {log.reasons && log.reasons.length > 0 ? (
                    log.reasons.map((r, j) => (
                      <span key={j} className="reason-chip">{r}</span>
                    ))
                  ) : (
                    <span className="no-reason">No PQC flags</span>
                  )}
                </span>
              </div>
            ))}
          </div>

          <div className="pagination-controls">
            <button onClick={() => setPage((p) => p - 1)} disabled={page === 1}>← Prev</button>
            <span>Page {page} of {totalPages}</span>
            <button onClick={() => setPage((p) => p + 1)} disabled={page >= totalPages}>Next →</button>
          </div>
        </>
      )}
    </div>
  );
}

export default Logs;