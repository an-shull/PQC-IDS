import React, { useState, useEffect } from "react";
import API from "../services/api";
import { FaFilter, FaDownload } from "react-icons/fa";
import "../styles/AnomaliesTable.css";

function AnomaliesTable() {
  const [anomalies, setAnomalies] = useState([]);
  const [filter, setFilter] = useState("");
  const [currentPage, setCurrentPage] = useState(1);
  const [itemsPerPage] = useState(10);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [sortConfig, setSortConfig] = useState({ key: null, direction: "asc" });

  useEffect(() => {
    const fetchAnomalies = async () => {
      try {
        // POST /detect with default model; falls back to empty array on error
        const response = await API.post("/detect", null, {
          params: { model_name: "isolation_forest", source: "postgres" },
        });
        const results = response.data?.results ?? [];
        // Only surface actual anomalies in the table
        setAnomalies(results.filter((r) => r.is_anomaly));
        setError(null);
      } catch (err) {
        setError("Could not load anomalies from backend.");
        console.error("Error fetching anomalies:", err);
      } finally {
        setLoading(false);
      }
    };

    fetchAnomalies();
    const interval = setInterval(fetchAnomalies, 30000);
    return () => clearInterval(interval);
  }, []);

  const handleSort = (key) => {
    setSortConfig((prev) => ({
      key,
      direction: prev.key === key && prev.direction === "asc" ? "desc" : "asc",
    }));
  };

  const sortedAnomalies = React.useMemo(() => {
    if (!sortConfig.key) return anomalies;
    return [...anomalies].sort((a, b) => {
      if (a[sortConfig.key] < b[sortConfig.key]) return sortConfig.direction === "asc" ? -1 : 1;
      if (a[sortConfig.key] > b[sortConfig.key]) return sortConfig.direction === "asc" ? 1 : -1;
      return 0;
    });
  }, [anomalies, sortConfig]);

  const filteredAnomalies = sortedAnomalies.filter((anomaly) =>
    Object.values(anomaly).some((v) =>
      String(v).toLowerCase().includes(filter.toLowerCase())
    )
  );

  const exportToCSV = () => {
    const headers = ["label", "anomaly_score", "anomaly_probability", "confidence", "reasons"];
    const csvContent = [
      headers.join(","),
      ...filteredAnomalies.map((a) =>
        headers.map((h) => JSON.stringify(a[h] ?? "")).join(",")
      ),
    ].join("\n");
    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "anomalies_export.csv";
    link.click();
  };

  const paged = filteredAnomalies.slice(
    (currentPage - 1) * itemsPerPage,
    currentPage * itemsPerPage
  );
  const totalPages = Math.ceil(filteredAnomalies.length / itemsPerPage);

  return (
    <div className="anomalies">
      <div className="table-header">
        <div className="filter-section">
          <input
            type="text"
            placeholder="Search anomalies..."
            value={filter}
            onChange={(e) => { setFilter(e.target.value); setCurrentPage(1); }}
          />
          <FaFilter />
        </div>
        <button className="export-button" onClick={exportToCSV}>
          <FaDownload /> Export to CSV
        </button>
      </div>

      {error && <div className="error-message">{error}</div>}

      {loading ? (
        <div className="loading">Loading anomalies...</div>
      ) : (
        <>
          <div className="table-container">
            <table className="anomalies-table">
              <thead>
                <tr>
                  {["label", "anomaly_score", "anomaly_probability", "confidence", "reasons"].map((h) => (
                    <th
                      key={h}
                      onClick={() => handleSort(h)}
                      className={sortConfig.key === h ? `sorted-${sortConfig.direction}` : ""}
                    >
                      {h.replace(/_/g, " ")}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {paged.map((a, i) => (
                  <tr key={i} className={a.anomaly_probability > 0.85 ? "high-severity" : ""}>
                    <td>{a.label}</td>
                    <td>{Number(a.anomaly_score).toFixed(4)}</td>
                    <td>{Number(a.anomaly_probability).toFixed(4)}</td>
                    <td>{Number(a.confidence).toFixed(4)}</td>
                    <td>{(a.reasons ?? []).join(", ") || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="pagination">
            {[...Array(totalPages)].map((_, i) => (
              <button
                key={i}
                onClick={() => setCurrentPage(i + 1)}
                className={currentPage === i + 1 ? "active" : ""}
              >
                {i + 1}
              </button>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

export default AnomaliesTable;
