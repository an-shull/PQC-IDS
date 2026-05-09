import React, { createContext, useState, useContext, useEffect, useCallback } from "react";
import API from "../services/api";

const AnalyticsContext = createContext();

export const AnalyticsProvider = ({ children }) => {
  const [analyticsData, setAnalyticsData] = useState({
    alerts: [],
    metrics: {
      activeThreats: 0,
      packetsAnalyzed: 0,
      anomaliesDetected: 0,
      databaseStatus: false,
      networkStatus: false,
    },
    systemStatus: "inactive",
  });

  const fetchAnalytics = useCallback(async () => {
    try {
      const res = await API.get("/analytics/traffic");
      setAnalyticsData((prev) => ({
        ...prev,
        systemStatus: "active",
        metrics: {
          ...prev.metrics,
          anomaliesDetected: res.data.anomaly_count ?? 0,
          packetsAnalyzed: res.data.metadata_count ?? 0,
          activeThreats: res.data.anomaly_count ?? 0,
          databaseStatus: true,
          networkStatus: true,
        },
      }));
    } catch {
      setAnalyticsData((prev) => ({
        ...prev,
        systemStatus: "inactive",
        metrics: { ...prev.metrics, databaseStatus: false, networkStatus: false },
      }));
    }
  }, []);

  useEffect(() => {
    fetchAnalytics();
    const id = setInterval(fetchAnalytics, 30000);
    return () => clearInterval(id);
  }, [fetchAnalytics]);

  const updateAnalytics = (newData) => {
    setAnalyticsData((prev) => ({ ...prev, ...newData }));
  };

  return (
    <AnalyticsContext.Provider value={{ analyticsData, updateAnalytics }}>
      {children}
    </AnalyticsContext.Provider>
  );
};

export const useAnalytics = () => useContext(AnalyticsContext);
export default AnalyticsContext;
