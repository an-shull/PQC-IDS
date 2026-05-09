import React from "react";

const StatusCard = ({ title, value, icon, type, color }) => {
  // Accept both `type` (used in Home.js) and `color` (legacy prop)
  const cls = type || color || "";
  return (
    <div className={`status-card ${cls}`}>
      {icon && <div className="status-icon">{icon}</div>}
      <div className="status-content">
        <h3>{title}</h3>
        <p>{value ?? 0}</p>
      </div>
    </div>
  );
};

export default StatusCard;
