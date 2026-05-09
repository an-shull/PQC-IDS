import React, { useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { useAnalytics } from '../context/AnalyticsContext';
import './Navbar.css';

const Navbar = () => {
  const location = useLocation();
  const { analyticsData } = useAnalytics();
  const isActive = (path) => location.pathname === path;
  const alive = analyticsData.systemStatus === 'active';

  const links = [
    { path: '/', label: 'Overview' },
    { path: '/anomalies', label: 'Anomalies' },
    { path: '/logs', label: 'Logs' },
    { path: '/analytics', label: 'Analytics' },
    { path: '/ingest', label: 'Ingest' },
    { path: '/settings', label: 'Settings' },
  ];

  return (
    <nav className="navbar">
      <div className="navbar-brand">
        <span className={`pulse-dot ${alive ? 'alive' : 'dead'}`}></span>
        <span className="brand-text">PQC<span className="brand-accent">·</span>IDS</span>
      </div>
      <div className="navbar-links">
        {links.map(l => (
          <Link key={l.path} to={l.path} className={`nav-link ${isActive(l.path) ? 'active' : ''}`}>
            {l.label}
          </Link>
        ))}
      </div>
      <div className="navbar-status">
        <span className="status-label">{alive ? 'ONLINE' : 'OFFLINE'}</span>
      </div>
    </nav>
  );
};

export default Navbar;
