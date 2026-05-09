import React from 'react';
import { BrowserRouter as Router, Routes, Route } from 'react-router-dom';
import Navbar from './components/Navbar';
import Home from './pages/Home';
import Logs from './pages/Logs';
import Anomalies from './pages/Anomalies';
import Analytics from './pages/Analytics';
import Ingest from './pages/Ingest';
import Settings from './pages/Settings';
import { AnalyticsProvider } from './context/AnalyticsContext';
import './styles/App.css';

const App = () => (
  <AnalyticsProvider>
    <Router>
      <div className="app">
        <Navbar />
        <main className="main-content">
          <Routes>
            <Route path="/" element={<Home />} />
            <Route path="/anomalies" element={<Anomalies />} />
            <Route path="/logs" element={<Logs />} />
            <Route path="/analytics" element={<Analytics />} />
            <Route path="/ingest" element={<Ingest />} />
            <Route path="/settings" element={<Settings />} />
          </Routes>
        </main>
      </div>
    </Router>
  </AnalyticsProvider>
);

export default App;
