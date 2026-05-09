import React, { useState } from 'react';
import API from '../services/api';
import './Ingest.css';

function Ingest() {
  const [pcapFile, setPcapFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState(null);
  const [training, setTraining] = useState(false);
  const [trainResult, setTrainResult] = useState(null);
  const [trainSource, setTrainSource] = useState('csv');
  const [trainLocation, setTrainLocation] = useState('backend/pqc_ids/data/sample.csv');
  const [dragOver, setDragOver] = useState(false);

  const handleDrop = (e) => {
    e.preventDefault(); setDragOver(false);
    const f = e.dataTransfer.files[0];
    if (f) setPcapFile(f);
  };

  const handleUpload = async () => {
    if (!pcapFile) return;
    setUploading(true); setUploadResult(null);
    try {
      const form = new FormData();
      form.append('file', pcapFile);
      const res = await API.post('/ingest/pcap', form, {
        headers: { 'Content-Type': 'multipart/form-data' }
      });
      setUploadResult({ success: true, msg: `✓ Ingested ${res.data.records_ingested} records from PCAP` });
    } catch (e) {
      setUploadResult({ success: false, msg: `✗ Upload failed: ${e.response?.data?.detail || e.message}` });
    } finally { setUploading(false); }
  };

  const handleTrain = async () => {
    setTraining(true); setTrainResult(null);
    try {
      const res = await API.post('/models/train', {
        source: trainSource,
        location: trainLocation,
        label_column: 'label'
      });
      const metrics = res.data?.metrics ?? {};
      const summary = Object.entries(metrics).map(([k,v]) => `${k}: ${JSON.stringify(v)}`).join(' | ');
      setTrainResult({ success: true, msg: `✓ Models trained successfully. ${summary}` });
    } catch (e) {
      setTrainResult({ success: false, msg: `✗ Training failed: ${e.response?.data?.detail || e.message}` });
    } finally { setTraining(false); }
  };

  return (
    <div className="ingest-page">
      <div className="page-header">
        <div>
          <div className="page-eyebrow">DATA PIPELINE</div>
          <h1 className="page-title">Ingest & Train</h1>
          <p className="page-sub">Upload PCAP files and train detection models</p>
        </div>
      </div>

      <div className="ingest-grid">
        <div className="ingest-card">
          <div className="card-header">Upload PCAP File</div>
          <div
            className={`drop-zone ${dragOver ? 'drag-over' : ''} ${pcapFile ? 'has-file' : ''}`}
            onDrop={handleDrop}
            onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
            onDragLeave={() => setDragOver(false)}
            onClick={() => document.getElementById('pcap-input').click()}
          >
            <div className="drop-icon">↑</div>
            {pcapFile ? (
              <div className="drop-filename">{pcapFile.name}<br /><span>{(pcapFile.size/1024/1024).toFixed(2)} MB</span></div>
            ) : (
              <div className="drop-text">Drop <strong>.pcap</strong> or <strong>.pcapng</strong> file here<br /><span>or click to browse — max 500 MB</span></div>
            )}
            <input id="pcap-input" type="file" accept=".pcap,.pcapng" style={{display:'none'}}
              onChange={e => setPcapFile(e.target.files[0])} />
          </div>
          <button className="action-btn" onClick={handleUpload} disabled={!pcapFile || uploading}>
            {uploading ? 'Uploading...' : 'Upload & Ingest'}
          </button>
          {uploadResult && <div className={`result-msg ${uploadResult.success ? 'success' : 'error'}`}>{uploadResult.msg}</div>}

          <div className="tip-box">
            <div className="tip-title">How to capture a PCAP</div>
            <div className="tip-text">Install Wireshark → start capture on your network interface → browse the web → stop → File → Export as .pcap</div>
          </div>
        </div>

        <div className="ingest-card">
          <div className="card-header">Train Models</div>
          <div className="form-group">
            <label>Data source</label>
            <select value={trainSource} onChange={e => setTrainSource(e.target.value)}>
              <option value="csv">CSV file</option>
              <option value="postgres">PostgreSQL</option>
            </select>
          </div>
          <div className="form-group">
            <label>Location / query</label>
            <input type="text" value={trainLocation} onChange={e => setTrainLocation(e.target.value)}
              placeholder="path/to/file.csv or SELECT * FROM traffic_metadata" />
          </div>
          <button className="action-btn" onClick={handleTrain} disabled={training}>
            {training ? 'Training models...' : 'Start Training'}
          </button>
          {trainResult && <div className={`result-msg ${trainResult.success ? 'success' : 'error'}`}>{trainResult.msg}</div>}

          <div className="tip-box">
            <div className="tip-title">Training note</div>
            <div className="tip-text">After training, the feature pipeline and all models are saved to disk and automatically loaded on the next server restart.</div>
          </div>
        </div>

        <div className="ingest-card full-width">
          <div className="card-header">Data Flow</div>
          <div className="pipeline-steps">
            {[
              ['01', 'Capture', 'Record network traffic with Wireshark or tcpdump into a .pcap file'],
              ['02', 'Ingest', 'Upload PCAP — pyshark extracts TLS metadata (key sizes, cipher suites, timing)'],
              ['03', 'Store', 'Metadata records written to PostgreSQL traffic_metadata table'],
              ['04', 'Train', 'ML models trained on stored records — Isolation Forest, Random Forest, XGBoost'],
              ['05', 'Detect', 'New traffic scored in real time — anomalies flagged and stored'],
              ['06', 'Monitor', 'Dashboard shows live anomaly feed, scores, and PQC threat indicators'],
            ].map(([n, title, desc]) => (
              <div key={n} className="pipeline-step">
                <div className="step-num">{n}</div>
                <div className="step-content">
                  <div className="step-title">{title}</div>
                  <div className="step-desc">{desc}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

export default Ingest;
