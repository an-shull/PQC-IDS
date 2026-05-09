# PQC-IDS — Post-Quantum Cryptography Aware Intrusion Detection System

A real-time network intrusion detection system that uses machine learning and TLS handshake metadata to detect anomalies in encrypted network traffic — including classical TLS, hybrid TLS+PQC, and simulated full-PQC sessions. No payload decryption is performed.

> Built as a final year engineering project at Jaypee University of Information Technology.

---

## What This Does

- Captures live TLS traffic from a WiFi interface using PyShark/tshark
- Extracts 15 metadata features per TLS session (key share size, cipher suite, certificate size, timing, etc.) — never the payload
- Scores each session using Isolation Forest (unsupervised ML) + PQC-specific rule checks
- Flags anomalous sessions with human-readable reasons tied to NIST PQC specifications
- Displays results on a live React dashboard that refreshes every 10 seconds

---

## System Requirements

### Backend
- Python **3.10 or higher** (required — uses `X | Y` union type syntax)
- PostgreSQL 14 or higher
- **Wireshark/tshark** installed and in PATH (required for live packet capture)
  - Windows: download from https://www.wireshark.org/download.html
  - The installer includes tshark. Default path: `C:\Program Files\Wireshark\tshark.exe`

### Frontend
- Node.js **18 or higher**
- npm 9 or higher

---

## Project Structure

```
PQC-IDS/
├── backend/
│   ├── schema_postgres.sql          # PostgreSQL table definitions
│   └── pqc_ids/
│       ├── api/
│       │   ├── main.py              # FastAPI app + all endpoints
│       │   └── dependencies.py     # API key authentication
│       ├── core/
│       │   ├── config.py            # Settings loaded from .env
│       │   └── exceptions.py        # Custom exception classes
│       ├── ingestion/
│       │   └── sources.py           # PCAP, CSV, PostgreSQL data loading
│       ├── extraction/
│       │   └── metadata_extractor.py # Packet → 15-field metadata record
│       ├── features/
│       │   └── processor.py         # ColumnTransformer pipeline (impute + scale + encode)
│       ├── dataset/
│       │   └── manager.py           # Validation, pseudo-labelling, balancing
│       ├── ml/
│       │   └── engine.py            # Train/load/save ML models via joblib
│       ├── detection/
│       │   ├── anomaly_engine.py    # ML scoring + PQC rule fusion
│       │   └── pqc_detector.py      # PQC-specific threshold checks
│       ├── db/
│       │   └── database.py          # PostgreSQL client (SQLAlchemy)
│       └── schemas/
│           └── models.py            # Pydantic data models
├── frontend/                        # React dashboard (6 pages)
│   ├── src/
│   │   ├── pages/                   # Overview, Anomalies, Logs, Analytics, Ingest, Settings
│   │   ├── context/                 # AnalyticsContext — global state polling
│   │   ├── services/api.js          # Axios client with API key injection
│   │   └── App.js
│   └── package.json
├── models/                          # Saved ML artifacts (created after first training)
│   ├── feature_pipeline.joblib      # Fitted ColumnTransformer
│   ├── isolation_forest.joblib      # Trained Isolation Forest
│   ├── random_forest.joblib
│   └── xgboost.joblib
├── live_capture.py                  # Real-time WiFi capture loop (run separately)
├── inject_pqc_attacks.py           # Demo tool — simulates PQC attack patterns
├── requirements.txt
├── .env                             # Environment variables (create from .env.example)
└── START.md                         # Startup guide
```

---

## Setup — Step by Step

### Step 1 — Clone and create virtual environment

```bash
git clone <repo-url>
cd PQC-IDS

# Windows
python -m venv .venv
.venv\Scripts\activate

# Mac/Linux
python3 -m venv .venv
source .venv/bin/activate
```

### Step 2 — Install Python dependencies

```bash
pip install -r requirements.txt
```

### Step 3 — Configure environment variables

Copy `.env.example` to `.env` and edit:

```bash
# Windows
copy .env.example .env

# Mac/Linux
cp .env.example .env
```

Edit `.env`:
```env
PQC_IDS_API_KEY=change-me
PQC_IDS_DATABASE_URL=postgresql+psycopg2://postgres:YOUR_PASSWORD@localhost:5432/pqc_ids
PQC_IDS_LOG_LEVEL=INFO
PQC_IDS_MODEL_DIR=models
```

### Step 4 — Set up PostgreSQL

Make sure PostgreSQL is running, then:

```bash
# Create the database first
psql -U postgres -c "CREATE DATABASE pqc_ids;"

# Run the schema
psql -U postgres -d pqc_ids -f backend/schema_postgres.sql
```

> **Windows:** If `psql` is not found, add it to PATH first:
> ```powershell
> $env:PATH += ";C:\Program Files\PostgreSQL\18\bin"
> ```

### Step 5 — Install frontend dependencies

```bash
cd frontend
npm install
cd ..
```

### Step 6 — Train the initial models

**Important:** The `models/` directory is empty on a fresh clone. You must train before running detection. Use the sample data or your own PCAP:

```bash
# Generate sample training data
python -c "
import pandas as pd, numpy as np, os
os.makedirs('backend/pqc_ids/data', exist_ok=True)
np.random.seed(42)
n = 500
df = pd.DataFrame({
    'src_port': np.random.randint(1024, 65535, n),
    'dst_port': np.random.choice([443, 8443], n),
    'packet_length': np.random.randint(64, 9000, n),
    'tls_record_size': np.random.randint(100, 16384, n),
    'handshake_message_length': np.random.randint(100, 8000, n),
    'key_share_size': np.random.randint(32, 6000, n),
    'certificate_size': np.random.randint(500, 15000, n),
    'inter_arrival_ms': np.random.randint(1, 2500, n),
    'flow_packets': np.random.randint(1, 100, n),
    'flow_bytes': np.random.randint(100, 100000, n),
    'tls_version': np.random.choice(['TLSv1.2', 'TLSv1.3'], n),
    'cipher_suite': np.random.choice(['TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256'], n),
    'label': np.random.choice([0, 1], n, p=[0.85, 0.15]),
})
df.to_csv('backend/pqc_ids/data/sample.csv', index=False)
print('Generated sample.csv')
"

# Train models on sample data
python -c "
import sys; sys.path.insert(0, '.')
from backend.pqc_ids.ingestion.sources import TrafficIngestion
from backend.pqc_ids.features.processor import FeatureProcessor
from backend.pqc_ids.ml.engine import MLEngine
from backend.pqc_ids.dataset.manager import DatasetManager

ing = TrafficIngestion(None)
df = ing.from_csv('backend/pqc_ids/data/sample.csv')
y = df['label']
X = df.drop(columns=['label'])
fp = FeatureProcessor()
X_t, _ = fp.fit_transform(X)
ml = MLEngine('models')
ml.train('isolation_forest', X_t)
ml.train('random_forest', X_t, y)
print('Models trained and saved to models/')
"
```

---

## Running the Project

Open **three terminals**:

**Terminal 1 — Backend API:**
```bash
python -m uvicorn backend.pqc_ids.api.main:app --host 0.0.0.0 --port 8000 --reload
```
Wait for: `Application startup complete.`
Test: open http://localhost:8000/health in your browser → should show `{"status":"ok"}`

**Terminal 2 — Live capture (optional, for real-time data):**
```bash
# Windows WiFi
python live_capture.py --interface "WiFi" --interval 10

# Mac (find your interface with: tcpdump -D)
python live_capture.py --interface "en0" --interval 10
```

**Terminal 3 — Frontend:**
```bash
cd frontend
npm start
```
Opens automatically at http://localhost:3000

---

## Demo — Simulate PQC Attacks

With everything running, inject synthetic PQC attack records to demonstrate the detection:

```bash
# 50 critical severity attacks (default)
python inject_pqc_attacks.py

# 100 attacks
python inject_pqc_attacks.py --count 100

# Different severity levels
python inject_pqc_attacks.py --count 30 --severity high
python inject_pqc_attacks.py --count 20 --severity medium
```

Wait 10 seconds, then open http://localhost:3000/anomalies — the injected records appear flagged as CRITICAL with human-readable PQC reasons.

---

## API Endpoints

All endpoints except `/health` require the header `x-api-key: <your-key-from-.env>`.

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | Liveness probe — no auth required |
| POST | `/detect` | Run anomaly detection on latest DB records |
| POST | `/ingest/pcap` | Upload a .pcap file and extract TLS metadata |
| POST | `/models/train` | Trigger model training from CSV or database |
| GET | `/analytics/traffic` | Return aggregate counts from database |
| GET | `/reports/{id}` | Return a detection report |

---

## Architecture Overview

```
WiFi Adapter
    ↓ pyshark LiveCapture (tcp port 443 filter)
MetadataExtractor
    ↓ 15 TLS metadata fields — no payload
PostgreSQL (traffic_metadata table)
    ↓ SELECT * ORDER BY id DESC LIMIT 500
FeatureProcessor (ColumnTransformer)
    ↓ impute → scale → ordinal encode
IsolationForest.score_samples() + PQCTLSDetector.detect()
    ↓ anomaly_probability + reasons list
FastAPI /detect endpoint
    ↓ JSON response
React Dashboard (auto-refresh every 10s)
```

---

## ML Architecture

| Model | Type | Trained on | Used for |
|-------|------|-----------|----------|
| Isolation Forest | Unsupervised | All records (no labels) | Primary detection |
| Random Forest | Supervised | Pseudo-labelled records | Secondary/comparison |
| XGBoost | Supervised | Pseudo-labelled records | Secondary/comparison |

**Feature pipeline:** OrdinalEncoder (not OneHotEncoder — avoids dimensionality explosion on high-cardinality cipher suite strings), StandardScaler, median/mode imputation. Pipeline saved as `models/feature_pipeline.joblib` and auto-loaded on server startup.

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `psql not found` | Add PostgreSQL bin to PATH (see Step 4) |
| `tshark not found` | Install Wireshark and add to PATH |
| `Feature pipeline has not been fitted` | Run the training step (Step 6) |
| `Module not found 'fastapi'` | Activate the virtual environment first |
| Frontend shows "Failed to fetch" | Check backend is running on port 8000 and CORS is configured |
| `npm start` fails | Check Node.js version ≥ 18 with `node --version` |
| 401 Unauthorized from API | Check `x-api-key` in frontend `.env` matches backend `.env` |

---

## Environment Variables Reference

| Variable | Default | Description |
|----------|---------|-------------|
| `PQC_IDS_API_KEY` | `change-me` | API key for all protected endpoints |
| `PQC_IDS_DATABASE_URL` | `postgresql+psycopg2://postgres:postgres@localhost:5432/pqc_ids` | PostgreSQL connection string |
| `PQC_IDS_LOG_LEVEL` | `INFO` | Logging level (DEBUG/INFO/WARNING/ERROR) |
| `PQC_IDS_MODEL_DIR` | `models` | Directory where joblib model files are stored |

---

## Dependencies

Key Python packages and why they are used:

| Package | Version | Purpose |
|---------|---------|---------|
| fastapi | 0.115.0 | REST API framework with automatic validation |
| uvicorn | 0.30.6 | ASGI server to run FastAPI |
| pyshark | 0.6 | Python wrapper for tshark packet capture |
| scikit-learn | 1.5.2 | Isolation Forest, preprocessing pipeline |
| xgboost | 2.1.1 | Gradient boosting classifier |
| sqlalchemy | 2.0.35 | PostgreSQL ORM and connection management |
| pandas | 2.2.3 | DataFrame operations on metadata records |
| joblib | 1.4.2 | Serialise/deserialise trained ML models |
| pydantic | 2.9.2 | Data validation and serialisation |