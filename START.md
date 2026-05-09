# PQC-IDS — Startup Guide

Every time you open the project, run these commands in order.
Replace `C:\abyss\PQC-IDS` with wherever you cloned the repo.

---

## Step 1 — Add PostgreSQL to PATH (Windows only, once per terminal session)

```powershell
$env:PATH += ";C:\Program Files\PostgreSQL\18\bin"
```

> If your PostgreSQL version is not 18, check `C:\Program Files\PostgreSQL\` 
> and use the correct version number.

---

## Step 2 — Terminal 1: Start the backend

```powershell
cd C:\abyss\PQC-IDS
.venv\Scripts\activate
python -m uvicorn backend.pqc_ids.api.main:app --host 0.0.0.0 --port 8000 --reload
```

Wait until you see:
```
INFO:     Application startup complete.
```

Verify it works: open http://localhost:8000/health in your browser.
You should see: `{"status":"ok"}`

---

## Step 3 — Terminal 2: Start live capture (for real-time demo)

```powershell
cd C:\abyss\PQC-IDS
.venv\Scripts\activate
python live_capture.py --interface "WiFi" --interval 10
```

You should see every 10 seconds:
```
INFO Capturing 10 seconds of traffic...
INFO Captured 83 TLS records — scoring...
✓ Scored 83 | Anomalies: 2 | Stored: 83 | Total in DB: 84601
```

> If "WiFi" doesn't work, try "Wi-Fi" or check your interface name in Wireshark.

---

## Step 4 — Terminal 3: Start the frontend

```powershell
cd C:\abyss\PQC-IDS\frontend
npm start
```

Browser opens automatically at http://localhost:3000

---

## Step 5 — Inject demo attack records (for presentation)

In any terminal with the venv active:

```powershell
cd C:\abyss\PQC-IDS
python inject_pqc_attacks.py
```

Wait 10 seconds, then open http://localhost:3000/anomalies
You will see 50 new CRITICAL anomalies with PQC reason tags.

**Options:**
```powershell
python inject_pqc_attacks.py --count 100              # more attacks
python inject_pqc_attacks.py --count 30 --severity high
python inject_pqc_attacks.py --count 20 --severity medium
```

---

## What each dashboard page shows

| Page | URL | What to say during demo |
|------|-----|--------------------------|
| Overview | /  | 84,518+ real packets analyzed, all systems ONLINE |
| Anomalies | /anomalies | Flagged records with exact PQC reasons (CRITICAL/HIGH/MEDIUM/LOW) |
| Logs | /logs | Last 100 records live-updating every 10 seconds |
| Analytics | /analytics | 11.2% anomaly rate, probability distribution chart |
| Ingest | /ingest | Upload PCAP files, retrain models |
| Settings | /settings | Configure detection thresholds and API connection |

---

## Fix: Pipeline not fitted (fresh clone or after moving model files)

If you see `Detection failed: Feature pipeline has not been fitted`, 
run this to retrain on your database data:

```powershell
cd C:\abyss\PQC-IDS
python -c "
import sys; sys.path.insert(0, '.')
from backend.pqc_ids.ingestion.sources import TrafficIngestion
from backend.pqc_ids.db.database import DatabaseClient
from backend.pqc_ids.core.config import get_settings
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler, OrdinalEncoder
from sklearn.impute import SimpleImputer
from sklearn.ensemble import IsolationForest
import pandas as pd, joblib, os

settings = get_settings()
db = DatabaseClient(settings.database_url)
ing = TrafficIngestion(db.engine)
df = ing.from_postgres('SELECT * FROM traffic_metadata')
print(f'Loaded {len(df)} records')

DROP = ['id','created_at','timestamp','src_ip','dst_ip','ja3','ja3s','sni','extra','label']
X = df.drop(columns=[c for c in DROP if c in df.columns])
numeric_cols = X.select_dtypes(include=['number','bool']).columns.tolist()
cat_cols = [c for c in X.columns if c not in numeric_cols]

preprocessor = ColumnTransformer([
    ('num', Pipeline([('imp', SimpleImputer(strategy='median')), ('sc', StandardScaler())]), numeric_cols),
    ('cat', Pipeline([('imp', SimpleImputer(strategy='most_frequent')), ('ord', OrdinalEncoder(handle_unknown='use_encoded_value', unknown_value=-1))]), cat_cols),
])
X_t = pd.DataFrame(preprocessor.fit_transform(X))
os.makedirs('models', exist_ok=True)
joblib.dump(preprocessor, 'models/feature_pipeline.joblib')

iso = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
iso.fit(X_t)
joblib.dump(iso, 'models/isolation_forest.joblib')
print(f'Retrained on {len(df)} records. Restart uvicorn now.')
"
```

Then restart the backend (Ctrl+C in Terminal 1, run the uvicorn command again).

---

## Fix: psql not found

```powershell
# Add to PATH for current session
$env:PATH += ";C:\Program Files\PostgreSQL\18\bin"

# Make permanent (run once, then restart terminal)
setx PATH "$env:PATH;C:\Program Files\PostgreSQL\18\bin"
```

---

## Fix: Frontend shows "Failed to fetch" or everything is 0

1. Check backend is running: http://localhost:8000/health should return `{"status":"ok"}`
2. Check `frontend/.env` exists and contains:
```
REACT_APP_API_URL=http://localhost:8000
REACT_APP_API_KEY=change-me
```
3. Check the API key matches your backend `.env` file's `PQC_IDS_API_KEY` value.
4. Restart the frontend (`Ctrl+C` then `npm start` again) after changing `.env`.

---

## Fix: tshark not found (live capture fails)

Install Wireshark from https://www.wireshark.org/download.html
During installation, make sure "Add Wireshark to PATH" is checked.

Or manually add to PATH:
```powershell
$env:PATH += ";C:\Program Files\Wireshark"
```

---

## Quick reference — all commands

```powershell
# Backend
python -m uvicorn backend.pqc_ids.api.main:app --host 0.0.0.0 --port 8000 --reload

# Live capture
python live_capture.py --interface "WiFi" --interval 10

# Frontend
cd frontend && npm start

# Inject attacks (demo)
python inject_pqc_attacks.py --count 50 --severity critical

# Check database record count
psql -U postgres -d pqc_ids -c "SELECT COUNT(*) FROM traffic_metadata;"
```