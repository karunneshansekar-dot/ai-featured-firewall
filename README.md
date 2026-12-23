# AI-Powered Firewall Dashboard

A Python/Flask virtual firewall simulator with real-time network traffic monitoring, a scikit-learn **Random Forest** threat detection model, live attack simulation, and automated/manual AI mitigation.

## Features

- **Real-time traffic monitoring** with live packets/sec and threats/sec Chart.js graphs
- **AI-powered threat detection** (`RandomForestClassifier` trained on 15,000 synthetic normal, DDoS, Port Scan, and Malware samples) classifying every simulated packet
- **Interactive web dashboards**:
  - Main Dashboard (`/`) with system stats, active attack controls, AI score column, and traffic table
  - Real-Time Attack Monitor (`/attack_monitor`) with server load, response time, health score, AI confidence, mitigation progress, active attacks panel, and event log
- **Attack simulations**: DDoS, Port Scan, and Malware activity with configurable intensity (`low`, `medium`, `high`, `critical`) and manual stop controls
- **REST API endpoints** for health checks, model metadata, and direct threat prediction

## Project Structure

```text
.
├── app.py                        # Main Flask server & simulation engine
├── app.wsgi                      # WSGI entry point for deployment
├── requirements.txt              # Python dependencies
├── ai_model/
│   ├── model.py                  # ThreatDetector wrapper (RandomForestClassifier)
│   ├── train_model.py            # Model training & smoke-test script
│   ├── threat_detection_model.joblib
│   ├── model_metadata.json
│   └── datasets/
│       ├── generate_data.py      # Synthetic dataset generator
│       └── network_traffic.csv   # 15,000-sample training dataset
├── attacks/
│   └── attack_simulator.py       # Standalone CLI attack simulator
├── static/
│   ├── css/style.css
│   └── js/
│       ├── script.js             # Main dashboard logic
│       └── attack_monitor.js     # Real-time attack monitor logic
└── templates/
    ├── index.html
    └── attack_monitor.html
```

## Quick Start

### 1. Create a virtual environment & install dependencies

```bash
python -m venv venv
# Windows (PowerShell):
venv\Scripts\activate
# macOS / Linux:
source venv/bin/activate

pip install -r requirements.txt
```

### 2. (Optional) Regenerate dataset & retrain the AI model

A pre-trained model (`ai_model/threat_detection_model.joblib`) trained with `scikit-learn 1.8.0` is included. To regenerate and retrain:

```bash
python ai_model/datasets/generate_data.py
python ai_model/train_model.py
```

### 3. Run the application

```bash
python app.py
```

Then open:
- **Main Dashboard:** http://127.0.0.1:5000
- **Real-Time Attack Monitor:** http://127.0.0.1:5000/attack_monitor

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/health` | Server health, monitoring state, and model readiness |
| `GET` | `/model_status` | AI model metadata, sklearn version, and feature columns |
| `POST` | `/predict` | Classify an 8-element feature vector (`{"features": [...]}`) |
| `POST` | `/start_monitoring` | Start background traffic simulation & AI classification |
| `POST` | `/stop_monitoring` | Stop background monitoring |
| `GET` | `/get_traffic_data` | Recent packets, threats, rates, stats, and active attacks |
| `GET` | `/get_realtime_data` | System health, AI status, active attacks, and event log |
| `POST` | `/launch_attack` | Launch simulated attack (`attack_type`, `target`, `intensity`) |
| `POST` | `/trigger_ai_mitigation` | Manually boost AI mitigation across ongoing attacks |
| `POST` | `/stop_attack/<attack_id>` | Stop a specific ongoing attack |

### Feature Vector Order for `POST /predict`

`[packet_size, protocol_type, duration, source_bytes, destination_bytes, count, same_srv_rate, serror_rate]`

Example:
```bash
curl -X POST http://127.0.0.1:5000/predict \
  -H "Content-Type: application/json" \
  -d "{\"features\": [1400, 0, 0.2, 9500, 200, 120, 0.08, 0.92]}"
```

## Notes

- This project is a **simulation environment for educational purposes**.
- The bundled dataset is synthetic and cleanly separable, so holdout accuracy (`1.00`) reflects synthetic benchmarks rather than real-world network captures.
