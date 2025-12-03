# 🛡️ Adaptive Unified Real-time Analyzer (AURA)

## Overview
AURA is an **AI-powered real-time threat detection system** that combines multiple detection engines to identify and analyze security threats across processes, network connections, and file systems. It provides a live web dashboard with real-time monitoring, threat analysis, and automated mitigation capabilities.

---

## ✨ Key Features

### Core Capabilities
- **🤖 AI-Powered Anomaly Detection**: Machine learning-based detection using Isolation Forest algorithm
- **🔍 YARA Signature Scanning**: Pattern-based threat detection with fallback string matching
- **📊 Real-Time Monitoring**: Processes, network connections, and file system events
- **🌐 Web Dashboard**: Modern, responsive web interface with live event streaming
- **💬 AI Threat Assistant**: Intelligent chatbot for threat analysis and recommendations
- **🛡️ Mitigation Actions**: Quarantine files and terminate malicious processes
- **📈 Incident Tracking**: Store and review detected threats
- **🔐 URL Safety Testing**: Analyze websites for malicious content and phishing attempts

### Detection Engines
1. **Machine Learning Anomaly Detection** (Isolation Forest)
2. **YARA Signature Matching** (malware patterns)
3. **Heuristic Analysis** (behavioral patterns)
4. **Statistical Analysis** (entropy, pattern recognition)
5. **Network Threat Intelligence** (domain reputation, suspicious IPs)

---

## ✅ Prerequisites

- **Python**: 3.7 or higher
- **Operating System**: Windows, Linux, or macOS
- **Permissions**: Administrator/root privileges recommended for full monitoring
- **Disk Space**: ~500 MB for dependencies

---

## 🚀 Quick Start

### 1. Navigate to Project Directory
```powershell
# Windows PowerShell
cd "C:\Users\Admin\Downloads\Telegram Desktop\threat-main-realtime-v4-frontend\threat-main-realtime-v4-frontend"

# Or if using Command Prompt
cd "C:\Users\Admin\Downloads\Telegram Desktop\threat-main-realtime-v4-frontend\threat-main-realtime-v4-frontend"
```

### 2. Activate Virtual Environment
```powershell
# Windows PowerShell
.\venv\Scripts\Activate.ps1

# Windows Command Prompt
venv\Scripts\activate

# Linux/macOS
source venv/bin/activate
```

**If PowerShell execution policy error:**
```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

You should see `(venv)` at the start of your prompt.

### 3. Install Dependencies (if not already installed)
```bash
pip install -r requirements.txt
```

**Note:** If `yara-python` installation fails, AURA automatically falls back to string matching. All features remain available with reduced signature accuracy.

### 4. Run the Application
```bash
python run_integrated_system.py
```

**Expected Output:**
```
Starting Adaptive Unified Real-time Analyzer on http://127.0.0.1:5000 ...
 * Serving Flask app 'app'
 * Debug mode: on
 * Running on http://127.0.0.1:5000
Press CTRL+C to quit
```

### 5. Access the Dashboard
Open your web browser and navigate to:
- **Main Dashboard**: http://127.0.0.1:5000/
- **File Scanner**: http://127.0.0.1:5000/scan-file
- **URL Safety Test**: http://127.0.0.1:5000/test-malicious

### 6. Verify It's Working
- ✅ Dashboard loads without errors
- ✅ Connection status shows "Connected" (green)
- ✅ Process events appear in real-time
- ✅ Event counter increases
- ✅ Chatbot responds to queries

Press `Ctrl+C` in the terminal to stop the application.

---

## 📦 Project Structure

```
threat-main-realtime-v4-frontend/
├── app.py                      # Flask application and API
├── run_integrated_system.py    # Application launcher
├── requirements.txt            # Python dependencies
├── README.md                   # This file
│
├── detection/                  # Detection engines
│   ├── anomaly_model.py       # ML anomaly detection (Isolation Forest)
│   └── signature.py           # YARA scanner
│
├── monitor/                    # Real-time monitoring
│   ├── process_monitor.py     # Process monitoring
│   ├── network_monitor.py     # Network connection monitoring
│   └── file_monitor.py        # File system monitoring
│
├── mitigation/                 # Response actions
│   └── actions.py             # Quarantine and process termination
│
├── utils/                      # Utilities
│   ├── logger.py              # Logging utilities
│   └── privileges.py          # Privilege checking
│
├── static/                     # Web UI
│   ├── index.html             # Main dashboard
│   ├── scan-file.html         # File scanner page
│   └── test-malicious.html    # URL safety test page
│
├── yara_rules/                 # YARA signature rules
│   ├── 00_generic_executable.yar
│   ├── 10_packed_upx.yar
│   ├── 20_powershell_encoded.yar
│   ├── 30_miner_keywords.yar
│   └── 99_eicar_test.yar
│
├── quarantine/                 # Quarantined files (created at runtime)
└── uploads/                    # Uploaded files for scanning (created at runtime)
```

---

## 🔌 API Endpoints

### Real-Time Stream
- `GET /api/stream` - Server-Sent Events (SSE) stream for real-time events

### File Operations
- `POST /api/upload_scan` - Upload and scan files for threats
- `POST /api/mitigate` - Apply mitigation actions (kill process, quarantine file)

### Incident Management
- `GET /api/incidents` - Retrieve stored security incidents

### YARA Management
- `POST /api/yara/reload` - Reload YARA rules
- `GET /api/yara/status` - Check YARA engine status

### URL Analysis
- `POST /api/test_url` - Analyze website safety (phishing, malware, etc.)

### Configuration
- `GET /api/paths` - Get watched file system paths
- `POST /api/paths` - Set watched file system paths
- `POST /api/scan_paths/start` - Start background file scan
- `GET /api/scan_paths/status` - Get scan status

### AI Threat Assistant
- `POST /chatbot/analyze` - Get AI-powered threat analysis and recommendations

---

## 🧠 AI/ML Components

### Machine Learning Anomaly Detection
- **Algorithm**: Isolation Forest (unsupervised learning)
- **Features**: CPU usage, memory usage
- **Training**: Automatic baseline training on system startup
- **Output**: Anomaly score and label (-1 = anomaly, 1 = normal)

### Statistical Analysis
- **Entropy Analysis**: Detects encrypted/compressed content using Shannon entropy
- **Pattern Recognition**: Multi-signature correlation and behavioral analysis
- **Similarity Matching**: Domain typosquatting detection using sequence alignment

### Heuristic Analysis
- Base64 encoded payload detection
- Suspicious byte pattern analysis
- Obfuscation detection (hex/unicode patterns)
- URL analysis with execution context

---

## 🛠️ Troubleshooting

### Port 5000 Already in Use
Edit `app.py` line 1105 and change the port:
```python
app.run(debug=True, port=5001)  # Change to available port
```

### ModuleNotFoundError
Ensure virtual environment is activated:
```bash
# Windows
venv\Scripts\activate

# Linux/macOS
source venv/bin/activate

# Then reinstall
pip install -r requirements.txt
```

### PowerShell Execution Policy Error
```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

### Permission Errors
Run terminal as Administrator (Windows) or use `sudo` (Linux/macOS) for full monitoring capabilities.

### YARA Installation Fails
The system automatically falls back to string matching. All features work with reduced signature accuracy. To install YARA:
- **Windows**: Download from https://github.com/VirusTotal/yara/releases
- **Linux**: `sudo apt-get install yara` or `sudo yum install yara`
- **macOS**: `brew install yara`

---

## 📊 Detection Capabilities

### Process Monitoring
- Real-time CPU and memory usage tracking
- Command-line argument analysis
- Executable path verification
- Anomaly detection based on resource patterns

### Network Monitoring
- Connection tracking (local/remote IPs, ports)
- Hostname resolution and reputation checking
- Suspicious domain detection
- Browsing activity identification

### File System Monitoring
- File creation and modification events
- YARA signature scanning
- Heuristic analysis for suspicious patterns
- Archive inspection (ZIP, Office documents)

### URL Analysis
- Domain reputation checking
- Phishing pattern detection
- Brand impersonation identification
- Defacement and malware hosting detection
- Live page content analysis (optional)

---

## ⚙️ Configuration

### Watch Paths
Default monitored directories:
- User Downloads, Desktop, Documents
- System temporary directories
- Configurable via `/api/paths` endpoint

### YARA Rules
Place custom YARA rules (`.yar` or `.yara`) in the `yara_rules/` directory. Rules are automatically loaded on startup and can be reloaded via API.

### Scan Settings
- Maximum files per scan: 5000 (configurable)
- Maximum file size: 50 MB (configurable)
- Extension filtering: Optional

---

## 🎯 Use Cases

1. **Real-Time Threat Detection**: Monitor system activity for malicious processes and connections
2. **File Security Analysis**: Scan uploaded files for malware and suspicious patterns
3. **URL Safety Verification**: Check website safety before visiting
4. **Incident Response**: Review stored incidents and apply mitigation actions
5. **Security Research**: Analyze malware samples and network patterns

---

## ⚠️ Important Notes

- **Development/Educational Use**: This is a demonstration system. Harden before production deployment.
- **False Positives**: The `Generic_PE_Executable` rule matches all Windows executables. Normal system processes show LOW severity.
- **Permissions**: Some features require elevated privileges for full functionality.
- **Privacy**: All processing is local. No data is sent to external services.

---

## 📝 License

This project is for educational and research purposes.

---

## 🤝 Contributing

Contributions are welcome! Please ensure code follows the existing style and includes appropriate documentation.

---

## 📧 Support

For issues, questions, or contributions, please refer to the project repository.

---

**Happy Monitoring! 🛡️**
