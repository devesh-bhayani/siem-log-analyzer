# 🛡️ SIEM Log Analyzer

A lightweight, modular **Security Information and Event Management (SIEM)** system built in Python. This tool ingests server logs, detects anomalies using configurable rules, and generates professional threat analysis reports.

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Status](https://img.shields.io/badge/status-stable-green)

---

## 📋 Project Overview

The **SIEM Log Analyzer** acts as a central nervous system for security operations. It automates the analysis of disparate log sources (Apache/Nginx web logs, SSH authentication logs) to identify potential security incidents that would be impossible to spot manually in raw log files.

**Key Capabilities:**
- **Unified Log Parsing:** Normalizes different log formats into a structured data model.
- **Threat Detection Engine:** Applies heuristic rules to identify attacks like Brute Force and SQL Injection.
- **Risk Scoring:** Calculates a dynamic risk score based on alert severity and frequency.
- **Forensic Reporting:** Generates interactive HTML dashboards and detailed text summaries for SOC analysts.

---

## 🚀 Key Features

### 🔍 1. Multi-Format Log Ingestion
- **Web Server Logs:** Apache/Nginx (Common & Combined Log Formats).
- **Authentication Logs:** SSH (syslog/auth.log format).
- **Extensible:** Modular design allows adding parsers for Windows Events, Firewalls, etc.

### 🛡️ 2. Anomaly Detection Rules
The system implements 5 core detection rules out-of-the-box:

| Severity | Rule Name | Detection Logic |
|----------|-----------|-----------------|
| **CRITICAL** | **SQL Injection** | Scans HTTP requests for malicious payloads (e.g., `' OR 1=1`, `UNION SELECT`). |
| **HIGH** | **SSH Brute Force** | Triggers on 5+ failed login attempts from a single IP within 5 minutes. |
| **MEDIUM** | **New IP Login** | Flags successful logins from IP addresses never seen before for a user. |
| **MEDIUM** | **HTTP Error Spike** | Detects potential scanning/DoS (20+ 4xx/5xx errors in 1 minute). |
| **LOW** | **Off-Hours Access** | Flags activity between 2:00 AM and 5:00 AM (configurable). |

### 📊 3. Analysis & Reporting
- **Alert Deduplication:** Intelligently groups repeated alerts to prevent "alert fatigue".
- **HTML Dashboard:** Modern, dark-mode interface with charts, severity cards, and raw log evidence.
- **CLI Interface:** Robust command-line tools for batch processing and automation.

---

## 🛠️ Architecture

```mermaid
graph LR
    A[Raw Log Files] --> B(Log Parser)
    B --> C{Normalization Layer}
    C --> D[Unified DataFrame]
    D --> E(Anomaly Detector)
    E --> F{Alert Engine}
    F --> G[Deduplication & Sorting]
    G --> H(Report Generator)
    H --> I[HTML Dashboard]
    H --> J[JSON Export]
```

---

## 💻 Installation & Usage

### Prerequisites
- Python 3.10 or higher
- pip package manager

### 1. Installation
Clone the repository and install dependencies:

```bash
git clone https://github.com/yourusername/siem-log-analyzer.git
cd siem-log-analyzer
pip install -r requirements.txt
```

### 2. Quick Start
Run the analyzer with the included sample logs to see it in action:

```bash
python main.py
```

This will:
1.  Load configuration from `config/detection_rules.json`.
2.  Parse sample logs in `config/sample_logs/`.
3.  Detect threats and generate reports in the `output/` directory.

### 3. Analyze Custom Logs
To analyze your own log directory:

```bash
python main.py --log-dir /var/log/apache2/
```

### 4. CLI Options

| Argument | Description | Default |
|----------|-------------|---------|
| `--log-dir` | Directory containing log files | `config/sample_logs/` |
| `--output-dir` | Directory for generated reports | `output/` |
| `--report-type` | Report format (`html`, `json`, `text`, `all`) | `all` |
| `--config` | Path to custom rule configuration | `config/detection_rules.json` |
| `--no-dedup` | Disable alert deduplication | `False` |
| `--verbose` | Enable debug logging | `False` |

---

## 📈 Sample Output

### Console Summary
```text
  [!] Alert Summary
      [!!] CRITICAL   3
      [!] HIGH       4
      [*] MEDIUM     2
      [.] LOW        1
      --------------------
      TOTAL:         10

  [?] Risk Assessment
      Risk Score:        55/100
      Risk Level:        HIGH

  [+] Top Threats Detected
      1. sql_injection_attempt (CRITICAL)
         Source: 192.168.1.105
```

### HTML Dashboard
The generated `analysis_report.html` provides a comprehensive view of the security posture:

> *[Place screenshot of dashboard here]*
> *Displays severity cards, risk score gauge, and detailed alert timeline.*

---

## ⚙️ Configuration

Detection rules can be tuned in `config/detection_rules.json` without changing code:

```json
{
  "name": "brute_force_ssh",
  "enabled": true,
  "severity": "HIGH",
  "threshold": {
    "attempts": 5,
    "time_window_minutes": 5
  }
}
```

---

## 🧪 Running Tests

The project includes a comprehensive test suite using `pytest`.

```bash
# Run all tests
pytest tests/ -v

# Run with coverage report
pytest --cov=src tests/
```

**Current Test Status:** 101 tests passed (100% success rate).

---

## 🔮 Future Roadmap

- [ ] **Real-time Monitoring:** Implement "tail" functionality for live log streaming.
- [ ] **GeoIP Integration:** Map IP addresses to physical locations on a map.
- [ ] **Database Integration:** Store historical alerts in SQLite/PostgreSQL.
- [ ] **Email Notifications:** SMTP integration for critical alert delivery.

---

## 📝 License

This project is licensed under the MIT License - see the LICENSE file for details.
