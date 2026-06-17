# 🛡️ Mini SIEM – Behavioral Threat Detection Dashboard

## 🌐 Live Demo

Access the deployed application here:

https://mini-siem-dashboard.streamlit.app

🇧🇷 Portuguese version: [README-PT.md](README-PT.md)

---

## 📖 Overview

**Mini SIEM** is a Python-based **Security Information and Event Management (SIEM)** simulation designed for **Blue Team studies, cybersecurity training and portfolio purposes**.

The project generates realistic security logs, parses and normalizes events, applies **behavioral detection rules using sliding-window correlation**, maps detections to the **MITRE ATT&CK Framework**, and visualizes alerts through an interactive **Streamlit dashboard**.

The objective is to simulate how a modern SIEM platform detects suspicious activity and assists SOC analysts during incident investigation.

---

## 🚀 Features

* 📄 Security log generation
* 🔍 Log parsing and normalization
* 🧠 Behavioral threat detection engine
* 🚨 Brute Force detection
* 🌐 Port Scan detection
* 📡 ICMP Sweep detection
* 🔐 Suspicious Login detection
* 🌍 Suspicious HTTP Request detection
* 🎯 MITRE ATT&CK mapping
* 📊 Interactive Streamlit dashboard
* 📁 CSV export for filtered alerts
* 🔎 Dynamic filtering by:

  * Alert Type
  * Country
  * Severity
  * Protocol
  * Source IP

---

## 🏗️ Architecture

```text
generate_logs.py
        │
        ▼
sample_logs.csv
        │
        ▼
log_parser.py
        │
        ▼
Behavioral Detection Engine
        │
        ├── Brute Force
        ├── Port Scan
        ├── ICMP Sweep
        ├── Suspicious Login
        └── Suspicious HTTP Request
        │
        ▼
Interactive Streamlit Dashboard
```

---

## 🛠️ Technologies

* Python
* Pandas
* Streamlit
* Plotly

---

## 📂 Project Structure

```text
mini-siem/
│
├── app.py
├── dashboard.py
├── generate_logs.py
│
├── data/
│   └── sample_logs.csv
│
├── rules/
│   └── detection_rules.py
│
├── utils/
│   └── log_parser.py
│
├── screenshots/
│
├── README.md
└── README-PT.md
```

---

## 🚨 Detection Rules

Current behavioral detections include:

* Brute Force (Sliding Window Correlation)
* Port Scan
* ICMP Sweep
* Suspicious Login
* Suspicious HTTP Request

Instead of relying on predefined attack labels, detections are performed by analyzing behavioral patterns present in the generated logs.

---

## 🎯 MITRE ATT&CK Coverage

| Technique | Description                       |
| --------- | --------------------------------- |
| T1110     | Brute Force                       |
| T1046     | Network Service Discovery         |
| T1018     | Remote System Discovery           |
| T1078     | Valid Accounts                    |
| T1190     | Exploit Public-Facing Application |

---

## 📊 Dashboard Features

The interactive dashboard provides:

* Executive metrics
* Alert distribution
* MITRE ATT&CK visualization
* Country analysis
* Top attacking IPs
* Incident timeline
* Interactive alert table
* CSV export of filtered alerts

---


## 🔮 Future Improvements

Planned enhancements include:

* Real-time log ingestion
* Live monitoring
* Mini EDR integration
* Threat Intelligence enrichment
* GeoIP visualization
* SOAR automation
* Email alerting
* IOC correlation

---

## 👨‍💻 Author

Developed by **Jhonatan Ribeiro** for educational purposes and cybersecurity portfolio projects.
