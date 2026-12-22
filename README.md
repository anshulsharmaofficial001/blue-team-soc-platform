# 🛡️ AegisSOC — Autonomous Blue Team SIEM, Detection & SOAR Platform

![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-red)
![License](https://img.shields.io/badge/License-MIT-green)

**AegisSOC** is an end-to-end Blue Team Security Operations Center (SOC) platform that unifies **Multi-Source Log Normalization (ECS)**, **SIEM Correlation**, **Sigma & YARA Detection Engineering**, **Threat Intelligence (CTI) Enrichment**, **SOAR Automated Containment**, **PICERL Incident Response & Forensics**, **Proactive Threat Hunting**, and **Purple Team Validation**.

---

## 🏗️ Architecture & Operational Flowchart

```mermaid
flowchart TD
    A["Telemetry Sources<br/>(Sysmon, Suricata IDS, Cowrie Honeypot, Linux Auth, Web)"] --> B["ECS Log Normalizer"]
    B --> C["SIEM Event Store (SQLite)"]
    C --> D1["Sigma Rule Engine<br/>(MITRE ATT&CK)"]
    C --> D2["YARA Payload Scanner"]
    C --> D3["Stateful Correlation & UEBA"]
    D1 & D2 & D3 --> E["CTI Enricher & Risk Scorer<br/>(AbuseIPDB / OTX / Local Feed)"]
    E --> F["SOAR Playbook Engine<br/>(Block IP, Isolate Host, Webhook)"]
    F --> G["DFIR Case Manager<br/>(PICERL, SHA-256 Evidence, Reports)"]
    G --> H["Live SOC Web Console & Threat Hunting"]
```

---

## ✅ Blue Teaming Domains Covered

| Domain | Implementation |
|---|---|
| **Log Ingestion & Normalization** | Normalizes Sysmon, Suricata EVE, Cowrie Honeypot, Linux `sshd`, and Web logs into ECS-aligned JSON (`aegissoc/collectors/normalizer.py`) + live log tailer & JSONL replay (`watcher.py`). |
| **Asset & CVE Risk Context** | Context-aware Asset Inventory (`aegissoc/vuln/scanner.py`) weights alerts higher when targeting critical servers or unpatched CVEs. |
| **Detection Engineering (Sigma + YARA)** | YAML Sigma rules (`T1059.001`, `T1003`, `T1190`, `T1071`, `T1046`) + YARA signatures for reverse shells & PHP webshells. |
| **Stateful Correlation & UEBA** | Detects SSH brute-force (`T1110.001`), brute-force-to-compromise (`T1078`), and multi-port scanning (`T1046`). |
| **Cyber Threat Intelligence (CTI)** | Extracts IPs, domains, and hashes; enriches via AbuseIPDB / local threat feeds; dynamically boosts Risk Score (0–100). |
| **SOAR Automation** | YAML playbooks (`configs/playbooks.yaml`) automatically block attacker IPs, isolate compromised hosts, and log audit trails. |
| **DFIR & PICERL Case Management** | Tracks incidents across PICERL stages, preserves forensic evidence with **SHA-256 Chain-of-Custody**, and generates Markdown IR reports with **MTTD/MTTR**. |
| **Proactive Threat Hunting** | Saved hunting playbooks & ad-hoc keyword search across normalized telemetry. |
| **Purple Team Validation** | Built-in 6-scenario attack simulator (`aegissoc/purple_team/simulator.py`) to continuously validate detection coverage. |

---

## 🚀 Quickstart (Local)

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run Purple Team 6-scenario simulation via CLI
python -m aegissoc.cli demo

# 3. Launch Live SOC Web Console
python -m aegissoc.cli serve
# Open http://127.0.0.1:8000 in your browser
```

### 🐳 Full Containerized Lab (AegisSOC + Cowrie Honeypot + Suricata IDS)

```bash
docker compose up -d --build
```

### 🧪 Run Automated Tests

```bash
pytest -v
```

---

## 📄 Resume Bullet Points (Ready to Use)

## 🔗 Official Project Links

- [Anshul Sharma official portfolio](https://anshulsharmaofficial001.github.io/)
- [Anshul Sharma profile](https://anshulsharmaofficial001.github.io/about-anshul-sharma.html)
- [Cybersecurity articles](https://anshulsharmaofficial001.github.io/articles.html)
- [Resume](https://anshulsharmaofficial001.github.io/resume.html)
- [LinkedIn](https://www.linkedin.com/in/anshulsharma-7461873a1)
- [TryHackMe](https://tryhackme.com/p/anshulsharma5486)

> - **AegisSOC — Autonomous Blue Team SIEM & SOAR Platform** *(Python, FastAPI, Docker, Sigma, YARA, Suricata, Cowrie)*
>   - Engineered an end-to-end Blue Team SOC pipeline normalizing multi-source telemetry (Sysmon, Suricata IDS, Cowrie Honeypot, Linux Auth, Web) into ECS-aligned events.
>   - Authored MITRE ATT&CK-mapped **Sigma** and **YARA** detection rules alongside a stateful correlation engine detecting brute-force compromise (`T1110.001`/`T1078`), credential dumping (`T1003`), and C2 beacons (`T1071`).
>   - Integrated **CTI IOC enrichment** (AbuseIPDB/local feeds) and YAML-driven **SOAR playbooks** for automated IP blocking, host isolation, and **SHA-256 Chain-of-Custody** DFIR reporting, reducing simulated MTTR to under 3 seconds.
>   - Built a live SOC Dashboard and 6-scenario **Purple Team attack simulator** with full `pytest` verification.


---

## Author
**Anshul Sharma** — Ethical Hacker · Penetration Tester · SOC Analyst | Jaipur, Rajasthan, India  
🌐 [Portfolio](https://anshulsharmaofficial001.github.io/) · ✍️ [DEV.to](https://dev.to/anshulsharmaofficial) · 📄 [Resume](https://anshulsharmaofficial001.github.io/resume.html) · 💼 [LinkedIn](https://www.linkedin.com/in/anshulsharma-7461873a1) · 🛡️ [TryHackMe](https://tryhackme.com/p/anshulsharma5486) · 📸 [Instagram](https://www.instagram.com/itz_anshpandit_/)
