<div align="center">

# 🚨 Sentinel SIEM / IDS

**Python Log Correlator & TypeScript Intrusion Detection Workbench with MITRE ATT&CK Rules & UFW Auto-Mitigation**

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-5.x-3178C6?style=for-the-badge&logo=typescript&logoColor=white)
![React](https://img.shields.io/badge/React-19-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)
![Linux](https://img.shields.io/badge/Linux_SIEM-auth.log_|_nginx-FCC624?style=for-the-badge&logo=linux&logoColor=black)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)

</div>

---

## 🎯 Overview
Sentinel IDS combines a **Python `auth.log` + Nginx log correlator (`engine/sentinel_siem.py`)** tagged with **MITRE ATT&CK** tactics (`T1110.003`, `T1110.001`, `T1078`, `T1190`) and a **TypeScript + React** SIEM triage dashboard with instant `ufw deny` rule export.

### ✨ Detections Covered
- **Password Spraying & SSH Brute-Force (`T1110`)**: Correlates multi-user failed SSH attempts per IP.
- **Post-Failure Root Compromise (`T1078`)**: Critical alert when root login succeeds immediately after prior failures.
- **Web Traversal & SQLi Probes (`T1190`)**: Detects `../etc/passwd`, `UNION SELECT`, `wp-login.php`, and JNDI probes.

---

## 💻 Quick Start

### Python Log Correlator CLI
```bash
python3 -m engine.sentinel_siem
python3 -m engine.sentinel_siem /var/log/auth.log --ufw-script
python3 -m unittest discover -s tests -v
```

### TypeScript SOC Dashboard
```bash
git clone https://github.com/ChampOP008/sentinel-siem-ids.git
cd sentinel-siem-ids
npm install
npm run dev
```

---

## 👤 Author
**Abhay Dinesh Naik** — [github.com/ChampOP008](https://github.com/ChampOP008) · `nabhay858@gmail.com`
