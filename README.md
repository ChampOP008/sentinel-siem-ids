<div align="center">

# 🚨 Sentinel IDS SIEM

**Log-Based Intrusion Detection, IP Correlation & Automated UFW Blocklist Generator**

[![React](https://img.shields.io/badge/React-19-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)](https://react.dev/)
[![SIEM](https://img.shields.io/badge/Focus-Log_IDS_%2F_SIEM-F43F5E?style=for-the-badge)](#)
[![Netlify Ready](https://img.shields.io/badge/Netlify-Ready-00C7B7?style=for-the-badge&logo=netlify&logoColor=white)](https://www.netlify.com/)

</div>

---

## 🎯 Features
- **SSH & Nginx Log Correlation**: Upload `.log`/`.txt` server logs or analyze built-in incident captures to detect suspicious authentication patterns.
- **Automated Attack Detection**: Flags SSH brute-force bursts, password spraying, root access immediately after failed logins, and `UNION SELECT` / `etc/passwd` web probes.
- **Firewall Mitigation Export**: Generates one-click copyable `sudo ufw deny` rules and SIEM JSON reports.

## 💻 Run Locally
```bash
git clone https://github.com/ChampOP008/sentinel-siem-ids.git
cd sentinel-siem-ids
npm install
npm run dev
```

## 👤 Author
**Abhay Dinesh Naik** — [github.com/ChampOP008](https://github.com/ChampOP008) · `nabhay858@gmail.com`
