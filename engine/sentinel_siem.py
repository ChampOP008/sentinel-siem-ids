#!/usr/bin/env python3
"""Sentinel IDS CLI — Linux auth.log & Nginx Intrusion Detection Correlator."""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Set

from .rules import (
    ACCEPTED_ROOT_RE,
    FAILED_PW_RE,
    IPV4_RE,
    MITRE_TACTICS,
    SSH_USER_RE,
    WEB_PROBE_RE,
)

SAMPLE_AUTH_LOGS = """Dec 02 02:11:04 prod-bastion sshd[4102]: Failed password for invalid user admin from 185.220.101.4 port 44120 ssh2
Dec 02 02:11:07 prod-bastion sshd[4105]: Failed password for invalid user ubuntu from 185.220.101.4 port 44122 ssh2
Dec 02 02:11:11 prod-bastion sshd[4109]: Failed password for root from 185.220.101.4 port 44128 ssh2
Dec 02 02:11:14 prod-bastion sshd[4114]: Failed password for root from 185.220.101.4 port 44131 ssh2
Dec 02 02:11:18 prod-bastion sshd[4118]: Failed password for postgres from 185.220.101.4 port 44135 ssh2
Dec 02 02:12:02 prod-web nginx: 45.142.120.9 "GET /../../etc/passwd HTTP/1.1" 404
Dec 02 02:12:09 prod-web nginx: 45.142.120.9 "GET /products?id=1%20UNION%20SELECT%20null,password HTTP/1.1" 403
Dec 02 02:12:15 prod-web nginx: 45.142.120.9 "POST /wp-login.php HTTP/1.1" 404
Dec 02 02:14:40 prod-bastion sshd[4201]: Failed password for root from 91.240.118.172 port 51002 ssh2
Dec 02 02:14:45 prod-bastion sshd[4204]: Accepted password for root from 91.240.118.172 port 51009 ssh2
Dec 02 02:15:10 prod-bastion sshd[4210]: Accepted publickey for abhay from 103.21.54.12 port 58210 ssh2"""


@dataclass
class _IpTelemetry:
    ip: str
    failed_logins: int = 0
    web_probes: int = 0
    accepted_root: bool = False
    users: Set[str] = field(default_factory=set)


@dataclass(frozen=True)
class SiemAlert:
    severity: str
    mitre_id: str
    ip: str
    type: str
    detail: str


@dataclass(frozen=True)
class SiemReport:
    total_lines: int
    unique_ips: int
    alerts: List[SiemAlert]
    flagged_ips: List[str]
    block_commands: List[str]


def _extract_valid_ipv4(line: str) -> str | None:
    match = IPV4_RE.search(line)
    if not match:
        return None
    candidate = match.group(1)
    try:
        ipaddress.IPv4Address(candidate)
        return candidate
    except ValueError:
        return None


def analyze_auth_logs(raw_logs: str, threshold: int = 4) -> SiemReport:
    """Correlate SSH auth.log & Nginx HTTP access lines into SIEM alerts."""
    lines = [line for line in raw_logs.splitlines() if line.strip()]
    ip_stats: Dict[str, _IpTelemetry] = {}
    alerts: List[SiemAlert] = []

    for line in lines:
        ip = _extract_valid_ipv4(line)
        if not ip:
            continue

        stat = ip_stats.setdefault(ip, _IpTelemetry(ip=ip))
        user_match = SSH_USER_RE.search(line)
        if user_match:
            stat.users.add(user_match.group(1))
        if FAILED_PW_RE.search(line):
            stat.failed_logins += 1
        if ACCEPTED_ROOT_RE.search(line):
            stat.accepted_root = True
        if WEB_PROBE_RE.search(line):
            stat.web_probes += 1

    for stat in ip_stats.values():
        if stat.failed_logins >= threshold:
            rule = MITRE_TACTICS["T1110.003"] if len(stat.users) >= 3 else MITRE_TACTICS["T1110.001"]
            alerts.append(
                SiemAlert(
                    severity=rule.severity,
                    mitre_id=rule.mitre_id,
                    ip=stat.ip,
                    type=rule.title,
                    detail=(
                        f"{stat.failed_logins} failed login attempts targeting "
                        f"{len(stat.users)} account(s): {', '.join(sorted(stat.users))}"
                    ),
                )
            )
        if stat.accepted_root and stat.failed_logins > 0:
            rule = MITRE_TACTICS["T1078"]
            alerts.append(
                SiemAlert(
                    severity=rule.severity,
                    mitre_id=rule.mitre_id,
                    ip=stat.ip,
                    type=rule.title,
                    detail=f"Root SSH session accepted immediately after {stat.failed_logins} failed attempt(s).",
                )
            )
        if stat.web_probes > 0:
            rule = MITRE_TACTICS["T1190"]
            alerts.append(
                SiemAlert(
                    severity=rule.severity,
                    mitre_id=rule.mitre_id,
                    ip=stat.ip,
                    type=rule.title,
                    detail=f"{stat.web_probes} suspicious web probe(s) (etc/passwd, UNION SELECT, wp-login).",
                )
            )

    flagged_ips = sorted({alert.ip for alert in alerts})
    return SiemReport(
        total_lines=len(lines),
        unique_ips=len(ip_stats),
        alerts=alerts,
        flagged_ips=flagged_ips,
        block_commands=[f"sudo ufw deny from {ip} to any" for ip in flagged_ips],
    )


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sentinel IDS — Log Correlator & SIEM CLI")
    parser.add_argument("logfile", nargs="?", type=Path, help="Optional auth.log/nginx log path")
    parser.add_argument("--threshold", type=int, default=4, help="Failed login burst threshold")
    parser.add_argument("--ufw-script", action="store_true", help="Print UFW block commands only")
    parser.add_argument("--json", action="store_true", help="Emit JSON SIEM report")
    args = parser.parse_args(argv)

    raw_logs = args.logfile.read_text(encoding="utf-8") if args.logfile else SAMPLE_AUTH_LOGS
    report = analyze_auth_logs(raw_logs, threshold=args.threshold)

    if args.ufw_script:
        print("\n".join(report.block_commands))
        return 0

    if args.json:
        print(json.dumps(asdict(report), indent=2))
        return 0

    print(f"Analyzed {report.total_lines} lines across {report.unique_ips} unique IPs -> {len(report.alerts)} alerts")
    for alert in report.alerts:
        print(f"  [{alert.severity.upper():<8} | {alert.mitre_id}] {alert.ip} — {alert.type}")
        print(f"    {alert.detail}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
