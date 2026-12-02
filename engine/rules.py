"""SIGMA-inspired detection rule definitions and MITRE ATT&CK mappings."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    title: str
    mitre_id: str
    severity: str
    description: str


MITRE_TACTICS: Dict[str, DetectionRule] = {
    "T1110.003": DetectionRule(
        rule_id="SIEM-SSH-SPRAY",
        title="Password Spraying / Credential Stuffing",
        mitre_id="T1110.003",
        severity="high",
        description="Multiple failed SSH logins across >= 3 distinct usernames from a single IP.",
    ),
    "T1110.001": DetectionRule(
        rule_id="SIEM-SSH-BRUTE",
        title="SSH Brute-Force Burst",
        mitre_id="T1110.001",
        severity="high",
        description="Repeated failed password attempts targeting a narrow set of accounts.",
    ),
    "T1078": DetectionRule(
        rule_id="SIEM-ROOT-COMPROMISE",
        title="Root Login After Prior Failure",
        mitre_id="T1078",
        severity="critical",
        description="Successful privileged root authentication preceded by failed SSH attempts.",
    ),
    "T1190": DetectionRule(
        rule_id="SIEM-WEB-EXPLOIT",
        title="Web Path Traversal / SQLi Probe",
        mitre_id="T1190",
        severity="high",
        description="Nginx access log indicates directory traversal, SQL injection, or brute-force path.",
    ),
}

IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
SSH_USER_RE = re.compile(r"for (?:invalid user )?([a-zA-Z0-9_-]+) from")
WEB_PROBE_RE = re.compile(r"(\.\./|union\s+select|wp-login\.php|etc/passwd|\$\{jndi:)", re.IGNORECASE)
FAILED_PW_RE = re.compile(r"failed password", re.IGNORECASE)
ACCEPTED_ROOT_RE = re.compile(r"accepted password for root", re.IGNORECASE)
