"""Sentinel IDS — Python Log-Based Intrusion Detection & MITRE ATT&CK Correlator."""

from __future__ import annotations

from .rules import MITRE_TACTICS, DetectionRule
from .sentinel_siem import SAMPLE_AUTH_LOGS, SiemAlert, SiemReport, analyze_auth_logs

__all__ = [
    "DetectionRule",
    "MITRE_TACTICS",
    "SAMPLE_AUTH_LOGS",
    "SiemAlert",
    "SiemReport",
    "analyze_auth_logs",
]
