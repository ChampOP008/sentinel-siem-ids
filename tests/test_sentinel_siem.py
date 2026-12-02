"""Unit tests for Sentinel IDS Python log correlator and MITRE ATT&CK rules."""

import unittest

from engine.sentinel_siem import SAMPLE_AUTH_LOGS, analyze_auth_logs


class SentinelSiemTests(unittest.TestCase):
    def test_sample_logs_correlate_all_attack_classes(self) -> None:
        report = analyze_auth_logs(SAMPLE_AUTH_LOGS)
        self.assertEqual(report.total_lines, 11)
        self.assertEqual(report.unique_ips, 4)
        mitre_ids = {alert.mitre_id for alert in report.alerts}
        self.assertIn("T1110.003", mitre_ids)
        self.assertIn("T1078", mitre_ids)
        self.assertIn("T1190", mitre_ids)
        self.assertIn("91.240.118.172", report.flagged_ips)

    def test_benign_publickey_login_not_flagged(self) -> None:
        clean_log = (
            "Dec 02 02:15:10 prod-bastion sshd[4210]: "
            "Accepted publickey for abhay from 103.21.54.12 port 58210 ssh2"
        )
        report = analyze_auth_logs(clean_log)
        self.assertEqual(report.alerts, [])
        self.assertEqual(report.block_commands, [])


if __name__ == "__main__":
    unittest.main()
