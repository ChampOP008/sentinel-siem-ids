#!/usr/bin/env bash
set -euo pipefail

echo "[Sentinel IDS] Running MITRE rule unit tests..."
python3 -m unittest discover -s tests -v

echo "[Sentinel IDS] Correlating sample SSH & Nginx logs..."
python3 -m engine.sentinel_siem
