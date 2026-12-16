#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
command -v python3 >/dev/null || { echo 'Python 3 required'; exit 1; }
python3 -m venv .venv --system-site-packages 2>/dev/null || python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-kali.txt
mkdir -p data reports
echo 'NEXUS-X installed. Run ./run_kali.sh'
