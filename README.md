# NEXUS-X — Python Native Cybersecurity Laboratory

NEXUS-X is a Python desktop application built with PySide6 that brings together educational information-hiding, file-analysis, digital-forensics, network-transfer, and security-lab workflows in one interface.

This repository contains the **NEXUS-X V9 Python Native project package**. The included academic report is available in [`docs/NEXUS-X_Information_Hiding_Report.pdf`](docs/NEXUS-X_Information_Hiding_Report.pdf).

> **Scope and safety:** NEXUS-X is intended for education, authorized testing, and defensive analysis. Use it only with files, systems, and networks you own or are explicitly authorized to assess. The malware-analysis workflow is static; do not execute suspicious files outside a properly isolated environment.

## Main capabilities

- **Information hiding / steganography:** text, image, audio, and video workflows, including payload extraction and detection.
- **Metadata intelligence:** inspect, inject, and verify metadata while preserving the original input file.
- **Digital forensics:** file identification, hashing, entropy, strings, metadata inspection, and deeper analysis through supported external utilities.
- **Network lab:** sender, receiver, packet protocol, and traffic-analysis components for controlled file-transfer experiments.
- **Static malware-analysis lab:** basic static inspection and indicators; suspicious files are not intentionally executed by this module.
- **Password lab and wordlist generator:** educational password-related exercises.
- **Cases, reports, hashing, and integrity:** organize analysis work and record results.
- **User management:** Administrator and Analyst roles with module permissions and approval-based account registration.

## Technology stack

- Python
- PySide6
- Pillow, NumPy, OpenCV
- PyCryptodome
- Scapy
- Optional external utilities for deeper forensic inspection: ExifTool, FFmpeg/FFprobe, Steghide, Binwalk, Foremost, Zsteg, `file`, and `strings`.

## Repository layout

```text
NEXUS-X/
├── main.py                     # Desktop application entry point
├── auth.py                     # Authentication and role management
├── cyberhide/                  # Core information-hiding and analysis logic
├── network_lab/                # Controlled network-transfer lab
├── tests/                      # Automated tests
├── scripts/                    # Project and external-tool checks
├── docs/
│   ├── NEXUS-X_Information_Hiding_Report.pdf
│   └── archive/                # Historical design notes and changelogs
├── requirements.txt
├── requirements-kali.txt
├── install_windows.bat
├── run_windows.bat
├── install_kali.sh
├── run_kali.sh
├── TOOLS_SETUP.md
└── README.md
```

## Requirements

- Python 3.11 or newer is recommended.
- Windows 10/11 or a compatible Linux/Kali environment.
- Some deep-forensics features require optional external utilities. The application can report when an external utility is unavailable; see [`TOOLS_SETUP.md`](TOOLS_SETUP.md).

## Installation and running

### Windows

1. Install Python 3.11+ and ensure the Python launcher (`py`) is available.
2. Extract or clone this repository.
3. Run `install_windows.bat`. It creates `.venv`, installs Python dependencies, and starts the external-tool setup. Administrator permission and a Windows restart may be required for WSL setup.
4. Start the application with `run_windows.bat`.

### Kali Linux

From the project directory, run:

```bash
chmod +x install_kali.sh run_kali.sh
./install_kali.sh
./run_kali.sh
```

The Kali installer installs the Python requirements listed for that environment. Review `TOOLS_SETUP.md` for optional forensic utilities and their setup.

### Manual Python setup

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/Kali: source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python main.py
```

## Default demonstration accounts

The current project initializes these two local demonstration accounts on the first launch, when its user database does not already exist:

| Username | Password | Role |
|---|---|---|
| `admin` | `admin123` | Administrator |
| `analyst` | `analyst123` | Analyst |

These credentials are intentionally documented because they are part of the supplied demonstration build. **They are public and must be treated as demonstration-only credentials.** Anyone who downloads the repository can see them. Do not reuse them for a real deployment, expose a running instance to an untrusted network, or store sensitive case data under an account protected only by these defaults. Change the passwords before any real use. The application stores password hashes (PBKDF2-HMAC-SHA256 with per-password salts), not the plaintext passwords, in its local user database.

## Verification

Run the project verification script:

```bash
python scripts/verify_project.py
```

Check optional external utilities with:

```bash
python scripts/check_external_tools.py
```

The verification script checks Python compilation and selected core round-trip functions. It does **not** prove that every GUI workflow or optional external-tool integration works on every operating system.

## Tests

Install the project dependencies first, then run:

```bash
python -m pip install pytest
python -m pytest -q
```

Some network integration tests require PyCryptodome and the dependencies in `requirements.txt` to be installed in the active environment.

## Documentation

- [Academic information-hiding report](docs/NEXUS-X_Information_Hiding_Report.pdf)
- [External tool setup and usage](TOOLS_SETUP.md)
- [Test plan](TEST_PLAN.md)
- [Historical architecture notes and changelogs](docs/archive/)

## License

No open-source license is currently included. Unless the project owner adds a license, the source code is publicly viewable on GitHub but is **not automatically licensed for reuse, modification, or redistribution**.
