# NEXUS-X — V6 Architecture Audit

## 1. Layers

### Presentation
`main.py` provides the PySide6 shell, permission-aware navigation, login/registration dialogs, tool pages, logs, progress and case recording.

### Authentication / authorization
`auth.py` stores salted PBKDF2 password records, account status, roles, permissions and administrator actions.

### Core security functions
`cyberhide/core.py` provides authenticated payload framing, LSB hiding/extraction, metadata, hashing, entropy, stego indicators, network helpers and case/report storage.

### External orchestration
`cyberhide/external_tools.py` is the V6 integration layer. It resolves native Windows executables first and uses WSL for Linux-first forensic tools. Every invocation returns structured status, stdout, stderr, return code and backend information.

### Network lab
`network_lab/` keeps the supplied `analyzer_v2_1-1.py` logic and the sender/receiver protocol modules.

### Malware lab
`malware_lab.py` performs static defensive inspection only and never executes the selected sample.

## 2. External-tool routing

| Tool | Preferred backend | Main integration |
|---|---|---|
| ExifTool | Windows native | Metadata + Deep Forensics |
| FFmpeg | Windows native | Audio/Video validation + Deep Forensics |
| FFprobe | Windows native | Audio/Video streams + Deep Forensics |
| Steghide | Windows native | Image stego + Deep Forensics |
| Binwalk | WSL | Deep Forensics |
| Foremost | WSL | Deep Forensics |
| Zsteg | WSL | Image stego detection |
| file | WSL | Deep Forensics |
| strings | WSL | Deep Forensics |

## 3. Forensics execution model

`forensic_analyze(path, deep=False)` is the internal path. It collects portable information and NEXUS-X indicators only.

`forensic_analyze(path, deep=True)` first performs the same baseline, then invokes the external pipeline and creates a separate `external_analysis` object containing tool-level results and correlated findings.

## 4. Safety boundaries

The external layer is deliberately conservative:

- Binwalk is signature-only by default.
- Foremost uses a temporary output directory.
- No selected evidence file is overwritten.
- Malware samples are not executed.
- Password-lab functionality is intended for owned/authorized files.
- Stego cleanup uses an authoritative original instead of attempting to reverse unknown LSB modifications.
