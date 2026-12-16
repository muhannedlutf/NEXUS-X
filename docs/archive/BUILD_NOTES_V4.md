# NEXUS-X — V4 Feature Upgrade

## Changes requested
- Wordlist Generator now mirrors the supplied `wordlist_generator.py` engine:
  - Targeted Profile / CUPP-style generation.
  - Brute-Force & Mask / Crunch-style generation.
  - Leetspeak substitutions.
  - Common years/suffixes.
  - Prefix/suffix and charset controls.
  - Preview, TXT export, and direct handoff to Password Lab.
- Password Cracker no longer asks for a hash. It starts by selecting a target file and then a wordlist.
  - Supported: password-protected ZIP and NEXUS-X authenticated LSB carriers (image/audio/video/text).
  - Progress, speed, stop, and result reporting included.
- Cases & Reports now have a case list + full detail view.
  - Evidence includes file metadata and all four hashes.
  - Activity records link tool/module operations and related files to the selected case.
  - Full report includes evidence, metadata, hashes, activity, operations, findings and exported report path.
- Sidebar widened to 330px and navigation buttons expanded so all labels are visible; all existing sections remain present.
- LSB carriers now use an authenticated payload envelope so the Password Lab can distinguish a correct key from an incorrect one.

## Validation
- `python -m compileall -q .` — PASS
- `PYTHONPATH=. python tests/test_core.py` — PASS
- `PYTHONPATH=. python tests/test_new_features.py` — PASS
- Encrypted ZIP file-password test — PASS
- ZIP integrity test — PASS

## Runtime note
The build environment used for static validation does not include GUI/network runtime dependencies such as PySide6, PyCryptodome and Scapy. Install the supplied requirements on Windows/Kali before launching the GUI.
