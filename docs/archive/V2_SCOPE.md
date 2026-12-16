# V2 implementation scope and verification

This build replaces the incomplete claims in the earlier Windows package with a cross-platform core.

Implemented and integration-tested:
- Metadata read/injection with portable fallbacks and ExifTool backend when installed.
- Text LSB + keyed XOR hide/extract.
- Image LSB hide/extract; real Steghide backend when the external executable exists.
- Audio LSB, Phase Coding teaching implementation, Spread Spectrum keyed, WAV metadata; hide/extract/read paths.
- Video FFV1 LSB, container bundle, deterministic spread/redundancy; recovery paths.
- Network UDP local/LAN lab with keyed application-frame encoding and reassembly.
- Forensics: file identification, metadata, hashes, entropy, strings; optional external analysis.
- Defensive malware static analysis. No samples are executed and no malware-generation/evasion payload is provided.
- Case management with evidence hashes, operations, findings and reports.

Verification command:
`python -m tests.test_core`

Result in the build environment: `ALL_CORE_INTEGRATION_TESTS: PASS`.

GUI dependency could not be installed in the isolated build environment because external package download was unavailable. `main.py` was syntax-compiled successfully; the Windows/Kali installers create the required virtual environment and install PySide6 on the target machine.
