# NEXUS-X — V6 Rebuild

## Major rebuild

- Audited the complete Python source tree before modification.
- Added a dedicated external-tool orchestration layer.
- Added native Windows + WSL tool resolution.
- Added structured external-tool status and version reporting.
- Added a Windows external-tool installer and verification script.

## Forensics

- `ANALYZE (INTERNAL)` is now explicitly portable/internal only.
- `DEEP EXTERNAL ANALYSIS` now runs the external forensic pipeline instead of only adding three commands to the same analysis.
- External results are separated into per-tool output and correlation findings.
- ExifTool, FFprobe, FFmpeg, Steghide, Binwalk, Foremost, Zsteg, file and strings are supported.
- Binwalk is signature-only by default.
- Foremost carving uses an isolated temporary directory.
- Missing tools are reported as `NOT_INSTALLED` rather than `null`.

## Cross-module integration

- Metadata operations prefer ExifTool when available and retain the universal fallback for arbitrary file types.
- Image deep analysis can use Zsteg/Steghide.
- Audio/video analysis uses FFprobe/FFmpeg.
- Stego Detection now has a dedicated Deep External Stego Scan.
- Case activity records internal vs deep analysis separately.

## Previously requested fixes retained

- Original-vs-processed Metadata Verify.
- Universal metadata injection for arbitrary file types.
- Wordlist field sizing.
- Permission-aware navigation with hidden unauthorized section names.
- Password visibility eye controls.
- Useful NEXUS-X stego detection and safe clean-copy workflow.
- Administrator-only Users & Audit.
- Role management and password management.
- Network sender/receiver/analyzer workflow based on the supplied analyzer.
