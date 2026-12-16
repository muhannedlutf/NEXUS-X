# NEXUS-X — External Forensic Toolchain

NEXUS-X uses a mixed Windows/WSL forensic toolchain so the GUI can execute real external analysis instead of only reporting whether a command exists.

## Native Windows tools

- ExifTool — deep metadata inspection and metadata injection.
- FFmpeg — multimedia validation and media processing.
- FFprobe — audio/video stream, codec, container and format inspection.
- Steghide — steganography carrier inspection and optional image hiding/extraction backend.

## WSL tools

- Binwalk — signature scanning of embedded files/data. NEXUS-X runs signature scanning by default; extraction is not automatic.
- Foremost — isolated file carving to a temporary directory.
- Zsteg — PNG/BMP steganography and LSB analysis.
- `file` — file-type identification.
- `strings` — printable string extraction.

## Installation

On Windows 11, run **`install_windows.bat`** as Administrator. It installs Python dependencies, the native tools, Debian for WSL when needed, and the Linux forensic packages.

If Windows asks for a reboot while enabling WSL, reboot and run the installer again.

## Verification

Run:

```text
python scripts\check_external_tools.py
```

The expected final status is `installed=true` for all nine tools. On Windows, Binwalk/Foremost/Zsteg/file/strings normally appear with `backend: "wsl"`; ExifTool/FFmpeg/FFprobe/Steghide appear with `backend: "native"`.

## How the GUI uses the tools

- **Metadata**: ExifTool is preferred for native metadata operations. Unsupported file types use NEXUS-X Universal Metadata.
- **Image**: deep analysis can invoke ExifTool, Steghide and Zsteg where applicable.
- **Audio / Video**: deep analysis invokes FFprobe and FFmpeg for media validation and stream/container information.
- **Stego Detection**: internal signatures are combined with an optional Deep External Stego Scan.
- **Forensics**: `ANALYZE (INTERNAL)` executes no external binaries. `DEEP EXTERNAL ANALYSIS` executes the complete available external pipeline and correlates findings.
- **Malware Lab**: remains static and non-executing; external file/string validation can be used through the forensic pipeline.

## Important evidence-handling rule

Binwalk is used in non-destructive signature mode. Foremost writes carved output into an isolated temporary directory. NEXUS-X does not automatically overwrite the evidence file.
