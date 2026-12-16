# NEXUS-X Test Plan

## Automated checks
- Python syntax compilation for GUI/core/network modules.
- Core integration tests for text/image/audio/video/metadata.
- Metadata regression: inject -> read all -> verify exact field/value.
- Network protocol/crypto tests where PyCryptodome is installed.

## Metadata workflow
1. Select a file.
2. **VIEW ALL METADATA** shows a structured inventory and backend used.
3. **INJECT METADATA** writes to a separate output file.
4. Select the output file and use **VERIFY METADATA**.
5. The tool automatically audits the complete metadata inventory; no field name or expected value is requested. It reports VERIFIED / NOT VERIFIED / NO METADATA and shows every checked field.

ExifTool is preferred for the widest format-specific metadata coverage. Without it, the portable fallback covers filesystem metadata, Pillow image metadata/EXIF/PNG text, WAV fields and NEXUS-X WAV metadata, and ZIP-container entries.
