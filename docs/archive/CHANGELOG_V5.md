# NEXUS-X — V5 Fixes

- Metadata Verify now requires ORIGINAL and PROCESSED files and compares semantic metadata fields, while separately reporting SHA-256/content changes, added/removed/changed metadata fields, size, and backend.
- Metadata injection now supports arbitrary file types through a NEXUS-X Universal Metadata trailer when a native format backend is unavailable. Existing native backends remain preferred.
- Wordlist input fields were enlarged and given consistent height/width so entered text and placeholders are not visually clipped.
- The hidden QTabWidget tab bar is disabled; navigation is controlled only by the permission-aware sidebar. Unauthorized module names therefore no longer remain visible to restricted roles.
- Login and Create Account password + confirm-password fields now have eye toggle buttons.
- Stego Detection now detects NEXUS-X LSB frames without the secret password, NEXUS-X universal metadata trailers, supported container indicators, and WAV metadata chunks. It also provides safe cleanup actions: strip the universal metadata trailer or create a clean copy from an authoritative original. LSB payload removal is not guessed/destructively rewritten because the original carrier bits are required for reliable restoration.
