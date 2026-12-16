# NEXUS-X — Major Upgrade Build

## UI / Architecture
- Secure login gate with local PBKDF2-SHA256 password hashes and role-based users.
- Administrator and Analyst roles.
- Users & Audit page for administrator user creation.

## Media Steganography
Image, Audio and Video now intentionally use **one teaching technique: LSB**.
- Payload is keyed before embedding.
- Capacity is naturally constrained by carrier size.
- Image: PNG/BMP recommended.
- Audio: PCM WAV recommended.
- Video: lossless FFV1 output is used so embedded bits survive encoding.

## Password Lab
Offline dictionary testing for hashes the user owns/has authorization to assess.
Includes progress, speed, stop, and result reporting.

## Wordlist
Targeted wordlist generation with names, aliases, company/keywords, years, common suffixes and optional leetspeak.

## Malware Lab
Advanced defensive static analysis only. It reports hashes, entropy, PE structure indicators, packer indicators, suspicious execution/network strings, and a heuristic risk score. Samples are never executed.

## Network
The previously integrated secure UDP Sender/Receiver/Analyzer remains in place. Sender has STOP SENDING and CLEAR; Receiver has CLEAR without stopping the listener.

## Validation
- Core integration tests: PASS.
- Python compilation: PASS.
- GUI runtime still requires the listed third-party dependencies on the target Windows/Kali machine.
