"""Receiver implementation for Secure Network File Transfer Lab V2."""
import hashlib, os, socket, sys
from pathlib import Path
from .protocol import parse_packet, aad_for
from .crypto_utils import decrypt_chunk
from .config import DEFAULT_PORT, SOCKET_TIMEOUT


def receive_file(bind_host: str, port: int, password: str, output_dir: str,
                 timeout: float = SOCKET_TIMEOUT, log=None):
    if not password:
        raise ValueError("Password is required")
    outdir = Path(output_dir); outdir.mkdir(parents=True, exist_ok=True)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # Bind is essential: without it the OS assigns an ephemeral port and
    # the receiver never listens on the configured UDP port.
    sock.bind((bind_host or "0.0.0.0", int(port)))
    sock.settimeout(timeout)
    sessions = {}
    try:
        while True:
            raw, addr = sock.recvfrom(65535)
            try:
                p = parse_packet(raw)
            except Exception as exc:
                if log: log(f"[DROP] Invalid packet from {addr}: {exc}")
                continue
            st = sessions.setdefault(p.session_id, {
                "addr": addr, "total": p.total, "size": p.file_size,
                "name": p.filename, "hash": p.file_hash, "parts": {},
                "session_id": p.session_id
            })
            if st["addr"][0] != addr[0] or st["addr"][1] != addr[1]:
                if log: log(f"[DROP] Session source mismatch: {addr}")
                continue
            if (st["total"], st["size"], st["name"], st["hash"]) != (p.total, p.file_size, p.filename, p.file_hash):
                if log: log("[DROP] Session metadata mismatch")
                continue
            try:
                plain = decrypt_chunk(password, p.salt, p.nonce, p.tag, p.chunk, aad_for(p))
            except Exception as exc:
                if log: log(f"[DROP] Authentication failed for seq {p.sequence}: {exc}")
                continue
            st["parts"][p.sequence] = plain
            if log: log(f"Packet {p.sequence+1}/{p.total} | {len(raw)} bytes | {addr[0]}:{addr[1]}")
            if len(st["parts"]) == st["total"]:
                data = b"".join(st["parts"][i] for i in range(st["total"]))
                if len(data) != st["size"] or hashlib.sha256(data).digest() != st["hash"]:
                    raise ValueError("Integrity check failed")
                safe = os.path.basename(st["name"]) or "recovered.bin"
                path = outdir / safe
                path.write_bytes(data)
                if log: log(f"[OK] Reassembled {len(data)} bytes -> {path}")
                return str(path), len(st["parts"]), st["total"], st["session_id"]
    finally:
        sock.close()


if __name__ == "__main__":
    bind = sys.argv[1] if len(sys.argv) > 1 else "0.0.0.0"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else DEFAULT_PORT
    password = sys.argv[3] if len(sys.argv) > 3 else input("Password: ")
    out = sys.argv[4] if len(sys.argv) > 4 else "received"
    print(receive_file(bind, port, password, out, timeout=30)[0])
