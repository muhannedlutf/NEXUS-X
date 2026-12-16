import struct
from dataclasses import dataclass
from .config import MAGIC, VERSION

# magic 4 | version 1 | flags 1 | session 8 | seq 4 | total 4 |
# file_size 8 | chunk_len 2 | filename_len 2 | file_hash 32 |
# salt 16 | nonce 12 | tag 16
HEADER_FMT = "!4sBBQIIQHH32s16s12s16s"
HEADER_SIZE = struct.calcsize(HEADER_FMT)

@dataclass
class Packet:
    flags: int
    session_id: int
    sequence: int
    total: int
    file_size: int
    filename: str
    chunk: bytes
    file_hash: bytes
    salt: bytes
    nonce: bytes
    tag: bytes

def aad_for(p: Packet) -> bytes:
    name = p.filename.encode("utf-8")
    return struct.pack("!QIIQH32sH", p.session_id, p.sequence, p.total,
                       p.file_size, len(p.chunk), p.file_hash, len(name)) + name

def build_packet(p: Packet) -> bytes:
    name = p.filename.encode("utf-8")
    if len(name) > 255:
        raise ValueError("Filename is too long")
    if p.total <= 0 or not 0 <= p.sequence < p.total:
        raise ValueError("Invalid sequence metadata")
    header = struct.pack(
        HEADER_FMT, MAGIC, VERSION, p.flags, p.session_id, p.sequence,
        p.total, p.file_size, len(p.chunk), len(name), p.file_hash,
        p.salt, p.nonce, p.tag
    )
    return header + name + p.chunk

def parse_packet(raw: bytes) -> Packet:
    if len(raw) < HEADER_SIZE:
        raise ValueError("Packet is too small")
    fields = struct.unpack(HEADER_FMT, raw[:HEADER_SIZE])
    magic, version, flags, sid, seq, total, fsize, clen, nlen, fhash, salt, nonce, tag = fields
    if magic != MAGIC:
        raise ValueError("Unknown protocol")
    if version != VERSION:
        raise ValueError("Unsupported protocol version")
    if total <= 0 or seq >= total:
        raise ValueError("Invalid sequence")
    if len(raw) < HEADER_SIZE + nlen + clen:
        raise ValueError("Truncated packet")
    if len(raw) != HEADER_SIZE + nlen + clen:
        raise ValueError("Trailing bytes")
    name = raw[HEADER_SIZE:HEADER_SIZE+nlen].decode("utf-8")
    chunk = raw[HEADER_SIZE+nlen:]
    return Packet(flags, sid, seq, total, fsize, name, chunk, fhash, salt, nonce, tag)
