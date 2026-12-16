import hashlib, socket, threading, time, tempfile
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).parents[1]))
from network_lab.protocol import Packet, build_packet, parse_packet, aad_for
from network_lab.crypto_utils import encrypt_chunk, decrypt_chunk

def test_packet_crypto_roundtrip():
    data=b'NEXUS-X NETWORK INTEGRATION TEST'*20
    digest=hashlib.sha256(data).digest();sid=12345;plain=data[:400]
    t=Packet(0,sid,0,1,len(data),'sample.bin',plain,digest,b'',b'',b'')
    salt,nonce,tag,cipher=encrypt_chunk('test-key',plain,aad_for(t))
    raw=build_packet(Packet(0,sid,0,1,len(data),'sample.bin',cipher,digest,salt,nonce,tag))
    p=parse_packet(raw); assert decrypt_chunk('test-key',p.salt,p.nonce,p.tag,p.chunk,aad_for(p))==plain

def test_analyzer_source_present():
    p=Path(__file__).parents[1]/'network_lab'/'analyzer_v2_1-1.py'; assert p.exists(); assert 'sniff(' in p.read_text()

if __name__=='__main__':
    test_packet_crypto_roundtrip();test_analyzer_source_present();print('NETWORK_INTEGRATION_TESTS: PASS')
