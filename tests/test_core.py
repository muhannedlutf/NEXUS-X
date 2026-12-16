from pathlib import Path
import tempfile,wave,struct,math,threading,socket,time,json
from PIL import Image
from cyberhide import core

def make_wav(path,seconds=2,rate=22050):
    with wave.open(str(path),'wb') as w:
        w.setnchannels(1);w.setsampwidth(2);w.setframerate(rate)
        frames=bytearray()
        for i in range(rate*seconds): frames+=struct.pack('<h',int(10000*math.sin(2*math.pi*440*i/rate)))
        w.writeframes(frames)

def make_video(path,frames=12,w=96,h=72):
    import cv2,numpy as np
    out=cv2.VideoWriter(str(path),cv2.VideoWriter_fourcc(*'FFV1'),10,(w,h))
    assert out.isOpened()
    for i in range(frames):
        frame=np.full((h,w,3),100+i,dtype=np.uint8); out.write(frame)
    out.release()

def test_all():
  with tempfile.TemporaryDirectory() as td:
    t=Path(td); secret=b'NEXUS-X integration secret 123'
    # text
    c=t/'cover.txt';c.write_text('A'*10000);s=t/'stego.txt';core.text_hide(c,'hello secure text','key',s);assert core.text_extract(s,'key')=='hello secure text'
    # image
    im=t/'im.png';Image.new('RGB',(256,256),(120,130,140)).save(im);si=t/'si.png';core.image_lsb_hide(im,secret,si,'k');assert core.image_lsb_extract(si,'k')==secret
    # metadata
    mi=t/'mi.png';core.metadata_update(im,mi,'Comment','meta-ok'); assert any('meta-ok' in v for _,v,_ in core.read_all_metadata(mi)['rows'])
    # audio 4 methods
    wav=t/'a.wav';make_wav(wav)
    for name,hide,extract,key in [('lsb',core.audio_lsb_hide,core.audio_lsb_extract,''),('phase',core.audio_phase_hide,core.audio_phase_extract,''),('spread',core.audio_spread_hide,core.audio_spread_extract,'sp')]:
      o=t/f'{name}.wav';hide(wav,secret,o,key);assert extract(o,key)==secret
    am=t/'am.wav';core.audio_metadata_hide(wav,'Comment','audio-meta',am);assert ('Comment','audio-meta') in core.audio_metadata_extract(am)
    # video 3 methods
    vid=t/'v.avi';make_video(vid);vo=t/'vl.avi';core.video_lsb_hide(vid,secret,vo,'vk');assert core.video_lsb_extract(vo,'vk')==secret
    vs=t/'vs.avi';core.video_spectrum_hide(vid,secret,vs,'sk');assert core.video_spectrum_extract(vs,'sk')==secret
    bundle=t/'container.chx';core.video_container_hide(vid,t/'payload.bin',bundle) if False else None
    payload=t/'payload.bin';payload.write_bytes(secret);core.video_container_hide(vid,payload,bundle);out=t/'recovered.bin';core.video_container_extract(bundle,out);assert out.read_bytes()==secret
    # network local loopback
    port=0; ready=threading.Event(); got={}
    def server():
      nonlocal port
      s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('127.0.0.1',0));port=s.getsockname()[1];ready.set();s.settimeout(5);parts={};total=None
      while total is None or len(parts)<total:
        p,_=s.recvfrom(65535);no,total=struct.unpack('>II',p[:8]);parts[no]=p[8:]
      got['d']=core.network_decode(b''.join(parts[i] for i in range(total)),'nk');s.close()
    th=threading.Thread(target=server);th.start();ready.wait();core.network_send_udp('127.0.0.1',port,secret,'nk');th.join(5);assert got['d']==secret
    # forensics + hashes
    f=core.forensic_analyze(im);assert f['hashes']['sha256']==core.sha_file(im,'sha256');assert f['metadata']['identified_type']=='PNG image'
    # malware defensive
    pe=t/'x.exe';pe.write_bytes(b'MZ'+b'X'*100+b'UPX0'+b'PyInstaller');m=core.static_malware_analysis(pe);assert m['MZ'] and m['UPX0'] and m['PyInstaller']
    # cases/report
    cm=core.CaseManager(t/'case-store');cid=cm.create('Integration');cm.add_evidence(cid,im,'cover');cm.add_operation(cid,'image-lsb','PASS','roundtrip');cm.add_finding(cid,'Test finding');rp=t/'report.txt';core.generate_report(cm.get(cid),rp);txt=rp.read_text();assert cid in txt and 'sha256' not in txt.lower() or 'SHA256' in txt
  print('ALL_CORE_INTEGRATION_TESTS: PASS')

if __name__=='__main__': test_all()
