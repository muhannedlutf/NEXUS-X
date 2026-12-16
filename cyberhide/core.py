from __future__ import annotations
import base64, hashlib, json, math, os, random, shutil, struct, subprocess, tempfile, wave, zipfile, platform, re
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter
from . import external_tools

MAGIC = b'CHX5'
VERSION = 1
KEY_MAGIC = b'CHKP1'
UNIVERSAL_META_MAGIC = b'CHMDX1'

def _secure_payload(data: bytes) -> bytes:
    """Authenticated application payload used by LSB password testing."""
    return KEY_MAGIC + hashlib.sha256(data).digest() + data

def _secure_unwrap(data: bytes) -> bytes:
    if not data.startswith(KEY_MAGIC) or len(data) < len(KEY_MAGIC) + 32:
        raise ValueError('Wrong password or unsupported/legacy payload')
    body = data[len(KEY_MAGIC):]
    digest, payload = body[:32], body[32:]
    if hashlib.sha256(payload).digest() != digest:
        raise ValueError('Wrong password or corrupted authenticated payload')
    return payload

# ---------- common ----------
def utc_now(): return datetime.now(timezone.utc).isoformat()

def sha_file(path, alg='sha256'):
    h = hashlib.new(alg)
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1024 * 1024), b''): h.update(b)
    return h.hexdigest()

def hashes(path): return {a: sha_file(path, a) for a in ('md5','sha1','sha256','sha512')}

def _pack(data: bytes) -> bytes:
    return MAGIC + bytes([VERSION]) + struct.pack('>Q', len(data)) + data

def _unpack(blob: bytes) -> bytes:
    i = blob.find(MAGIC)
    if i < 0 or i + 13 > len(blob): raise ValueError('CYBERHIDE payload not found')
    ver = blob[i+4]
    if ver != VERSION: raise ValueError(f'Unsupported payload version: {ver}')
    n = struct.unpack('>Q', blob[i+5:i+13])[0]
    end = i + 13 + n
    if end > len(blob): raise ValueError('Incomplete CYBERHIDE payload')
    return blob[i+13:end]

def xor_crypt(data, key):
    if not key: raise ValueError('Key is required')
    k = key.encode('utf-8') if isinstance(key, str) else bytes(key)
    return bytes(v ^ k[i % len(k)] for i, v in enumerate(data))

def _bits(data): return [(b >> (7-i)) & 1 for b in data for i in range(8)]

def _from_bits(bits):
    out=bytearray()
    for i in range(0,len(bits)-7,8):
        v=0
        for b in bits[i:i+8]: v=(v<<1)|int(b)
        out.append(v)
    return bytes(out)

def hide_lsb_bytes(carrier, payload, positions=None):
    blob=_pack(payload); bits=_bits(blob)
    pos=list(range(len(carrier))) if positions is None else list(positions)
    if len(bits)>len(pos): raise ValueError(f'Carrier capacity too small: need {len(bits)} bits, have {len(pos)}')
    out=bytearray(carrier)
    for bit,p in zip(bits,pos): out[p]=(out[p]&0xFE)|bit
    return bytes(out)

def extract_lsb_bytes(carrier, positions=None, max_bits=None):
    pos=list(range(len(carrier))) if positions is None else list(positions)
    if max_bits: pos=pos[:max_bits]
    bits=[]
    for p in pos:
        bits.append(carrier[p]&1)
        if len(bits)>=104 and len(bits)%8==0:
            raw=_from_bits(bits)
            if raw[:4]==MAGIC:
                n=struct.unpack('>Q',raw[5:13])[0] if len(raw)>=13 else 0
                if len(raw)>=13+n: return raw[13:13+n]
    raise ValueError('CYBERHIDE payload not found')

# ---------- text ----------
def text_hide(cover_path, secret_text, key, out_path):
    data=xor_crypt(_secure_payload(secret_text.encode('utf-8')), key)
    Path(out_path).write_bytes(hide_lsb_bytes(Path(cover_path).read_bytes(), data))

def text_extract(stego_path, key):
    return _secure_unwrap(xor_crypt(extract_lsb_bytes(Path(stego_path).read_bytes()), key)).decode('utf-8')

# ---------- image ----------
def image_lsb_hide(src, secret_bytes, dst, key=''):
    from PIL import Image
    im=Image.open(src).convert('RGB'); raw=bytearray(im.tobytes())
    payload=_secure_payload(secret_bytes); payload=xor_crypt(payload,key) if key else payload
    Image.frombytes('RGB',im.size,hide_lsb_bytes(raw,payload)).save(dst)

def image_lsb_extract(src, key=''):
    from PIL import Image
    p=extract_lsb_bytes(Image.open(src).convert('RGB').tobytes()); p=xor_crypt(p,key) if key else p
    return _secure_unwrap(p)

def image_steghide_hide(src, secret, dst, password=''):
    if not find_tool('steghide'): raise RuntimeError('Steghide is not installed. Use Image LSB or run the external-tools installer.')
    r=external_tools.run('steghide',['embed','-cf',str(src),'-ef',str(secret),'-sf',str(dst),'-f','-p',password],timeout=120)
    if not r.get('ok'): raise RuntimeError(r.get('stderr','').strip() or r.get('stdout','').strip() or 'steghide embed failed')

def image_steghide_extract(src,dst,password=''):
    if not find_tool('steghide'): raise RuntimeError('Steghide is not installed.')
    r=external_tools.run('steghide',['extract','-sf',str(src),'-xf',str(dst),'-p',password,'-f'],timeout=120)
    if not r.get('ok'): raise RuntimeError(r.get('stderr','').strip() or r.get('stdout','').strip() or 'steghide extract failed')

# ---------- audio ----------
def wav_read(path):
    with wave.open(str(path),'rb') as w: return w.getparams(), bytearray(w.readframes(w.getnframes()))

def wav_write(path,params,data):
    with wave.open(str(path),'wb') as w: w.setparams(params); w.writeframes(bytes(data))

def audio_lsb_hide(src,secret,dst,key=''):
    p,d=wav_read(src); payload=_secure_payload(secret); payload=xor_crypt(payload,key) if key else payload; wav_write(dst,p,hide_lsb_bytes(d,payload))

def audio_lsb_extract(src,key=''):
    p=extract_lsb_bytes(wav_read(src)[1]); p=xor_crypt(p,key) if key else p; return _secure_unwrap(p)

def audio_phase_hide(src,secret,dst,key=''):
    p,d=wav_read(src); payload=xor_crypt(secret,key) if key else secret; bits=_bits(_pack(payload)); width=p.sampwidth; block=64; samples=len(d)//width
    if len(bits)*block>samples: raise ValueError('Audio capacity too small')
    for j,b in enumerate(bits):
        for s in range(j*block,(j+1)*block):
            q=s*width; d[q]=(d[q]&0xFE)|b
    wav_write(dst,p,d)

def audio_phase_extract(src,key=''):
    p,d=wav_read(src); width=p.sampwidth; block=64; bits=[]; samples=len(d)//width
    for start in range(0,samples-block+1,block):
        bits.append(1 if sum(d[s*width]&1 for s in range(start,start+block))>=block/2 else 0)
        if len(bits)%8==0:
            raw=_from_bits(bits)
            if raw[:4]==MAGIC and len(raw)>=13:
                n=struct.unpack('>Q',raw[5:13])[0]
                if len(raw)>=13+n:
                    pld=raw[13:13+n]; return xor_crypt(pld,key) if key else pld
    raise ValueError('Phase payload not found')

def audio_spread_hide(src,secret,dst,key):
    p,d=wav_read(src); payload=xor_crypt(secret,key); bits=_bits(_pack(payload)); rng=random.Random(key); pos=list(range(len(d))); rng.shuffle(pos); rep=9
    if len(bits)*rep>len(pos): raise ValueError('Audio capacity too small')
    for j,b in enumerate(bits):
        for q in pos[j*rep:(j+1)*rep]: d[q]=(d[q]&0xFE)|b
    wav_write(dst,p,d)

def audio_spread_extract(src,key):
    _,d=wav_read(src); rng=random.Random(key); pos=list(range(len(d))); rng.shuffle(pos); rep=9; bits=[]
    for j in range(0,len(pos)-rep+1,rep):
        g=pos[j:j+rep]; bits.append(1 if sum(d[q]&1 for q in g)>=rep/2 else 0)
        if len(bits)%8==0:
            raw=_from_bits(bits)
            if raw[:4]==MAGIC and len(raw)>=13:
                n=struct.unpack('>Q',raw[5:13])[0]
                if len(raw)>=13+n: return xor_crypt(raw[13:13+n],key)
    raise ValueError('Spread-spectrum payload not found')

def audio_metadata_hide(src,field,value,dst):
    raw=bytearray(Path(src).read_bytes())
    if raw[:4] != b'RIFF' or raw[8:12] != b'WAVE': raise ValueError('WAV/RIFF file required')
    payload=(field+'='+value).encode('utf-8'); chunk=b'CHXM'+struct.pack('<I',len(payload))+payload
    if len(payload)%2: chunk+=b'\x00'
    raw.extend(chunk); struct.pack_into('<I',raw,4,len(raw)-8); Path(dst).write_bytes(raw)

def audio_metadata_extract(src):
    raw=Path(src).read_bytes(); out=[]; i=12
    while i+8<=len(raw):
        cid=raw[i:i+4]; n=struct.unpack('<I',raw[i+4:i+8])[0]; body=raw[i+8:i+8+n]
        if cid==b'CHXM':
            v=body.decode('utf-8','replace'); out.append(tuple(v.split('=',1)) if '=' in v else (v,''))
        i += 8+n+(n&1)
    return out

# ---------- video ----------
def _cv2():
    import cv2, numpy as np
    return cv2,np

def video_lsb_hide(src,secret,dst,key=''):
    cv2,np=_cv2(); cap=cv2.VideoCapture(str(src))
    if not cap.isOpened(): raise ValueError('Cannot open video')
    fps=cap.get(cv2.CAP_PROP_FPS) or 25; w=int(cap.get(cv2.CAP_PROP_FRAME_WIDTH)); h=int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT));
    fourcc=cv2.VideoWriter_fourcc(*'FFV1'); out=cv2.VideoWriter(str(dst),fourcc,fps,(w,h))
    if not out.isOpened(): cap.release(); raise ValueError('Cannot create FFV1 output')
    payload=_secure_payload(secret); payload=xor_crypt(payload,key) if key else payload; bits=_bits(_pack(payload)); idx=0
    while True:
        ok,frame=cap.read()
        if not ok: break
        flat=frame.reshape(-1); n=min(len(bits)-idx,len(flat))
        if n>0: flat[:n]=(flat[:n]&0xFE)|np.asarray(bits[idx:idx+n],dtype=np.uint8); idx+=n
        out.write(frame)
    cap.release(); out.release()
    if idx<len(bits): raise ValueError('Video capacity too small')

def video_lsb_extract(src,key=''):
    cv2,_=_cv2(); cap=cv2.VideoCapture(str(src)); bits=[]
    if not cap.isOpened(): raise ValueError('Cannot open video')
    while True:
        ok,frame=cap.read()
        if not ok: break
        bits.extend(int(v)&1 for v in frame.reshape(-1))
        if len(bits)>=104:
            raw=_from_bits(bits)
            if raw[:4]==MAGIC:
                n=struct.unpack('>Q',raw[5:13])[0]
                if len(raw)>=13+n: cap.release(); p=raw[13:13+n]; p=xor_crypt(p,key) if key else p; return _secure_unwrap(p)
    cap.release(); raise ValueError('Video payload not found')

def video_container_hide(src,secret,dst):
    # Educational container method: create a new MKV/ZIP-style bundle with original video + secret.
    with zipfile.ZipFile(dst,'w',zipfile.ZIP_DEFLATED) as z:
        z.write(src,'cover.video'); z.writestr('CYBERHIDE_SECRET.bin',Path(secret).read_bytes()); z.writestr('manifest.json',json.dumps({'method':'container','created':utc_now()}))

def video_container_extract(src,dst):
    with zipfile.ZipFile(src) as z:
        if 'CYBERHIDE_SECRET.bin' not in z.namelist(): raise ValueError('Container secret not found')
        Path(dst).write_bytes(z.read('CYBERHIDE_SECRET.bin'))

def video_spectrum_hide(src,secret,dst,key):
    # Deterministic spread/redundancy method: each payload bit is distributed
    # over pseudo-random frame-byte positions. FFV1 keeps the carrier lossless.
    cv2,np=_cv2(); cap=cv2.VideoCapture(str(src))
    if not cap.isOpened(): raise ValueError('Cannot open video')
    fps=cap.get(cv2.CAP_PROP_FPS) or 25; w=int(cap.get(cv2.CAP_PROP_FRAME_WIDTH)); h=int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT));
    out=cv2.VideoWriter(str(dst),cv2.VideoWriter_fourcc(*'FFV1'),fps,(w,h))
    if not out.isOpened(): cap.release(); raise ValueError('Cannot create FFV1 output')
    payload=xor_crypt(secret,key); bits=_bits(_pack(payload));
    frames=[]; total=0
    while True:
        ok,frame=cap.read()
        if not ok: break
        frames.append(frame); total += frame.size
    cap.release(); rng=random.Random(key); positions=list(range(total)); rng.shuffle(positions); rep=11
    if len(bits)*rep>len(positions): out.release(); raise ValueError('Video capacity too small')
    flat=np.concatenate([f.reshape(-1) for f in frames]).copy()
    for j,b in enumerate(bits):
        for q in positions[j*rep:(j+1)*rep]: flat[q]=(flat[q]&0xFE)|b
    offset=0
    for frame in frames:
        n=frame.size; out.write(flat[offset:offset+n].reshape(frame.shape)); offset+=n
    out.release()

def video_spectrum_extract(src,key):
    cv2,np=_cv2(); cap=cv2.VideoCapture(str(src));
    if not cap.isOpened(): raise ValueError('Cannot open video')
    arr=[]
    while True:
        ok,frame=cap.read()
        if not ok: break
        arr.append(frame.reshape(-1).copy())
    cap.release()
    if not arr: raise ValueError('Empty video')
    flat=np.concatenate(arr); rng=random.Random(key); pos=list(range(len(flat))); rng.shuffle(pos); rep=11; bits=[]
    for j in range(0,len(pos)-rep+1,rep):
        g=pos[j:j+rep]; bits.append(1 if sum(int(flat[q])&1 for q in g)>=rep/2 else 0)
        if len(bits)>=104 and len(bits)%8==0:
            raw=_from_bits(bits)
            if raw[:4]==MAGIC and len(raw)>=13:
                n=struct.unpack('>Q',raw[5:13])[0]
                if len(raw)>=13+n: return xor_crypt(raw[13:13+n],key)
    raise ValueError('Spectrum payload not found')


# ---------- portable Python steganalysis / forensics ----------
def _sample_bytes(data, limit=2_000_000):
    if len(data) <= limit: return data
    step=max(1, len(data)//limit)
    return data[::step][:limit]

def _byte_entropy(data):
    return round(shannon_entropy(data),6)

def _chi_square_uniform(values, bins=256):
    if not values: return {'chi_square':0.0,'p_approx':1.0}
    counts=Counter(values); n=len(values); expected=n/bins
    chi=sum(((counts.get(i,0)-expected)**2)/expected for i in range(bins))
    # Conservative heuristic approximation; this is a screening statistic, not a proof.
    z=(chi-(bins-1))/math.sqrt(max(1,2*(bins-1)))
    p=max(0.0,min(1.0,0.5*math.erfc(z/math.sqrt(2))))
    return {'chi_square':round(chi,4),'p_approx':round(p,6)}

def _lsb_stats(values):
    if not values: return {'ones_ratio':0.0,'transition_rate':0.0,'samples':0}
    bits=[int(v)&1 for v in values]
    ones=sum(bits)/len(bits)
    transitions=sum(a!=b for a,b in zip(bits,bits[1:]))/max(1,len(bits)-1)
    return {'ones_ratio':round(ones,6),'transition_rate':round(transitions,6),'samples':len(bits)}

def _format_findings(findings):
    rank={'HIGH':3,'MEDIUM':2,'LOW':1,'INFO':0}
    return sorted(findings,key=lambda x:rank.get(x.get('severity','INFO'),0),reverse=True)

def _type_from_bytes(p,data):
    ext=p.suffix.lower()
    if data.startswith(b'\x89PNG\r\n\x1a\n'): return 'PNG'
    if data.startswith(b'\xff\xd8\xff'): return 'JPEG'
    if data.startswith(b'BM'): return 'BMP'
    if data.startswith((b'GIF87a',b'GIF89a')): return 'GIF'
    if data.startswith(b'%PDF'): return 'PDF'
    if data.startswith(b'PK\x03\x04'): return 'ZIP/OOXML'
    if data.startswith(b'MZ'): return 'PE'
    if data.startswith(b'RIFF') and len(data)>=12 and data[8:12]==b'WAVE': return 'WAV'
    if data.startswith(b'RIFF') and len(data)>=12 and data[8:12]==b'AVI ': return 'AVI'
    if data.startswith(b'ID3') or (len(data)>1 and data[:2] in (b'\xff\xfb',b'\xff\xf3',b'\xff\xf2')): return 'MP3'
    if data.startswith(b'fLaC'): return 'FLAC'
    if data.startswith(b'OggS'): return 'OGG'
    if len(data)>=12 and data[4:8]==b'ftyp': return 'MP4/MOV'
    return ext.lstrip('.').upper() or 'UNKNOWN'

def _png_analysis(p):
    out={'type_specific': 'PNG'}
    try:
        from PIL import Image
        im=Image.open(p); rgb=im.convert('RGB')
        # Bounded pixel sample to keep the GUI responsive.
        raw=rgb.tobytes(); step=max(1,len(raw)//1_500_000); vals=list(raw[::step][:1_500_000])
        out['dimensions']=[im.width,im.height]; out['channels']=3; out['lsb']=_lsb_stats(vals)
        out['chi_square_lsb']=_chi_square_uniform(vals,256)
        out['pixel_entropy']=_byte_entropy(bytes(vals))
        chunks=[]; data=p.read_bytes(); pos=8
        while pos+12<=len(data) and len(chunks)<200:
            n=struct.unpack('>I',data[pos:pos+4])[0]; typ=data[pos+4:pos+8]
            if pos+12+n>len(data): break
            chunks.append(typ.decode('latin1','replace')); pos += 12+n
        out['chunks']=chunks; out['trailing_bytes']=max(0,len(data)-pos) if pos else 0
    except Exception as e: out['error']=str(e)
    return out

def _jpeg_analysis(p):
    out={'type_specific':'JPEG'}; data=p.read_bytes()
    try:
        from PIL import Image
        im=Image.open(p).convert('RGB'); raw=im.tobytes(); step=max(1,len(raw)//1_000_000); vals=list(raw[::step][:1_000_000])
        out.update({'dimensions':[im.width,im.height],'lsb':_lsb_stats(vals),'pixel_entropy':_byte_entropy(bytes(vals))})
    except Exception as e: out['error']=str(e)
    # Detect bytes after EOI; common carrier/appended-payload indicator.
    eoi=data.rfind(b'\xff\xd9'); out['bytes_after_eoi']=max(0,len(data)-(eoi+2)) if eoi>=0 else 0
    return out

def _wav_analysis(p):
    out={'type_specific':'WAV'}
    try:
        params,pcm=wav_read(p); sample=_sample_bytes(pcm,2_000_000)
        out.update({'channels':params.nchannels,'sample_rate':params.framerate,'sample_width':params.sampwidth,'frames':params.nframes,'lsb':_lsb_stats(sample),'sample_entropy':_byte_entropy(sample),'chi_square':_chi_square_uniform(sample,256)})
    except Exception as e: out['error']=str(e)
    return out

def _video_analysis(p,deep=False):
    out={'type_specific':'VIDEO'}
    try:
        import cv2, numpy as np
        cap=cv2.VideoCapture(str(p))
        if not cap.isOpened(): raise ValueError('Cannot open video')
        frames=int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0); fps=float(cap.get(cv2.CAP_PROP_FPS) or 0); width=int(cap.get(cv2.CAP_PROP_FRAME_WIDTH) or 0); height=int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0)
        stride=max(1,frames//12) if frames else 1; vals=[]; sampled=0; i=0
        while True:
            ok,frame=cap.read()
            if not ok: break
            if i%stride==0:
                flat=frame.reshape(-1); vals.extend(flat[::max(1,len(flat)//120000)].tolist()[:120000]); sampled+=1
                if sampled>=12: break
            i+=1
        cap.release(); vals=vals[:1_000_000]
        out.update({'frames':frames,'fps':round(fps,3),'dimensions':[width,height],'sampled_frames':sampled,'lsb':_lsb_stats(vals),'pixel_entropy':_byte_entropy(bytes(int(x)&255 for x in vals))})
    except Exception as e: out['error']=str(e)
    return out

def _text_analysis(p,data):
    out={'type_specific':'TEXT'}
    text=data[:2_000_000].decode('utf-8','replace')
    zero=text.count('\u200b')+text.count('\u200c')+text.count('\u200d')+text.count('\ufeff')
    whitespace=text.count(' \n')+text.count('\t')
    out.update({'characters':len(text),'zero_width_characters':zero,'whitespace_indicators':whitespace,'base64_like_blocks':len(re.findall(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/])',text))})
    return out

def _container_analysis(p):
    out={'type_specific':'CONTAINER'}
    try:
        if zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as z:
                infos=z.infolist(); names=[i.filename for i in infos]
                suspicious=[n for n in names if any(x in n.upper() for x in ('NEXUS','CYBERHIDE','STEGO','PAYLOAD','SECRET'))]
                out.update({'entries':len(names),'suspicious_names':suspicious,'embedded_candidates':[n for n in names if n.lower().endswith(('.exe','.dll','.bin','.7z','.rar','.zip','.pdf','.png','.jpg','.wav'))][:100]})
    except Exception as e: out['error']=str(e)
    return out

def stego_analyze(path, deep=False):
    """Portable, non-external steganalysis for arbitrary file types.
    Returns evidence and a conservative suspicion score; detection is never a proof.
    """
    p=Path(path)
    if not p.is_file(): raise ValueError('Selected path is not a regular file')
    size=p.stat().st_size; data=p.read_bytes() if size<=8_000_000 else p.read_bytes()[:8_000_000]
    full_sample=_sample_bytes(data,2_000_000); ftype=_type_from_bytes(p,data)
    findings=[]; indicators=[]
    if MAGIC in data: findings.append({'type':'NEXUS-X_SIGNATURE','severity':'HIGH','detail':'NEXUS-X stego frame signature found in file bytes'})
    um=_read_universal_metadata(p)
    if um: findings.append({'type':'UNIVERSAL_METADATA','severity':'MEDIUM','detail':f'NEXUS-X universal metadata trailer with {len(um)} field(s)'})
    lsb=_lsb_stats(full_sample)
    if abs(lsb['ones_ratio']-0.5)>0.08: findings.append({'type':'GENERIC_LSB_BIAS','severity':'LOW','detail':f"LSB ones ratio is {lsb['ones_ratio']}; unusual bias may warrant review"})
    entropy=_byte_entropy(full_sample)
    if entropy>=7.7: findings.append({'type':'HIGH_ENTROPY','severity':'LOW','detail':f'High sampled byte entropy: {entropy}'})
    # Generic appended-data checks for common formats.
    if data.startswith(b'\x89PNG\r\n\x1a\n'):
        spec=_png_analysis(p);
        try:
            from PIL import Image
            pix=Image.open(p).convert('RGB').tobytes()
            lsb_carrier=detect_lsb_payload(pix, max_bytes=min(len(pix),4_000_000))
            if lsb_carrier: findings.append({'type':'IMAGE_LSB_FRAME','severity':'HIGH','detail':f"NEXUS-X LSB frame detected in image pixels; payload={lsb_carrier['payload_bytes']} bytes"})
        except Exception: pass
        if spec.get('trailing_bytes',0)>0: findings.append({'type':'PNG_TRAILING_DATA','severity':'HIGH','detail':f"{spec['trailing_bytes']} bytes follow the final PNG chunk"})
    elif data.startswith(b'\xff\xd8\xff'):
        spec=_jpeg_analysis(p)
        if spec.get('bytes_after_eoi',0)>0: findings.append({'type':'JPEG_APPENDED_DATA','severity':'HIGH','detail':f"{spec['bytes_after_eoi']} bytes follow JPEG EOI"})
    elif ftype=='WAV':
        spec=_wav_analysis(p)
        try:
            pcm=wav_read(p)[1]
            lsb_carrier=detect_lsb_payload(pcm, max_bytes=min(len(pcm),4_000_000))
            if lsb_carrier: findings.append({'type':'AUDIO_LSB_FRAME','severity':'HIGH','detail':f"NEXUS-X LSB frame detected in WAV samples; payload={lsb_carrier['payload_bytes']} bytes"})
        except Exception: pass
    elif ftype in ('MP4/MOV','AVI'):
        spec=_video_analysis(p,deep)
        try:
            import cv2
            cap=cv2.VideoCapture(str(p)); flat=bytearray(); frames_seen=0
            while cap.isOpened() and frames_seen<6:
                ok,frame=cap.read()
                if not ok: break
                flat.extend(frame.reshape(-1).tobytes()); frames_seen+=1
            cap.release()
            lsb_carrier=detect_lsb_payload(bytes(flat), max_bytes=min(len(flat),4_000_000))
            if lsb_carrier: findings.append({'type':'VIDEO_LSB_FRAME','severity':'HIGH','detail':f"NEXUS-X LSB frame detected in sampled video frames; payload={lsb_carrier['payload_bytes']} bytes"})
        except Exception: pass
    elif ftype in ('PNG','JPEG','BMP','GIF'):
        spec=_png_analysis(p) if ftype=='PNG' else _jpeg_analysis(p) if ftype=='JPEG' else {'type_specific':ftype,'lsb':lsb,'pixel_entropy':entropy}
    elif ftype in ('ZIP/OOXML',):
        spec=_container_analysis(p)
        if spec.get('suspicious_names'): findings.append({'type':'SUSPICIOUS_CONTAINER_ENTRIES','severity':'HIGH','detail':'Container contains stego/payload-like entry names','entries':spec['suspicious_names']})
    elif ftype=='PDF':
        spec={'type_specific':'PDF','eof_count':data.count(b'%%EOF'),'stream_count':data.count(b' stream'),'embedded_file_markers':data.count(b'/EmbeddedFile'),'javascript_markers':data.lower().count(b'/javascript')}
        if spec['embedded_file_markers']: findings.append({'type':'PDF_EMBEDDED_FILE','severity':'MEDIUM','detail':f"{spec['embedded_file_markers']} embedded-file marker(s) found"})
    elif ftype=='PE':
        spec={'type_specific':'PE','section_markers':data.count(b'\x00.text'),'overlay_bytes':0,'packed_markers':sum(data.upper().count(x) for x in (b'UPX0',b'UPX1',b'ASPACK',b'THEMIDA'))}
        # Conservative overlay estimate using PE headers when possible.
        if len(data)>1024: spec['overlay_bytes']=max(0, len(p.read_bytes())-len(data)) if size>len(data) else 0
        if spec['packed_markers']: findings.append({'type':'PACKER_INDICATOR','severity':'MEDIUM','detail':'Known packer marker detected'})
    elif p.suffix.lower() in {'.txt','.md','.csv','.json','.xml','.html','.htm','.log','.ini','.cfg','.conf','.py','.js','.css'}:
        spec=_text_analysis(p,data)
        try:
            lsb_carrier=detect_lsb_payload(data, max_bytes=min(len(data),4_000_000))
            if lsb_carrier: findings.append({'type':'TEXT_LSB_FRAME','severity':'HIGH','detail':f"NEXUS-X LSB frame detected in text carrier bytes; payload={lsb_carrier['payload_bytes']} bytes"})
        except Exception: pass
        if spec.get('zero_width_characters',0)>0: findings.append({'type':'ZERO_WIDTH_TEXT','severity':'HIGH','detail':f"{spec['zero_width_characters']} zero-width/control characters detected"})
        if spec.get('base64_like_blocks',0)>0: findings.append({'type':'ENCODED_TEXT_BLOCK','severity':'MEDIUM','detail':f"{spec['base64_like_blocks']} long base64-like text block(s) detected"})
    else:
        spec={'type_specific':'GENERIC','byte_entropy':entropy,'lsb':lsb,'chi_square':_chi_square_uniform(full_sample,256)}
    # Detect signatures of embedded files beyond the native header.
    embedded=[]
    sigmap={b'PK\x03\x04':'ZIP',b'%PDF':'PDF',b'\x89PNG\r\n\x1a\n':'PNG',b'\xff\xd8\xff':'JPEG',b'MZ':'PE',b'GIF89a':'GIF',b'RIFF':'RIFF'}
    for sig,name in sigmap.items():
        pos=data.find(sig,1)
        if pos>0: embedded.append({'type':name,'offset':pos})
    if embedded:
        findings.append({'type':'EMBEDDED_SIGNATURES','severity':'MEDIUM','detail':'Known file signatures were found inside the carrier','matches':embedded[:30]})
    findings=_format_findings(findings)
    score=0
    for f in findings: score += {'HIGH':35,'MEDIUM':18,'LOW':7,'INFO':0}.get(f['severity'],0)
    if any(f.get('type') in {'NEXUS-X_SIGNATURE','IMAGE_LSB_FRAME','AUDIO_LSB_FRAME','VIDEO_LSB_FRAME','TEXT_LSB_FRAME'} for f in findings):
        score=max(score,75)
    score=min(100,score)
    assessment='HIGH SUSPICION' if score>=60 else 'MEDIUM SUSPICION' if score>=30 else 'LOW / NO STRONG INDICATOR'
    return {'analysis_mode':'DEEP_PYTHON' if deep else 'PYTHON_QUICK','file':str(p.resolve()),'size':size,'detected_type':ftype,'sha256':sha_file(p,'sha256'),'entropy':entropy,'generic_lsb':lsb,'type_specific_analysis':spec,'findings':findings,'suspicion_score':score,'assessment':assessment,'external_tools_used':False,'note':'Heuristic/statistical steganalysis. A clean result does not prove absence of steganography, and a finding is an indicator requiring review.'}

# ---------- forensics ----------
def shannon_entropy(data):
    if not data: return 0.0
    n=len(data); return -sum((c/n)*math.log2(c/n) for c in Counter(data).values())

def strings_extract(data,min_len=5):
    out=[]; cur=[]
    for b in data:
        if 32<=b<=126: cur.append(chr(b))
        else:
            if len(cur)>=min_len: out.append(''.join(cur))
            cur=[]
    if len(cur)>=min_len: out.append(''.join(cur))
    return out

def identify_file(path):
    p=Path(path); d=p.read_bytes()[:32]
    sigs=[(b'\x89PNG\r\n\x1a\n','PNG image'),(b'\xff\xd8\xff','JPEG image'),(b'RIFF','RIFF container'),(b'PK\x03\x04','ZIP archive'),(b'MZ','PE/Windows executable'),(b'%PDF','PDF document'),(b'ID3','MP3 audio')]
    for sig,name in sigs:
        if d.startswith(sig): return name
    return p.suffix.lower().lstrip('.') or 'unknown'

def basic_metadata(path):
    p=Path(path); st=p.stat(); return {'name':p.name,'size':st.st_size,'suffix':p.suffix,'created':datetime.fromtimestamp(st.st_ctime,timezone.utc).isoformat(),'modified':datetime.fromtimestamp(st.st_mtime,timezone.utc).isoformat(),'identified_type':identify_file(p)}

def find_tool(name):
    return external_tools.find_tool(name)

def run_tool(args,timeout=60):
    if not args: raise ValueError('Tool command is empty')
    r=external_tools.run(args[0], args[1:], timeout=timeout)
    if not r.get('ok'):
        raise RuntimeError(r.get('stderr','').strip() or r.get('stdout','').strip() or f'{args[0]} failed')
    return r.get('stdout','')

def _read_universal_metadata(path):
    p=Path(path)
    try:
        raw=p.read_bytes()
        marker=UNIVERSAL_META_MAGIC
        pos=raw.rfind(marker)
        if pos < 0 or pos + len(marker) + 4 > len(raw):
            return {}
        n=struct.unpack('>I', raw[pos+len(marker):pos+len(marker)+4])[0]
        start=pos+len(marker)+4; end=start+n
        if end > len(raw): return {}
        obj=json.loads(raw[start:end].decode('utf-8'))
        return obj if isinstance(obj,dict) else {}
    except Exception:
        return {}

def _append_universal_metadata(src, dst, field, value):
    src,dst=Path(src),Path(dst)
    raw=src.read_bytes()
    existing=_read_universal_metadata(src)
    existing[str(field)]=str(value)
    blob=json.dumps(existing,ensure_ascii=False,separators=(',',':')).encode('utf-8')
    dst.write_bytes(raw + UNIVERSAL_META_MAGIC + struct.pack('>I',len(blob)) + blob)

def strip_universal_metadata(src, dst):
    src,dst=Path(src),Path(dst)
    raw=src.read_bytes(); pos=raw.rfind(UNIVERSAL_META_MAGIC)
    if pos < 0: raise ValueError('No CYBERHIDE universal metadata trailer found')
    if pos+len(UNIVERSAL_META_MAGIC)+4 > len(raw): raise ValueError('Invalid metadata trailer')
    n=struct.unpack('>I',raw[pos+len(UNIVERSAL_META_MAGIC):pos+len(UNIVERSAL_META_MAGIC)+4])[0]
    if pos+len(UNIVERSAL_META_MAGIC)+4+n != len(raw): raise ValueError('Invalid metadata trailer length')
    dst.write_bytes(raw[:pos])
    return {'backend':'CYBERHIDE Universal Metadata','output':str(dst),'removed':True}

def detect_lsb_payload(carrier, max_bytes=262144):
    """Detect the CYBERHIDE outer LSB frame without requiring the secret key."""
    data=bytes(carrier[:max_bytes])
    if len(data) < 104: return None
    bits=[]
    for b in data:
        bits.append(b & 1)
        if len(bits) >= 104 and len(bits) % 8 == 0:
            raw=_from_bits(bits)
            if raw[:4] == MAGIC and len(raw) >= 13 and raw[4] == VERSION:
                n=struct.unpack('>Q',raw[5:13])[0]
                if 0 <= n <= max(0,len(data)-13)*8:
                    return {'detected':True,'method':'LSB','payload_bytes':n,'frame_offset_bits':len(bits)-104,'encrypted':True}
    return None

def read_all_metadata(path, allow_external=True):
    """Return a broad, structured metadata inventory.

    ExifTool is preferred when installed because it exposes the widest set of
    format-specific tags.  The portable fallback deliberately collects more
    than just EXIF: filesystem data, image properties/tags, PNG text chunks,
    WAV custom metadata, and common container fields.
    """
    p=Path(path)
    rows=[]
    st=p.stat()
    rows += [
        ('File:Name', p.name, 'Python'),
        ('File:Path', str(p.resolve()), 'Python'),
        ('File:Size', str(st.st_size), 'Python'),
        ('File:Extension', p.suffix.lower(), 'Python'),
        ('File:Type', identify_file(p), 'Python'),
        ('File:Created', datetime.fromtimestamp(st.st_ctime, timezone.utc).isoformat(), 'Python'),
        ('File:Modified', datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(), 'Python'),
    ]
    if allow_external and find_tool('exiftool'):
        raw=run_tool(['exiftool','-j','-a','-G1','-s',str(p)])
        obj=json.loads(raw)[0] if raw.strip() else {}
        # Keep the portable file fields first, then ExifTool's complete tag set.
        seen={(k,v) for k,v,_ in rows}
        for k,v in obj.items():
            item=(str(k),str(v),'ExifTool')
            if (item[0],item[1]) not in seen: rows.append(item)

    # Portable image metadata (works without ExifTool).
    try:
        from PIL import Image
        from PIL.ExifTags import TAGS
        im=Image.open(p)
        rows += [
            ('Image:Format', str(im.format), 'Pillow'),
            ('Image:Mode', str(im.mode), 'Pillow'),
            ('Image:Dimensions', f'{im.width}x{im.height}', 'Pillow'),
            ('Image:Animated', str(bool(getattr(im,'is_animated',False))), 'Pillow'),
        ]
        for k,v in getattr(im,'info',{}).items():
            if isinstance(v,(bytes,bytearray)):
                try: v=v.decode('utf-8','replace')
                except Exception: v=f'<{len(v)} bytes>'
            rows.append((f'ImageInfo:{k}',str(v),'Pillow'))
        for k,v in im.getexif().items():
            rows.append((f'EXIF:{TAGS.get(k,k)}',str(v),'Pillow'))
    except Exception:
        pass

    if p.suffix.lower()=='.wav':
        try:
            params,_=wav_read(p)
            rows += [
                ('WAV:Channels', str(params.nchannels), 'wave'),
                ('WAV:SampleRate', str(params.framerate), 'wave'),
                ('WAV:SampleWidth', str(params.sampwidth), 'wave'),
                ('WAV:Frames', str(params.nframes), 'wave'),
            ]
        except Exception: pass
        rows += [(f'Audio:{k}',str(v),'CYBERHIDE') for k,v in audio_metadata_extract(p)]

    # Common ZIP-based container inventory (docx, xlsx, pptx, apk, etc.).
    if zipfile.is_zipfile(p):
        try:
            with zipfile.ZipFile(p) as z:
                rows.append(('Container:Entries', str(len(z.namelist())), 'zipfile'))
                for name in z.namelist()[:100]: rows.append((f'Container:Entry:{name}','present','zipfile'))
        except Exception: pass
    um=_read_universal_metadata(p)
    for k,v in um.items(): rows.append((f'CYBERHIDE:{k}',str(v),'CYBERHIDE Universal Metadata'))
    backend='ExifTool' if allow_external and find_tool('exiftool') else 'Portable Python fallback'
    return {'backend':backend,'rows':rows,'count':len(rows)}


def metadata_verify(path):
    """Perform a complete metadata audit for the selected file.

    No field name or expected value is required. Every metadata item returned
    by the available backend is checked for a readable key/value, while the
    file itself is checked for existence, readability, size and type.
    """
    p=Path(path)
    checks=[]
    errors=[]
    if not p.exists():
        return {'verified':False,'status':'ERROR','file':str(p),'checks':[{'check':'exists','status':'FAIL','detail':'File not found'}],'metadata':{}}
    checks.append({'check':'exists','status':'PASS','detail':'File exists'})
    try:
        st=p.stat()
        checks.append({'check':'readable','status':'PASS' if p.is_file() else 'FAIL','detail':'Regular file' if p.is_file() else 'Not a regular file'})
        checks.append({'check':'size','status':'PASS' if st.st_size > 0 else 'WARN','detail':f'{st.st_size} bytes'})
        ftype=identify_file(p)
        checks.append({'check':'file_type','status':'PASS' if ftype and ftype != 'unknown' else 'WARN','detail':str(ftype)})
        with p.open('rb') as fh:
            fh.read(1)
        checks.append({'check':'content_read','status':'PASS','detail':'File content can be read'})
    except Exception as e:
        checks.append({'check':'file_access','status':'FAIL','detail':str(e)})
        errors.append(str(e))

    try:
        result=read_all_metadata(p)
        rows=result.get('rows',[])
        field_checks=[]
        for key,value,backend in rows:
            key_s=str(key).strip()
            value_s=str(value)
            valid=bool(key_s)
            field_checks.append({'field':key_s,'value':value_s,'backend':backend,'status':'PASS' if valid else 'FAIL'})
            if not valid:
                errors.append('Metadata entry has an empty field name')
        metadata_status='VERIFIED' if rows and not errors else ('NO METADATA' if not rows and not errors else 'ERROR')
        return {
            'verified': bool(rows) and not errors,
            'status': metadata_status,
            'file': str(p.resolve()),
            'backend': result.get('backend'),
            'metadata': {'total_fields':len(rows),'valid_fields':sum(x['status']=='PASS' for x in field_checks),'fields':field_checks},
            'file_checks':checks,
            'errors':errors,
        }
    except Exception as e:
        errors.append(str(e))
        return {'verified':False,'status':'ERROR','file':str(p.resolve()),'backend':None,'metadata':{'total_fields':0,'valid_fields':0,'fields':[]},'file_checks':checks,'errors':errors}

def metadata_update(src,dst,field,value):
    src,dst=Path(src),Path(dst)
    if src.resolve()==dst.resolve(): raise ValueError('Source is protected; choose another output')
    dst.parent.mkdir(parents=True,exist_ok=True)
    if find_tool('exiftool'):
        cp=subprocess.run([find_tool('exiftool'),'-overwrite_original','-o',str(dst),f'-{field.split(":",1)[-1]}={value}',str(src)],capture_output=True,text=True)
        if cp.returncode or not dst.exists(): raise RuntimeError(cp.stderr.strip() or 'ExifTool metadata injection failed')
        return {'backend':'ExifTool','output':str(dst)}
    ext=src.suffix.lower()
    if ext=='.png':
        from PIL import Image
        from PIL.PngImagePlugin import PngInfo
        im=Image.open(src); info=PngInfo()
        for k,v in getattr(im,'text',{}).items(): info.add_text(str(k),str(v))
        info.add_text(field.split(':',1)[-1],str(value)); im.save(dst,pnginfo=info); return {'backend':'Pillow','output':str(dst)}
    if ext in ('.jpg','.jpeg'):
        from PIL import Image
        im=Image.open(src); ex=im.getexif(); tagmap={'ImageDescription':270,'Artist':315,'Software':305,'Copyright':33432,'DateTime':306,'XPComment':40092}; name=field.split(':',1)[-1]
        if name not in tagmap: raise RuntimeError('Portable JPEG fallback supports: '+', '.join(tagmap))
        ex[tagmap[name]]=str(value); im.save(dst,exif=ex); return {'backend':'Pillow','output':str(dst)}
    if ext=='.wav': audio_metadata_hide(src,field,value,dst); return {'backend':'CYBERHIDE WAV metadata','output':str(dst)}
    text_exts={'.txt','.md','.csv','.log','.html','.htm','.xml','.ini','.cfg','.conf','.py','.c','.cpp','.h','.java','.js','.css'}
    if ext in text_exts:
        raw=src.read_text(encoding='utf-8',errors='replace'); marker=f'# CYBERHIDE-METADATA: {field}={value}\n'; dst.write_text(marker+raw,encoding='utf-8'); return {'backend':'CYBERHIDE text metadata','output':str(dst)}
    _append_universal_metadata(src,dst,field,value)
    return {'backend':'CYBERHIDE Universal Metadata','output':str(dst),'field':str(field),'value':str(value)}

def forensic_analyze(path, deep=False):
    """Portable Python forensic triage. No external executables are required."""
    p=Path(path); data=p.read_bytes(); sample=_sample_bytes(data,2_000_000)
    result={
        'analysis_mode':'DEEP_PYTHON' if deep else 'PYTHON_INTERNAL',
        'external_tools_used':False,
        'basic_file':basic_metadata(p),
        'hashes':hashes(p),
        'entropy':shannon_entropy(sample),
        'strings':strings_extract(sample),
        'metadata':read_all_metadata(p, allow_external=False),
        'steganography':stego_analyze(p,deep=deep),
        'embedded_signatures':[],
        'external_analysis':{'status':'NOT_REQUIRED','message':'Portable Python engine; no external forensic binaries are executed.'}
    }
    sigmap={b'PK\x03\x04':'ZIP',b'%PDF':'PDF',b'\x89PNG\r\n\x1a\n':'PNG',b'\xff\xd8\xff':'JPEG',b'MZ':'PE',b'GIF89a':'GIF',b'RIFF':'RIFF',b'fLaC':'FLAC',b'OggS':'OGG'}
    for sig,name in sigmap.items():
        pos=data.find(sig,1)
        if pos>0: result['embedded_signatures'].append({'type':name,'offset':pos})
    result['embedded_signatures']=result['embedded_signatures'][:100]
    return result

def external_tool_report():
    return external_tools.detailed_status()

# ---------- malware defensive analysis ----------
def static_malware_analysis(path):
    p=Path(path); data=p.read_bytes(); inds={}
    for sig in (b'MZ',b'PE\x00\x00',b'UPX0',b'UPX1',b'PyInstaller',b'MEIPASS',b'.NET',b'PK\x03\x04'):
        inds[sig.decode('latin1',errors='ignore')]=sig in data
    inds['entropy']=round(shannon_entropy(data[:2_000_000]),4); inds['type']=identify_file(p); inds['size']=len(data); inds['sha256']=sha_file(p,'sha256'); inds['strings_sample']=strings_extract(data[:500_000])[:100]
    return inds

# ---------- safe network lab ----------
NETWORK_MAGIC=b'CHXN1'
def network_encode(data,key):
    enc=xor_crypt(data,key); return NETWORK_MAGIC+struct.pack('>I',len(enc))+enc

def network_decode(blob,key):
    if not blob.startswith(NETWORK_MAGIC) or len(blob)<9: raise ValueError('Invalid CYBERHIDE network frame')
    n=struct.unpack('>I',blob[5:9])[0]
    if len(blob)<9+n: raise ValueError('Incomplete network frame')
    return xor_crypt(blob[9:9+n],key)

def network_send_udp(host,port,data,key,chunk=1024):
    import socket
    enc=network_encode(data,key); packets=[enc[i:i+chunk] for i in range(0,len(enc),chunk)]; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    try:
        for i,p in enumerate(packets): s.sendto(struct.pack('>II',i,len(packets))+p,(host,port))
    finally: s.close()
    return len(packets)

def network_receive_udp(bind_host,port,key,timeout=10):
    import socket,time
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(timeout); s.bind((bind_host,port)); parts={}; total=None; deadline=time.time()+timeout
    try:
        while time.time()<deadline and (total is None or len(parts)<total):
            p,_=s.recvfrom(65535); no,total2=struct.unpack('>II',p[:8]); total=total2; parts[no]=p[8:]
        if total is None or len(parts)!=total: raise TimeoutError('Incomplete network transfer')
        return network_decode(b''.join(parts[i] for i in range(total)),key)
    finally: s.close()

# ---------- cases / reports ----------
class CaseManager:
    def __init__(self, root=None):
        self.root=Path(root or Path.home()/'.cyberhide_x'); self.root.mkdir(parents=True,exist_ok=True); self.db=self.root/'cases.json'
        if not self.db.exists(): self.db.write_text(json.dumps({'cases':{}},indent=2),encoding='utf8')
    def _load(self): return json.loads(self.db.read_text(encoding='utf8'))
    def _save(self,x): self.db.write_text(json.dumps(x,indent=2,ensure_ascii=False),encoding='utf8')
    def create(self,name,investigator=''):
        x=self._load(); cid='CHX-'+datetime.now().strftime('%Y%m%d-%H%M%S-%f')[:-3]; x['cases'][cid]={'id':cid,'name':name,'investigator':investigator,'created':utc_now(),'evidence':[],'operations':[],'findings':[],'activity':[]}; self._save(x); return cid
    def add_evidence(self,cid,path,notes=''):
        x=self._load(); p=Path(path); resolved=str(p.resolve())
        case=x['cases'][cid]
        existing=next((e for e in case['evidence'] if e.get('path')==resolved),None)
        if existing:
            if notes: existing['notes']=notes
            self._save(x); return existing
        ev={'path':resolved,'name':p.name,'size':p.stat().st_size,'hashes':hashes(p),'metadata':basic_metadata(p),'added':utc_now(),'notes':notes}; case['evidence'].append(ev); self._save(x); return ev
    def add_operation(self,cid,name,status,details=''):
        x=self._load(); x['cases'][cid]['operations'].append({'time':utc_now(),'operation':name,'status':status,'details':details}); self._save(x)
    def add_finding(self,cid,text):
        x=self._load(); x['cases'][cid]['findings'].append({'time':utc_now(),'text':text}); self._save(x)
    def add_activity(self,cid,module,operation,status='PASS',details='',paths=None,result=None):
        x=self._load(); case=x['cases'][cid]; paths=paths or []
        clean_paths=[]
        for path in paths:
            if path:
                try:
                    ev=self.add_evidence(cid,path)
                    clean_paths.append(ev['path'])
                except Exception:
                    clean_paths.append(str(path))
        entry={'time':utc_now(),'module':module,'operation':operation,'status':status,'details':details,'paths':clean_paths}
        if result is not None: entry['result']=result
        # add_evidence reloads/saves; reload latest case before appending
        x=self._load(); x['cases'][cid].setdefault('activity',[]).append(entry); self._save(x)
    def get(self,cid): return self._load()['cases'][cid]
    def list(self): return list(self._load()['cases'].values())

def generate_report(case, out):
    lines=[f'NEXUS-X INVESTIGATION REPORT','Case ID: '+case['id'],'Name: '+case['name'],'Investigator: '+case.get('investigator',''),'Created: '+case['created'],'']
    lines += ['EVIDENCE / FILE DETAILS']
    for e in case.get('evidence',[]):
        lines += [f"- {e['name']}",f"  Path: {e['path']}",f"  Size: {e['size']} bytes",f"  Added: {e.get('added','')}",f"  Notes: {e.get('notes','')}"]
        lines += [f"  {k.upper()}: {v}" for k,v in e.get('hashes',{}).items()]
        lines += [f"  METADATA {k}: {v}" for k,v in e.get('metadata',{}).items()]
    lines += ['','ACTIVITY — ALL MODULES']
    for a in case.get('activity',[]):
        lines += [f"- {a['time']} | {a['module']} | {a['operation']} | {a['status']}",f"  Details: {a.get('details','')}",f"  Files: {', '.join(a.get('paths',[]))}"]
        if a.get('result') is not None: lines.append('  Result: '+json.dumps(a['result'],ensure_ascii=False))
    lines += ['','OPERATIONS']
    lines += [f"- {o['time']} | {o['operation']} | {o['status']} | {o['details']}" for o in case.get('operations',[])]
    lines += ['','FINDINGS']
    lines += [f"- {f['time']} | {f['text']}" for f in case.get('findings',[])]
    Path(out).write_text('\n'.join(lines)+'\n',encoding='utf8'); return out

def platform_info(): return {'system':platform.system(),'release':platform.release(),'python':platform.python_version(),'machine':platform.machine()}
