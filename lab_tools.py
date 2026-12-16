from pathlib import Path
import hashlib,itertools,string,time,json,os,math,struct,re,zipfile

import wordlist_generator as wg

class PasswordLab:
    @staticmethod
    def load_wordlist(path):
        return [x.strip() for x in Path(path).read_text(encoding='utf-8',errors='ignore').splitlines() if x.strip()]

    @staticmethod
    def crack_hash(target, algorithm, words, stop=None, callback=None):
        target=target.strip().lower();start=time.time();tested=0
        for word in words:
            if stop and stop(): return {'success':False,'stopped':True,'tested':tested,'elapsed':round(time.time()-start,2)}
            tested+=1
            h=hashlib.new(algorithm,word.encode()).hexdigest()
            if callback and (tested%100==0 or tested==len(words)): callback(tested,word,tested/(time.time()-start or 1))
            if h==target:return {'success':True,'password':word,'tested':tested,'elapsed':round(time.time()-start,2)}
        return {'success':False,'stopped':False,'tested':tested,'elapsed':round(time.time()-start,2)}

    @staticmethod
    def generate(profile, limit=50000, leet=True):
        return wg.generate_targeted_wordlist(profile, use_leet=leet, add_years=True, limit=limit)

    @staticmethod
    def generate_mask(charset, length, prefix='', suffix='', limit=50000):
        return list(wg.generate_mask_wordlist(charset, length, prefix=prefix, suffix=suffix, limit=limit))


class FilePasswordCracker:
    """Authorized offline dictionary testing against a selected file.

    Supported targets:
      * password-protected ZIP archives
      * NEXUS-X LSB carriers (image/audio/video/text) created with the
        authenticated CHKP envelope
    """
    @staticmethod
    def detect(path):
        p=Path(path)
        if not p.is_file(): return {'type':'unknown','supported':False,'message':'File not found.'}
        ext=p.suffix.lower()
        if ext=='.zip':
            try:
                with zipfile.ZipFile(p) as z:
                    infos=z.infolist(); encrypted=any(i.flag_bits & 0x1 for i in infos)
                    return {'type':'zip','supported':True,'encrypted':encrypted,'entries':len(infos)}
            except Exception as e: return {'type':'zip','supported':False,'message':str(e)}
        if ext in ('.png','.bmp','.jpg','.jpeg'): return {'type':'image_lsb','supported':True}
        if ext=='.wav': return {'type':'audio_lsb','supported':True}
        if ext in ('.avi','.mkv','.mp4','.mov','.ffv1'): return {'type':'video_lsb','supported':True}
        if ext in ('.txt','.md','.log'): return {'type':'text_lsb','supported':True}
        return {'type':'unknown','supported':False,'message':'Unsupported target. Select a password-protected ZIP or a NEXUS-X LSB carrier.'}

    @staticmethod
    def crack_file(path, words, stop=None, callback=None):
        p=Path(path); diag=FilePasswordCracker.detect(p); start=time.time(); tested=0
        if not diag.get('supported'):
            return {'success':False,'error':diag.get('message','Unsupported file'),'tested':0,'elapsed':0,'type':diag.get('type')}
        if diag['type']=='zip':
            if not diag.get('encrypted'):
                return {'success':False,'error':'The selected ZIP is not password-protected.','tested':0,'elapsed':0,'type':'zip'}
            try:
                with zipfile.ZipFile(p) as z:
                    info=next((i for i in z.infolist() if i.file_size>=0),None)
                    if info is None: return {'success':False,'error':'ZIP contains no testable entries.','tested':0,'elapsed':0,'type':'zip'}
                    for word in words:
                        if stop and stop(): return {'success':False,'stopped':True,'tested':tested,'elapsed':round(time.time()-start,2),'type':'zip'}
                        tested+=1
                        try:
                            with z.open(info,pwd=word.encode('utf-8')) as f: f.read(64)
                            return {'success':True,'password':word,'tested':tested,'elapsed':round(time.time()-start,2),'type':'zip'}
                        except (RuntimeError,zipfile.BadZipFile,ValueError): pass
                        if callback and (tested%10==0 or tested==len(words)): callback(tested,word,tested/(time.time()-start or 1))
            except Exception as e:
                return {'success':False,'error':str(e),'tested':tested,'elapsed':round(time.time()-start,2),'type':'zip'}
            return {'success':False,'stopped':False,'tested':tested,'elapsed':round(time.time()-start,2),'type':'zip'}

        try:
            from cyberhide import core
            ext=diag['type']
            extractor={'image_lsb':core.image_lsb_extract,'audio_lsb':core.audio_lsb_extract,'video_lsb':core.video_lsb_extract,'text_lsb':core.text_extract}[ext]
            for word in words:
                if stop and stop(): return {'success':False,'stopped':True,'tested':tested,'elapsed':round(time.time()-start,2),'type':ext}
                tested+=1
                try:
                    if ext=='text_lsb': extractor(p,word)
                    else: extractor(p,word)
                    if callback: callback(tested,word,tested/(time.time()-start or 1))
                    return {'success':True,'password':word,'tested':tested,'elapsed':round(time.time()-start,2),'type':ext}
                except Exception: pass
                if callback and (tested%10==0 or tested==len(words)): callback(tested,word,tested/(time.time()-start or 1))
        except Exception as e:
            return {'success':False,'error':str(e),'tested':tested,'elapsed':round(time.time()-start,2),'type':ext}
        return {'success':False,'stopped':False,'tested':tested,'elapsed':round(time.time()-start,2),'type':ext}

    @staticmethod
    def estimate(charset,length):return len(charset)**length
