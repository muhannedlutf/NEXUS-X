from pathlib import Path
import json, sys, tempfile
root = Path(__file__).resolve().parents[1]
if str(root) not in sys.path:
    sys.path.insert(0, str(root))
from PIL import Image
from cyberhide import core, external_tools

checks = []

def check(name, fn):
    try:
        fn(); checks.append((name, 'PASS', ''))
    except Exception as exc:
        checks.append((name, 'FAIL', str(exc)))

check('Python compilation', lambda: __import__('compileall').compile_dir(str(root), quiet=1) or (_ for _ in ()).throw(RuntimeError('compile failure')))

def roundtrip():
    with tempfile.TemporaryDirectory() as td:
        t=Path(td); src=t/'cover.png'; out=t/'stego.png'; Image.new('RGB',(256,256),(90,120,150)).save(src)
        secret=b'NEXUS-X V6 verification payload'
        core.image_lsb_hide(src,secret,out,'test-key')
        assert core.image_lsb_extract(out,'test-key') == secret
        assert core.detect_lsb_payload(Image.open(out).convert('RGB').tobytes())
check('Image LSB hide/extract/detect', roundtrip)

def metadata_roundtrip():
    with tempfile.TemporaryDirectory() as td:
        t=Path(td); src=t/'input.bin'; dst=t/'output.bin'; clean=t/'clean.bin'; src.write_bytes(b'NEXUS-X arbitrary binary input')
        core.metadata_update(src,dst,'CaseID','V6-TEST')
        assert core._read_universal_metadata(dst).get('CaseID') == 'V6-TEST'
        core.strip_universal_metadata(dst,clean)
        assert clean.read_bytes() == src.read_bytes()
check('Universal metadata any-file roundtrip', metadata_roundtrip)

print(json.dumps({'project_root':str(root),'external_tools':external_tools.detailed_status(),'checks':[{'name':n,'status':s,'detail':d} for n,s,d in checks]},indent=2,ensure_ascii=False))
failed=[x for x in checks if x[1] != 'PASS']
sys.exit(1 if failed else 0)
