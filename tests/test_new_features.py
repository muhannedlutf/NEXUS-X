from pathlib import Path
import tempfile
from PIL import Image
from cyberhide import core
from lab_tools import FilePasswordCracker
from wordlist_generator import generate_targeted_wordlist, generate_mask_wordlist

def test_wordlist():
    words = generate_targeted_wordlist({'name':'Ahmed','surname':'Ali','dates':'2026','keywords':'cyber'}, limit=10000)
    assert any(x.startswith('ahmed') for x in words)
    assert list(generate_mask_wordlist('ab',2,limit=4)) == ['aa','ab','ba','bb']

def test_file_cracker_and_cases():
    with tempfile.TemporaryDirectory() as td:
        t=Path(td); secret=b'feature-test'; cover=t/'cover.png'; Image.new('RGB',(256,256),(100,120,140)).save(cover)
        stego=t/'stego.png'; core.image_lsb_hide(cover,secret,stego,'P@ss123')
        assert core.image_lsb_extract(stego,'P@ss123') == secret
        r=FilePasswordCracker.crack_file(stego,['wrong','P@ss123'])
        assert r['success'] and r['password']=='P@ss123'
        cm=core.CaseManager(t/'cases'); cid=cm.create('Full Case','tester')
        cm.add_activity(cid,'Image','LSB hide','PASS','roundtrip',[cover,stego],{'ok':True})
        case=cm.get(cid)
        assert 'activity' in case and len(case['activity'])==1
        assert len(case['evidence'])==2

if __name__=='__main__':
    test_wordlist(); test_file_cracker_and_cases(); print('NEW_FEATURE_TESTS: PASS')
