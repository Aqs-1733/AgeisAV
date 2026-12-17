from pathlib import Path
import struct

import pytest

from aegisav.yara_engine import load_yara_engine

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope='module')
def feedback_engine():
    root = ROOT / 'rules/yara/feedback_candidates'
    return load_yara_engine(root, root/'metadata.json')


def pdf_control(*, count=8, redirect=True, formcraft=True, superforms=True):
    pieces = [b'%PDF-1.7\n', b'/URI (https://example.invalid/guide.pdf)\n' * count]
    if redirect: pieces.append(b'/uplcv?utm_term=INERT')
    if formcraft: pieces.append(b'/wp-content/plugins/formcraft/file-upload/server/content/files/INERT.pdf')
    if superforms: pieces.append(b'/wp-content/plugins/super-forms/uploads/php/files/INERT.pdf')
    return b'\n'.join(pieces)


def ids(engine, raw):
    result = engine.scan(raw)
    assert result['status'] in ('matched', 'no_match'), result
    return {h['rule_id'] for h in result['evidence']}


def test_link_farm_is_combined_and_format_specific(feedback_engine, pe_bytes):
    rule='Feedback_Feature_PdfRedirectLinkFarm'
    assert rule in ids(feedback_engine, pdf_control())
    assert rule in ids(feedback_engine, pdf_control()+b'UNRELATED SAFE PADDING')
    for values in ({'count':7},{'redirect':False},{'formcraft':False},{'superforms':False}):
        assert rule not in ids(feedback_engine, pdf_control(**values))
    assert rule not in ids(feedback_engine, pe_bytes+pdf_control())
    assert not ids(feedback_engine, b'%PDF-1.7\n/URI (https://example.invalid/manual.pdf)\n'*20)


def client_control(pe_bytes, omit_dll=None):
    raw=bytearray(pe_bytes.ljust(0x1800,b'\0'))
    struct.pack_into('<II',raw,0x180,0x1600,0x1000)
    struct.pack_into('<I',raw,0x188,0x1600)
    libraries=[('KERNEL32.dll',['CreateProcessA','GetTempFileNameA']),
               ('SHELL32.dll',['ShellExecuteA']),('WS2_32.dll',['connect','recv'])]
    struct.pack_into('<II',raw,0x100,0x1200,(len(libraries)+1)*20)
    for i,(dll,names) in enumerate(libraries):
        base=0x600+i*0x400
        rva=lambda offset:offset-0x200+0x1000
        if dll==omit_dll: names=['INERT_Unrelated']
        encoded=dll.encode()+b'\0';raw[base:base+len(encoded)]=encoded
        struct.pack_into('<IIIII',raw,0x400+i*20,rva(base+0x80),0,0,rva(base),rva(base+0xC0))
        for j,name in enumerate(names):
            offset=base+0x100+j*0x80
            value=b'\0\0'+name.encode()+b'\0';raw[offset:offset+len(value)]=value
            for thunk in (base+0x80,base+0xC0):struct.pack_into('<I',raw,thunk+j*4,rva(offset))
    return bytes(raw)+b'C:\\INERT\\ping_pong\\client.pdb\0cmd.exe /C ping -w 50\0 > Nul & Del \0'


def test_client_requires_all_groups_and_structured_imports(feedback_engine, pe_bytes):
    rule='Feedback_Feature_PingPongClient'
    raw=client_control(pe_bytes)
    assert rule in ids(feedback_engine,raw)
    for dll in ('KERNEL32.dll','SHELL32.dll','WS2_32.dll'):
        assert rule not in ids(feedback_engine,client_control(pe_bytes,dll))
    for marker in (b'\\ping_pong\\',b'cmd.exe /C ping -w ',b' > Nul & Del '):
        assert rule not in ids(feedback_engine,raw.replace(marker,b'INERT_UNRELATED'))
    assert rule not in ids(feedback_engine,b'INERT TEXT\0'+raw[0x1800:])


def test_feedback_not_default_or_hash_fillers(feedback_engine):
    assert len(feedback_engine.metadata)==2
    assert all(m['enabled_by_default'] is False for m in feedback_engine.metadata.values())
    source=(ROOT/'rules/yara/feedback_candidates/new_archive_features.yar').read_text(encoding='utf-8')
    assert 'hash.sha256' not in source and 'filesize ==' not in source


def test_benign_training_pattern_match_is_blocked_not_counted_as_virus(feedback_engine):
    from quality.yara_admission_gate import assess
    # A harmless reference can intentionally illustrate every literal in the heuristic.
    raw=pdf_control()
    assert 'Feedback_Feature_PdfRedirectLinkFarm' in ids(feedback_engine,raw)
    metadata=feedback_engine.metadata['Feedback_Feature_PdfRedirectLinkFarm']
    assert metadata['admission_status']=='blocked_benign_control_false_positive'
    assert metadata['automatic_malware_verdict_allowed'] is False
    result=assess([{'sha256':'inert-reference','label':'benign','label_verified':True,
                   'candidate_status':'matched','source_kind':'fixture','split':'confirmation'}])
    assert not result['admit'] and 'benign_control_false_positive' in result['blockers']
