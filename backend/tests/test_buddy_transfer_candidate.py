from pathlib import Path
import struct
import pytest
from aegisav.yara_engine import load_yara_engine

ROOT=Path(__file__).resolve().parents[2]
RULE='Archive_Feature_BuddyTransfer'


@pytest.fixture(scope='module')
def candidate():
    rules=ROOT/'rules/yara/batch_candidates'
    return load_yara_engine(rules,rules/'metadata.json')


def inert(pe_bytes,*,omit_import=None,omit=None,brands=3,wide=False):
    raw=bytearray(pe_bytes.ljust(0x2400,b'\0'))
    struct.pack_into('<IIII',raw,0x180,0x2200,0x1000,0x2200,0x200)
    struct.pack_into('<II',raw,0x100,0x1200,80)
    imports=[('WININET.dll',['HttpOpenRequestA','InternetReadFile']),
        ('KERNEL32.dll',['WriteFile','CreateProcessA','CreateMutexA']),('ADVAPI32.dll',['RegSetValueExA'])]
    rva=lambda offset:offset-0x200+0x1000
    for i,(dll,names) in enumerate(imports):
        base=0x600+i*0x400;value=dll.encode()+b'\0';raw[base:base+len(value)]=value
        struct.pack_into('<IIIII',raw,0x400+i*20,rva(base+0x80),0,0,rva(base),rva(base+0xC0))
        for j,name in enumerate(names):
            if name==omit_import:name='INERT_Unrelated'
            offset=base+0x100+j*0x80;value=b'\0\0'+name.encode()+b'\0';raw[offset:offset+len(value)]=value
            for thunk in (base+0x80,base+0xC0):struct.pack_into('<I',raw,thunk+j*4,rva(offset))
    brand=['Buddy MFC Application','Buddy.EXE','Buddy Version 28.7'][:brands]
    artifacts={'ua1':'Mozilla/4.2 (compatible)','ua2':'Mozilla/4.3 (compatible)',
        'temp':'%s\\%dres.tmp','flash':'D:\\Tools\\Macromed\\Flash\\FlashInstall.log',
        'form':'Content-Type: application/x-www-form-urlencoded'}
    return bytes(raw)+'\0'.join(brand+[v for k,v in artifacts.items() if k!=omit]).encode('utf-16le' if wide else 'ascii')


def hit(candidate,raw):
    result=candidate.scan(raw);assert result['status'] in ('matched','no_match'),result
    return RULE in {h['rule_id'] for h in result['evidence']}


@pytest.mark.parametrize('wide',[False,True])
def test_inert_variant_encodings_and_padding(candidate,pe_bytes,wide):
    raw=inert(pe_bytes,wide=wide,brands=2)
    assert hit(candidate,raw) and hit(candidate,raw+b'SAFE UNRELATED PADDING')


@pytest.mark.parametrize('name',['HttpOpenRequestA','InternetReadFile','WriteFile','CreateProcessA','CreateMutexA','RegSetValueExA'])
def test_each_interface_is_required(candidate,pe_bytes,name):
    assert not hit(candidate,inert(pe_bytes,omit_import=name))


@pytest.mark.parametrize('name',['ua1','ua2','temp','flash','form'])
def test_each_transport_or_artifact_is_required(candidate,pe_bytes,name):
    assert not hit(candidate,inert(pe_bytes,omit=name))


def test_project_conjunction_is_required(candidate,pe_bytes):
    assert not hit(candidate,inert(pe_bytes,brands=1))


def test_generic_downloader_or_non_pe_does_not_match(candidate,pe_bytes):
    assert not hit(candidate,pe_bytes+b'HttpOpenRequestA InternetReadFile WriteFile CreateProcessA Buddy.EXE')
    assert not hit(candidate,b'%PDF-1.7\n'+inert(pe_bytes)[0x2400:])


def test_unknown_labels_and_default_admission_remain_disabled(candidate):
    meta=candidate.metadata[RULE]
    assert meta['reference_label']=='unknown'
    assert meta['enabled_by_default'] is False and meta['automatic_malware_verdict_allowed'] is False
