from pathlib import Path
import struct

import pytest

from aegisav.yara_engine import load_yara_engine

ROOT=Path(__file__).resolve().parents[2]
RULE='Archive_Feature_DualSectionLauncher'


@pytest.fixture(scope='module')
def candidate():
    rules=ROOT/'rules/yara/batch_candidates'
    return load_yara_engine(rules,rules/'metadata.json')


def inert(pe_bytes, *, different_sections=False, omit_dll=None, omit_path=None, wide=False):
    raw=bytearray(pe_bytes.ljust(0x2200,b'\0'))
    struct.pack_into('<H',raw,0x86,2)
    raw[0x178:0x180]=b'INERTSEC'
    struct.pack_into('<IIII',raw,0x180,0x1C00,0x1000,0x1C00,0x200)
    raw[0x1A0:0x1A8]=b'OTHERSEC' if different_sections else b'INERTSEC'
    struct.pack_into('<IIII',raw,0x1A8,0x100,0x4000,0x100,0x2000)
    imports=[('KERNEL32.dll',['DeviceIoControl']),('WS2_32.dll',['connect','send']),
             ('IPHLPAPI.dll',['GetAdaptersAddresses'])]
    struct.pack_into('<II',raw,0x100,0x1200,80)
    rva=lambda offset: offset-0x200+0x1000
    for i,(dll,names) in enumerate(imports):
        base=0x600+i*0x400
        if dll==omit_dll:names=['INERT_Unrelated']
        value=dll.encode()+b'\0';raw[base:base+len(value)]=value
        struct.pack_into('<IIIII',raw,0x400+i*20,rva(base+0x80),0,0,rva(base),rva(base+0xC0))
        for j,name in enumerate(names):
            offset=base+0x100+j*0x80;value=b'\0\0'+name.encode()+b'\0'
            raw[offset:offset+len(value)]=value
            for thunk in (base+0x80,base+0xC0):struct.pack_into('<I',raw,thunk+j*4,rva(offset))
    paths=[r'\NEOWIZ\PMang\common\PMLauncher.exe',r'\Program Files\ESTsoft\ALYac\AYLaunch.exe']
    return bytes(raw)+'\0'.join(p for i,p in enumerate(paths) if i!=omit_path).encode('utf-16le' if wide else 'ascii')


def hit(candidate,raw):
    result=candidate.scan(raw)
    assert result['status'] in ('matched','no_match'),result
    return RULE in {h['rule_id'] for h in result['evidence']}


@pytest.mark.parametrize('wide',[False,True])
def test_inert_positive_and_padding(candidate,pe_bytes,wide):
    raw=inert(pe_bytes,wide=wide)
    assert hit(candidate,raw) and hit(candidate,raw+b'UNRELATED SAFE PADDING')


@pytest.mark.parametrize('dll',['KERNEL32.dll','WS2_32.dll','IPHLPAPI.dll'])
def test_each_import_group_is_required(candidate,pe_bytes,dll):
    assert not hit(candidate,inert(pe_bytes,omit_dll=dll))


@pytest.mark.parametrize('path',[0,1])
def test_each_launcher_path_is_required(candidate,pe_bytes,path):
    assert not hit(candidate,inert(pe_bytes,omit_path=path))


def test_paths_and_apis_without_layout_do_not_match(candidate,pe_bytes):
    assert not hit(candidate,inert(pe_bytes,different_sections=True))
    raw=inert(pe_bytes)
    assert not hit(candidate,b'%PDF-1.7\n'+raw[0x2200:])
    assert not hit(candidate,pe_bytes+b'UPX0\0UPX1\0DeviceIoControl\0connect\0')


def test_candidate_keeps_unknown_labels_and_default_disabled(candidate):
    meta=candidate.metadata[RULE]
    assert meta['enabled_by_default'] is False and meta['automatic_malware_verdict_allowed'] is False
    assert meta['reference_label']=='unknown'
