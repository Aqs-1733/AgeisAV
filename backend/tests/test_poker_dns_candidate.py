from pathlib import Path
import struct
import pytest
from aegisav.yara_engine import load_yara_engine

ROOT=Path(__file__).resolve().parents[2]
RULE='Archive_Feature_PokerDnsScreen'


@pytest.fixture(scope='module')
def candidate():
    rules=ROOT/'rules/yara/batch_candidates'
    return load_yara_engine(rules,rules/'metadata.json')


def inert(pe_bytes, *, omit_import=None, omit=None, games=5, protocols=4, wide=False):
    # Deliberately inert PE headers/imports; there is no executable body.
    raw=bytearray(pe_bytes.ljust(0x2400,b'\0'))
    struct.pack_into('<IIII',raw,0x180,0x2200,0x1000,0x2200,0x200)
    struct.pack_into('<II',raw,0x100,0x1200,80)
    imports=[('GDI32.dll',['BitBlt','GetDIBits']),('iphlpapi.dll',['GetAdaptersInfo']),('WS2_32.dll',['connect','send'])]
    rva=lambda offset:offset-0x200+0x1000
    for i,(dll,names) in enumerate(imports):
        base=0x600+i*0x400
        value=dll.encode()+b'\0';raw[base:base+len(value)]=value
        struct.pack_into('<IIIII',raw,0x400+i*20,rva(base+0x80),0,0,rva(base),rva(base+0xC0))
        for j,name in enumerate(names):
            if name==omit_import:name='INERT_Unrelated'
            offset=base+0x100+j*0x80;value=b'\0\0'+name.encode()+b'\0'
            raw[offset:offset+len(value)]=value
            for thunk in (base+0x80,base+0xC0):struct.pack_into('<I',raw,thunk+j*4,rva(offset))
    paths=['GRANDGAMEH\\Poker','GRANDGAME\\Poker','MINTGAMEH\\Poker','MINTGAME\\Poker','SWEETGAME\\Poker'][:games]
    framing=['VIEW:%6ld%d','UIP1:%6ld%d','IPD1:%6ld%d','PORT:%6ld%d'][:protocols]
    commands={'dns':'interface ip set dns "%s" static %s primary','flush':'/flushdns','ipconfig':'ipconfig','proxy':'proxy.exe'}
    text='\0'.join(paths+framing+[v for k,v in commands.items() if k!=omit])
    return bytes(raw)+text.encode('utf-16le' if wide else 'ascii')


def hit(candidate,raw):
    result=candidate.scan(raw)
    assert result['status'] in ('matched','no_match'),result
    return RULE in {h['rule_id'] for h in result['evidence']}


@pytest.mark.parametrize('wide',[False,True])
def test_inert_positive_variants_padding_and_thresholds(candidate,pe_bytes,wide):
    raw=inert(pe_bytes,wide=wide,games=3,protocols=3)
    assert hit(candidate,raw) and hit(candidate,raw+b'UNRELATED SAFE PADDING')


@pytest.mark.parametrize('name',['BitBlt','GetDIBits','GetAdaptersInfo','connect','send'])
def test_each_required_interface_is_necessary(candidate,pe_bytes,name):
    assert not hit(candidate,inert(pe_bytes,omit_import=name))


@pytest.mark.parametrize('name',['dns','flush','ipconfig','proxy'])
def test_each_command_artifact_is_necessary(candidate,pe_bytes,name):
    assert not hit(candidate,inert(pe_bytes,omit=name))


def test_generic_screen_network_gaming_or_dns_alone_do_not_match(candidate,pe_bytes):
    assert not hit(candidate,inert(pe_bytes,games=2))
    assert not hit(candidate,inert(pe_bytes,protocols=2))
    assert not hit(candidate,pe_bytes+b'BitBlt GetDIBits connect send /flushdns ipconfig')
    assert not hit(candidate,b'%PDF-1.7\n'+inert(pe_bytes)[0x2400:])


def test_candidate_does_not_assert_verified_malware_or_default_admission(candidate):
    meta=candidate.metadata[RULE]
    assert meta['reference_label']=='unknown'
    assert meta['enabled_by_default'] is False and meta['automatic_malware_verdict_allowed'] is False
