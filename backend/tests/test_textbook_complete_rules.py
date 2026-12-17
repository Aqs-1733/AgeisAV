"""All-file textbook signatures: inert controls supplement original-file verification."""
import json
import struct
from pathlib import Path

import pytest

from aegisav.yara_engine import INFORMATIONAL_KINDS, load_yara_engine

ROOT = Path(__file__).resolve().parents[2]
CASES = json.loads((ROOT / 'quality/textbook_complete_controls.json').read_text(encoding='utf-8'))['cases']
BY_ID = {case['rule_id']: case for case in CASES}


@pytest.fixture(scope='module')
def complete_engine():
    root = ROOT / 'rules/yara/course'
    return load_yara_engine(root, root / 'metadata.json')


def control(case, pe_bytes, encoding='ascii', lower=False, omit_group=None, omit_hex=None,
            omit_ordinal=False):
    tokens = [token for i, group in enumerate(case['groups']) if i != omit_group
              for token in group['tokens'][:group['minimum']]]
    if lower:
        tokens = [value.lower() for value in tokens]
    strings = ('\0'.join(tokens) + '\0').encode(encoding)
    prefix = (pe_bytes if case['format'] in ('pe', 'mz') else b'%PDF-1.4\n' if case['format'] == 'pdf'
              else b'INERT TOKEN CONTROL\0')
    if case.get('ordinal_imports') and not omit_ordinal:
        # An inert import table: no entry point or executable instructions are added.
        prefix = bytearray(prefix.ljust(0x1000, b'\0'))
        struct.pack_into('<II', prefix, 0x180, 0xE00, 0x1000)
        struct.pack_into('<I', prefix, 0x188, 0xE00)
        struct.pack_into('<II', prefix, 0x100, 0x1200, 40)
        struct.pack_into('<IIIII', prefix, 0x400, 0x1400, 0, 0, 0x1300, 0x1500)
        imported = case['ordinal_imports'][0]
        dll = imported['dll'].encode('ascii') + b'\0'
        prefix[0x500:0x500 + len(dll)] = dll
        for offset in (0x600, 0x700):
            struct.pack_into('<II', prefix, offset, 0x80000000 | imported['ordinal'], 0)
        prefix = bytes(prefix)
    anchors = b'\0'.join(bytes.fromhex(value) for i, value in enumerate(case['hex_anchors']) if i != omit_hex)
    return prefix + strings + anchors


def hits(engine, raw):
    result = engine.scan(raw)
    assert result['status'] in ('matched', 'no_match'), result
    return {entry['rule_id']: entry for entry in result['evidence']}


def test_complete_signature_inventory_and_no_hash_fillers(complete_engine):
    assert len(CASES) == len(BY_ID) == 37
    assert set(BY_ID) <= set(complete_engine.metadata)
    source = (ROOT / 'rules/yara/course/textbook_complete.yar').read_text(encoding='utf-8')
    assert 'hash.sha256' not in source and 'filesize ==' not in source
    for case in CASES:
        assert len(case['groups']) >= 3 or len(case['hex_anchors']) >= 2 or case['kind'] == 'companion_artifact'
        assert case['samples'] and case['description']
        entry = complete_engine.metadata[case['rule_id']]
        assert entry['rule_kind'] == case['kind'] and entry['rule_origin'] == 'course'


@pytest.mark.parametrize('case', CASES, ids=lambda case: case['rule_id'])
@pytest.mark.parametrize('encoding,lower', [('ascii', False), ('ascii', True), ('utf-16le', False)])
def test_signature_positive_and_unrelated_padding(complete_engine, pe_bytes, case, encoding, lower):
    raw = control(case, pe_bytes, encoding, lower)
    assert case['rule_id'] in hits(complete_engine, raw)
    assert case['rule_id'] in hits(complete_engine, raw + b'UNRELATED SAFE PADDING')


@pytest.mark.parametrize('case,index', [(case, i) for case in CASES for i in range(len(case['groups']))])
def test_each_required_group_matters(complete_engine, pe_bytes, case, index):
    assert case['rule_id'] not in hits(complete_engine, control(case, pe_bytes, omit_group=index))


@pytest.mark.parametrize('case,index', [(case, i) for case in CASES for i in range(len(case['hex_anchors']))])
def test_byte_anchors_are_independent_requirements(complete_engine, pe_bytes, case, index):
    assert case['rule_id'] not in hits(complete_engine, control(case, pe_bytes, omit_hex=index))


@pytest.mark.parametrize('case', [case for case in CASES if case.get('ordinal_imports')])
def test_required_import_ordinal_matters(complete_engine, pe_bytes, case):
    assert case['rule_id'] not in hits(complete_engine, control(case, pe_bytes, omit_ordinal=True))


@pytest.mark.parametrize('case', [case for case in CASES if case['kind'] in INFORMATIONAL_KINDS], ids=lambda case: case['rule_id'])
def test_supporting_artifacts_have_information_flags(complete_engine, pe_bytes, case):
    match = hits(complete_engine, control(case, pe_bytes))[case['rule_id']]
    assert match['informational'] is True


def test_generic_packer_api_and_script_tokens_are_insufficient(complete_engine, pe_bytes):
    for raw in (pe_bytes, pe_bytes + b'UPX0\0UPX1\0LoadLibraryA\0GetProcAddress\0',
                b'PatchByte\0GetMnem\0', b'%PDF-1.4\n/JavaScript\nunescape', b'A' * 4096):
        assert not set(BY_ID).intersection(hits(complete_engine, raw))
