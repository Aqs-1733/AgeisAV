"""Textbook feature controls; real-original validation is recorded separately in the VM."""
import json
from pathlib import Path
import struct

import pytest

from aegisav.yara_engine import load_yara_engine
from test_course_yara_candidates import matched, payload

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / 'rules/yara/course'
CASES = json.loads((ROOT / 'quality/textbook_yara_controls.json').read_text(encoding='utf-8'))['cases']
EXPECTED = {'PMA_Feature_Lab06_CommandPage', 'PMA_Feature_Lab09_XPSService', 'PMA_Feature_Lab09_DllJob',
            'PMA_Feature_Lab10_FirewallDriver', 'PMA_Feature_Lab10_DriverDropper', 'PMA_Feature_Lab10_ProcessHelper',
            'PMA_Feature_Lab11_GinaInstall', 'PMA_Feature_Lab11_AppInitMail', 'PMA_Feature_Lab11_CisvcPatch',
            'PMA_Feature_Lab12_Keylogger', 'PMA_Feature_Lab12_Updater', 'PMA_Feature_Lab14_PngDownloader',
            'PMA_Feature_Lab14_TenfourPipe', 'PMA_Feature_Lab14_Autobat'}


@pytest.fixture(scope='module')
def textbook_engine():
    return load_yara_engine(RULES, RULES / 'metadata.json')


def test_distinct_rules_have_provenance_and_stated_scope(textbook_engine):
    assert {case['rule_id'] for case in CASES} == EXPECTED
    assert EXPECTED <= set(textbook_engine.metadata)
    for key in EXPECTED:
        entry = textbook_engine.metadata[key]
        assert entry['rule_origin'] == 'course'
        assert entry['source_sfx_sha256'] == '704138bec89cf9e7f00fbce100dbc09cf133d16dc0203806392f0e153c43c68c'
        assert entry['samples'] and entry['limitations']


@pytest.mark.parametrize('case', CASES, ids=lambda value: value['rule_id'])
@pytest.mark.parametrize('encoding,lower', [('ascii', False), ('ascii', True), ('utf-16le', False), ('utf-16le', True)])
def test_textbook_feature_positive_variants(textbook_engine, pe_bytes, case, encoding, lower):
    raw = payload(case, pe_bytes, encoding, lower)
    assert case['rule_id'] in matched(textbook_engine, raw)
    assert case['rule_id'] in matched(textbook_engine, raw + b'UNRELATED INERT PADDING')


@pytest.mark.parametrize('case,index', [(case, index) for case in CASES for index in range(len(case['groups']))])
def test_textbook_missing_required_group_is_negative(textbook_engine, pe_bytes, case, index):
    assert case['rule_id'] not in matched(textbook_engine, payload(case, pe_bytes, omit=index))


@pytest.mark.parametrize('case', CASES, ids=lambda value: value['rule_id'])
def test_textbook_requires_bounded_pe_header(textbook_engine, pe_bytes, case):
    raw = payload(case, pe_bytes)
    assert case['rule_id'] not in matched(textbook_engine, raw[len(pe_bytes):])
    changed = bytearray(raw)
    struct.pack_into('<I', changed, 0x3c, 0xFFFFFFFF)
    assert case['rule_id'] not in matched(textbook_engine, bytes(changed))


def test_textbook_rules_do_not_treat_generic_apis_as_malicious(textbook_engine, pe_bytes):
    text = '\0'.join(('CreateServiceA', 'StartServiceA', 'MapViewOfFile', 'CreateRemoteThread',
                       'SetWindowsHookExA', 'GetUserNameA', 'GetCurrentHwProfileA'))
    for raw in (pe_bytes, pe_bytes + text.encode(), b'plain teaching notes'):
        assert not matched(textbook_engine, raw)
