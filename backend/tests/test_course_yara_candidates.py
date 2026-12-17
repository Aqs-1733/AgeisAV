"""Inert token/header controls. Passing these does not establish real malware recall."""
import json
from pathlib import Path
import struct

import pytest

from aegisav.yara_engine import load_yara_engine

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / 'rules/yara/report_candidates'
CASES = json.loads((ROOT / 'quality/yara_candidate_controls.json').read_text(encoding='utf-8'))['cases']
BY_ID = {case['rule_id']: case for case in CASES}
OLD_IDS = {'PMA_Feature_Lab03_01', 'PMA_Feature_Lab03_02', 'PMA_Feature_Lab07_01',
           'PMA_Feature_Lab07_02', 'PMA_Feature_Lab07_03_EXE', 'PMA_Feature_Lab07_03_DLL',
           'Course_Feature_Extra1', 'Course_Feature_Extra3', 'Course_Feature_Extra4', 'Course_Feature_Extra5'}
NEW_IDS = {'Course_Script_BUG32_PolicySource', 'Course_Script_BossDaMajor_Launcher',
           'Course_Script_Yhzll_RunShell', 'Course_Script_PowerShell_DownloadExec',
           'Course_Script_VBS_DownloadExec', 'Course_Script_JS_DownloadExec'}
PROMOTED = {key for key in OLD_IDS if key.startswith('PMA_Feature_')}


@pytest.fixture(scope='module')
def candidate_engine():
    course = ROOT / 'rules/yara/course'
    return load_yara_engine(course, course / 'metadata.json', extra_dirs=(RULES,))


def payload(case, pe_bytes, encoding='ascii', lower=False, omit=None, embed=False, alternative=None):
    tokens = []
    for index, group in enumerate(case['groups']):
        if index == omit:
            continue
        selected = group['tokens'][:group['minimum']]
        if alternative and index == alternative[0]:
            selected = [group['tokens'][alternative[1]]]
        tokens.extend(selected)
    if lower:
        tokens = [token.lower() for token in tokens]
    if embed:
        tokens = ['prefix' + token + 'suffix' for token in tokens]
    # Null-separated strings and a synthetic header contain no script statements or executable code.
    raw = ('\0'.join(tokens) + '\0').encode(encoding)
    return (pe_bytes if case['format'] == 'pe' else b'INERT TOKEN CONTROL\n') + raw


def matched(engine, data):
    result = engine.scan(data)
    assert result['status'] in ('matched', 'no_match'), result
    return {entry['rule_id'] for entry in result['evidence']}


def test_candidate_declarations_and_provenance(candidate_engine):
    assert set(BY_ID) == OLD_IDS | NEW_IDS
    assert set(BY_ID) <= set(candidate_engine.metadata)
    for key in BY_ID:
        entry = candidate_engine.metadata[key]
        assert entry['source'] and entry['author']
        if key in PROMOTED:
            assert entry['rule_origin'] == 'course' and entry['enabled_by_default'] is True
        else:
            assert entry['rule_origin'] == 'report_candidate'
            assert entry['enabled_by_default'] is False
            assert 'pending' in entry['confidence']


@pytest.mark.parametrize('case', CASES, ids=lambda case: case['rule_id'])
@pytest.mark.parametrize('encoding,lower', [('ascii', False), ('ascii', True), ('utf-16le', False), ('utf-16le', True)])
def test_positive_encoding_and_case_controls(candidate_engine, pe_bytes, case, encoding, lower):
    assert case['rule_id'] in matched(candidate_engine, payload(case, pe_bytes, encoding, lower))


@pytest.mark.parametrize('case,index', [(case, index) for case in CASES for index in range(len(case['groups']))],
                         ids=lambda value: value['rule_id'] if isinstance(value, dict) else str(value))
def test_missing_required_feature_group_is_negative(candidate_engine, pe_bytes, case, index):
    assert case['rule_id'] not in matched(candidate_engine, payload(case, pe_bytes, omit=index))


@pytest.mark.parametrize('case', CASES, ids=lambda case: case['rule_id'])
def test_embedded_near_names_do_not_count_as_whole_tokens(candidate_engine, pe_bytes, case):
    assert case['rule_id'] not in matched(candidate_engine, payload(case, pe_bytes, embed=True))


@pytest.mark.parametrize('case,index,choice', [(case, index, choice) for case in CASES
    for index, group in enumerate(case['groups']) if group['minimum'] == 1
    for choice in range(1, len(group['tokens']))])
def test_documented_alternative_tokens(candidate_engine, pe_bytes, case, index, choice):
    assert case['rule_id'] in matched(candidate_engine, payload(case, pe_bytes, alternative=(index, choice)))


@pytest.mark.parametrize('case', CASES, ids=lambda case: case['rule_id'])
def test_format_and_pe_offset_boundaries(candidate_engine, pe_bytes, case):
    data = payload(case, pe_bytes)
    if case['format'] == 'script':
        assert case['rule_id'] not in matched(candidate_engine, pe_bytes + data)
    else:
        assert case['rule_id'] not in matched(candidate_engine, data[len(pe_bytes):])
        damaged = bytearray(data)
        struct.pack_into('<I', damaged, 0x3c, len(data) + 100)
        assert case['rule_id'] not in matched(candidate_engine, bytes(damaged))


def test_script_budget_and_inert_benign_controls(candidate_engine, pe_bytes):
    case = BY_ID['Course_Script_VBS_DownloadExec']
    data = payload(case, pe_bytes)
    assert case['rule_id'] not in matched(candidate_engine, data.ljust(1024**2 + 1, b'\0'))
    for data in (b'', pe_bytes, b'normal document', b'WScript.Shell\0Run\0',
                 b'Net.WebClient\0DownloadString\0https://example.invalid\0',
                 b'@echo off\0taskkill\0explorer.exe\0'):
        assert not matched(candidate_engine, data)
