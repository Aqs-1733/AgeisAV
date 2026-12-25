"""Compare independent feature extraction using inert PE tables, never real samples."""
import ast
import json
from pathlib import Path
import struct

import pytest

from aegisav import runtime_sigma, static_sigma
from aegisav.yara_engine import load_yara_engine
from experiments.build_static_sigma import primitive
from test_archive2025_candidates import inert, hits

ROOT = Path(__file__).resolve().parents[2]
CASES = {
    'Feedback_Feature_PingPongClient': (False,
        [r'D:\build\ping_pong\client.pdb', 'cmd.exe /C ping -w ', ' > Nul & Del '],
        [('KERNEL32.dll', ['CreateProcessA', 'GetTempFileNameA']), ('SHELL32.dll', ['ShellExecuteA']),
         ('WS2_32.dll', ['connect', 'recv'])]),
    'Archive_Feature_DualSectionLauncher': (False,
        [r'\NEOWIZ\PMang\common\PMLauncher.exe', r'\Program Files\ESTsoft\ALYac\AYLaunch.exe'],
        [('KERNEL32.dll', ['DeviceIoControl']), ('WS2_32.dll', ['connect', 'send']),
         ('IPHLPAPI.dll', ['GetAdaptersAddresses'])]),
    'Archive_Feature_PokerDnsScreen': (False,
        [r'GRANDGAMEH\Poker', r'GRANDGAME\Poker', r'MINTGAMEH\Poker',
         'interface ip set dns "%s" static %s primary', '/flushdns', 'ipconfig', 'proxy.exe',
         'VIEW:%6ld%d', 'UIP1:%6ld%d', 'IPD1:%6ld%d'],
        [('GDI32.dll', ['BitBlt', 'GetDIBits']), ('iphlpapi.dll', ['GetAdaptersInfo']),
         ('WS2_32.dll', ['connect', 'send'])]),
    'Archive_Feature_BuddyTransfer': (False,
        ['Buddy MFC Application', 'Buddy.EXE', 'Mozilla/4.2 (compatible)', 'Mozilla/4.3 (compatible)',
         r'%s\%dres.tmp', r'\Macromed\Flash\FlashInstall.log',
         'Content-Type: application/x-www-form-urlencoded'],
        [('WININET.dll', ['HttpOpenRequestA', 'InternetReadFile']),
         ('KERNEL32.dll', ['WriteFile', 'CreateProcessA', 'CreateMutexA']),
         ('ADVAPI32.dll', ['RegSetValueExA'])]),
}


def fixture(name, **kwargs):
    raw = bytearray(inert(CASES[name], **kwargs))
    if name == 'Archive_Feature_DualSectionLauncher':
        section = 0x98 + 0xe0
        struct.pack_into('<H', raw, 0x86, 2)
        raw[section + 40:section + 48] = raw[section:section + 8]
    return bytes(raw)


@pytest.fixture(scope='module')
def paired_batch():
    base = ROOT / 'rules/yara/batch_candidates'
    engine = load_yara_engine(base, base / 'metadata.json')
    rules, recipes = static_sigma.load_assets(ROOT / 'rules/sigma/archive2025_static')
    assets = ([r for r in rules if r['x_aegisav']['feature_set'] in CASES],
              {k: v for k, v in recipes.items() if k in CASES})
    return engine, assets


def compare(paired_batch, raw):
    engine, assets = paired_batch
    y = hits(engine, raw)
    s = {r['feature_set'] for r in static_sigma.analyze(raw, assets)['matches']}
    assert y == s
    return y


@pytest.mark.parametrize('name', CASES)
def test_original_conjunction_ascii_wide_and_missing_features(paired_batch, name):
    for wide in (False, True):
        assert compare(paired_batch, fixture(name, wide=wide)) == {name}
    assert not compare(paired_batch, fixture(name, markers=[]))
    for _, names in CASES[name][2]:
        for api in names:
            assert name not in compare(paired_batch, fixture(name, omit_import=api))
    for i in range(len(CASES[name][1])):
        markers = CASES[name][1][:i] + CASES[name][1][i + 1:]
        assert name not in compare(paired_batch, fixture(name, markers=markers))


def test_section_names_count_and_bounds_are_independent(paired_batch):
    name = 'Archive_Feature_DualSectionLauncher'
    original = fixture(name)
    section = 0x98 + 0xe0
    for offset, fmt, value in [(section + 40, '<Q', 0x61616161), (0x86, '<H', 1),
                                (0x86, '<H', 97), (0x3c, '<I', 0xfffffff0)]:
        raw = bytearray(original)
        struct.pack_into(fmt, raw, offset, value)
        assert name not in compare(paired_batch, bytes(raw))
    assert not compare(paired_batch, original[:section + 79])


def test_section_builder_rejects_dynamic_or_out_of_range_indices():
    for text in ('pe.sections[-1].name', 'pe.sections[96].name', 'pe.sections[filesize].name'):
        with pytest.raises(ValueError, match='Unsupported'):
            primitive(ast.parse(text, mode='eval').body)


@pytest.mark.parametrize('name', CASES)
def test_reviewed_winsock_ordinals_match_named_import_semantics(paired_batch, name):
    raw = bytearray(fixture(name))
    mapping = {'connect': 4, 'recv': 16, 'send': 19}
    for i, (dll, names) in enumerate(CASES[name][2]):
        if dll.casefold() != 'ws2_32.dll':
            continue
        base = 0x800 + i * 0x800
        for j, api in enumerate(names):
            for table in (base + 0x80, base + 0x100):
                struct.pack_into('<I', raw, table + j * 4, 0x80000000 | mapping[api])
    assert compare(paired_batch, bytes(raw)) == {name}
    assert not static_sigma._ordinal(bytes(raw), 'OTHER.dll', 'connect')
    assert not static_sigma._ordinal(bytes(raw), 'WS2_32.dll', 'Connect')


@pytest.mark.parametrize('name', CASES)
def test_behavior_candidates_require_same_process_actual_call_schema(name):
    rules = runtime_sigma.load_rules(ROOT / 'rules/sigma/archive2025_runtime')
    rule = next(r for r in rules if r['x_aegisav']['paired_static_feature_set'] == name)
    calls = [{'api': n, 'arguments': {}} for _, names in CASES[name][2] for n in names]
    def wire(processes):
        return json.dumps({'schema': 'aegisav-runtime-v1', 'processes': processes}).encode()
    assert runtime_sigma.analyze(wire([{'calls': calls}]), [rule])['matches']
    for i in range(len(calls)):
        assert not runtime_sigma.analyze(wire([{'calls': calls[:i] + calls[i + 1:]}]), [rule])['matches']
    assert not runtime_sigma.analyze(wire([{'calls': calls[:1]}, {'calls': calls[1:]}]), [rule])['matches']
    assert rule['x_aegisav']['validation'] == 'unvalidated_on_real_sample_telemetry'


def test_static_batch_extraction_never_calls_yara(paired_batch, monkeypatch):
    monkeypatch.setattr('aegisav.yara_engine.YaraEngine.scan', lambda *a, **k: pytest.fail('YARA used as telemetry'))
    result = static_sigma.analyze(fixture('Archive_Feature_BuddyTransfer'), paired_batch[1])
    assert len(result['matches']) == 1
    assert result['runtime_behavior_observed'] is False
