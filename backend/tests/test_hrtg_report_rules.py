"""HRTG reference-derived rules: inert bytes and synthetic log records only."""
from pathlib import Path
import pytest

from aegisav import behavior, static_sigma
from aegisav.yara_engine import load_yara_engine

ROOT = Path(__file__).resolve().parents[2]
TOKENS = [b'www.ixigua.com/home/52180253312', b'takeown /f', b'%windir%\\system32',
          b'cacls', b'%username%:F', b'del /s /q /f', b'RegSetValueExA']


@pytest.fixture(scope='module')
def engines():
    root = ROOT / 'rules/yara'
    return load_yara_engine(root, root / 'metadata.json',
                            extra_dirs=(root / 'course', root / 'report_candidates')), static_sigma.load_assets()


def matched(raw, engines):
    yara, sigma = engines
    y = any(e['rule_id'] == 'Course_Feature_Extra2_Hrtg' for e in yara.scan(raw)['evidence'])
    s = any(e['feature_set'] == 'Course_Feature_Extra2_Hrtg' for e in static_sigma.analyze(raw, sigma)['matches'])
    assert y == s
    return y


@pytest.mark.parametrize('encoding', ['utf-8', 'utf-16le', 'gbk'])
def test_report_title_encodings_and_complete_conjunction(pe_bytes, engines, encoding):
    title = '黑人抬棺病毒'.encode(encoding)
    raw = pe_bytes + b'\0' + title + b'\0' + b'\0'.join(TOKENS) + b'\0'
    assert matched(raw, engines)
    assert matched(raw + b'INERT UNRELATED PADDING', engines)
    assert not matched(raw.replace(title, b'BENIGN WINDOW'), engines)
    for token in TOKENS:
        assert not matched(raw.replace(token, b'UNRELATED CONTROL'), engines)
    assert not matched(b'X' * 1024 + raw[1024:], engines)


def test_generic_registry_gui_and_ownership_tools_are_insufficient(pe_bytes, engines):
    # Ordinary MFC/registry imports, ownership-tool strings, or project attribution
    # separately must not produce a sample-specific malware verdict.
    for markers in [TOKENS[-1:], TOKENS[1:6], TOKENS[:1], [b'RegCreateKeyA', b'RegSetValueExA', b'RegDeleteKeyA', b'ShellExecuteA']]:
        assert not matched(pe_bytes + b'\0'.join(markers), engines)


@pytest.mark.parametrize('suffix,image,positive,negative', [
    ('hrtg_system32_ownership_attempt', 'takeown.exe', r'takeown /f C:\Windows\system32 /r /d y', r'takeown /f C:\Temp\owned /r /d y'),
    ('hrtg_system32_acl_attempt', 'cacls.exe', r'cacls C:\Windows\system32\*.* /t /g test:F', r'cacls C:\Temp\owned /t /g test:F'),
    ('hrtg_system32_delete_attempt', 'cmd.exe', r'cmd /c del /s /q /f C:\Windows\system32\*.*', r'cmd /c del /s /q /f C:\Temp\scratch\*.*'),
])
def test_command_attempts_are_data_and_require_target(suffix, image, positive, negative):
    rule = next(r for r in behavior.load_rules(rule_profile='textbook') if r['title'].endswith(suffix))
    def check(command):
        return behavior.evaluate_rule(rule, {'event_id': 1, 'fields': {'Image': 'C:\\Windows\\System32\\' + image, 'CommandLine': command}})['status']
    assert check(positive) == 'matched'
    assert check(negative) == 'no_match'
    assert 'Hashes' not in str(rule['detection'])


def test_large_file_budget_remains_explicit(monkeypatch):
    monkeypatch.setenv('AEGISAV_LARGE_FILES', '0')
    assert static_sigma.input_limit() == 16 * 1024**2
    monkeypatch.setenv('AEGISAV_LARGE_FILES', '1')
    assert static_sigma.input_limit() == 48 * 1024**2
