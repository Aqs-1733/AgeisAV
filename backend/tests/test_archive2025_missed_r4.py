"""Non-executable fixtures for the four reviewed missed-feature categories."""
import json
from pathlib import Path

import pytest

from aegisav import runtime_sigma, static_sigma, web_sigma
from aegisav.yara_engine import load_yara_engine
from test_archive2025_candidates import inert, hits

ROOT = Path(__file__).resolve().parents[2]
MARKERS = {
    'Archive_Feature_PowerShellKeylogMail': ['Add-Type', 'user32.dll', 'GetAsyncKeyState',
        'GetKeyboardState', 'ToUnicode', 'keylogger.txt', 'send-mailmessage', '-Attachment $Path'],
    'Archive_Feature_SaintgangCollection': [r'D:\build\saintgang.pdb', r'\FilteredPasswords.txt',
        r'\Discord\Tokens.txt', r'\FileZilla\Accounts.txt', r'C:\ProgramData\MSCenter',
        'http://f0591243.xsph.ru/receive.php?', 'http://f0591243.xsph.ru/whitelisted.txt'],
    'Archive_Feature_ExternalMhtmlOleCampaign': ['http://schemas.openxmlformats.org/package/2006/relationships',
        'http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject',
        'mhtml:https://fidlasdwdsa.online/', 'TargetMode="External"'],
    'Archive_Feature_AjaxCredentialPost': ['https://sexscape.org/post/post.php', "type: 'POST'", 'email:email',
        'password:password', 'id="password" name="pdf2"',
        'Invalid Password.! Please Enter your correct Password', 'https://logo.clearbit.com/"+my_slice'],
}


@pytest.fixture(scope='module')
def assets():
    p = ROOT / 'rules/yara/archive2025_candidates'
    return load_yara_engine(p, p / 'metadata.json'), static_sigma.load_assets(ROOT / 'rules/sigma/archive2025_static')


def raw_for(name, markers=None, wide=False):
    markers = MARKERS[name] if markers is None else markers
    if name == 'Archive_Feature_SaintgangCollection':
        return inert((False, markers, [('mscoree.dll', ['_CorExeMain'])]), wide=wide)
    return b'INERT NONEXECUTABLE FEATURE FIXTURE\n' + b'.' * 256 + '\n'.join(markers).encode('utf-16le' if wide else 'ascii')


def check(assets, raw):
    y, a = assets
    yh = hits(y, raw)
    sh = {r['feature_set'] for r in static_sigma.analyze(raw, a)['matches']}
    assert yh == sh
    return yh


@pytest.mark.parametrize('name', MARKERS)
def test_original_feature_conjunction_and_every_missing_condition(assets, name):
    assert check(assets, raw_for(name)) == {name}
    assert check(assets, raw_for(name, wide=True)) == {name}
    assert check(assets, raw_for(name) + b'INERT PADDING') == {name}
    for i in range(len(MARKERS[name])):
        assert name not in check(assets, raw_for(name, MARKERS[name][:i] + MARKERS[name][i + 1:]))


def test_ordinary_forms_external_links_mail_and_browser_paths_are_insufficient(assets):
    for name in MARKERS:
        markers = MARKERS[name][:]
        markers = [s.replace('sexscape.org', 'example.org').replace('fidlasdwdsa.online', 'example.org')
                   .replace('saintgang.pdb', 'ordinary.pdb').replace('GetAsyncKeyState', 'Write-Output') for s in markers]
        assert not check(assets, raw_for(name, markers))
    assert not check(assets, b'INERT\n' + b'UPX0 PDF /URI user32.dll mail log Login Data\n' * 20)


@pytest.mark.parametrize('feature,method,url,fields', [
    ('Archive_Feature_AjaxCredentialPost', 'POST', 'https://sexscape.org/post/post.php', ['email', 'password']),
    ('Archive_Feature_ExternalMhtmlOleCampaign', 'GET', 'https://fidlasdwdsa.online/sad3e21reas.html', []),
])
def test_http_candidates_require_actual_same_request_metadata(feature, method, url, fields):
    rule = next(r for r in web_sigma.load_rules() if r['x_aegisav']['paired_static_feature_set'] == feature)
    def wire(url=url, method=method, fields=fields):
        return json.dumps({'log': {'version': '1.2', 'entries': [{'request': {'method': method, 'url': url,
            'headers': [], 'postData': {'params': [{'name': f, 'value': 'SENSITIVE_INERT_VALUE'} for f in fields]}}}]}}).encode()
    result = web_sigma.analyze(wire(), [rule])
    assert result['matches'] and 'SENSITIVE_INERT_VALUE' not in json.dumps(result)
    assert not web_sigma.analyze(wire(url=url.replace('https://', 'https://example.org/')), [rule])['matches']
    assert not web_sigma.analyze(wire(method='DELETE'), [rule])['matches']
    for i in range(len(fields)):
        assert not web_sigma.analyze(wire(fields=fields[:i] + fields[i + 1:]), [rule])['matches']
    assert rule['x_aegisav']['validation'] == 'unvalidated_on_real_request_telemetry'


@pytest.mark.parametrize('feature,calls', [
    ('Archive_Feature_PowerShellKeylogMail', ['GetAsyncKeyState', 'GetKeyboardState', 'ToUnicode']),
    ('Archive_Feature_SaintgangCollection', ['ReadAllText', 'GetFiles', 'Copy', 'UploadFile']),
])
def test_capability_candidates_do_not_claim_execution(feature, calls):
    rules = runtime_sigma.load_rules(ROOT / 'rules/sigma/archive2025_runtime')
    rule = next(r for r in rules if r['x_aegisav']['paired_static_feature_set'] == feature)
    def wire(groups):
        return json.dumps({'schema': 'aegisav-runtime-v1',
            'processes': [{'calls': [{'api': c, 'arguments': {}} for c in group]} for group in groups]}).encode()
    assert runtime_sigma.analyze(wire([calls]), [rule])['matches']
    assert not runtime_sigma.analyze(wire([calls[:1], calls[1:]]), [rule])['matches']
    for i in range(len(calls)):
        assert not runtime_sigma.analyze(wire([calls[:i] + calls[i + 1:]]), [rule])['matches']
    assert rule['x_aegisav']['basis'] == 'static_literal_capability_candidate_only'
