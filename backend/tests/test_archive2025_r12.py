"""Inert conjunctions and hard negatives; never uses actual sample bytes."""
from pathlib import Path
import json
import pytest
from aegisav import static_sigma,web_sigma
from aegisav.yara_engine import load_yara_engine
from experiments.build_archive2025_r12 import groups
from test_archive2025_candidates import inert,hits
ROOT=Path(__file__).resolve().parents[2]
SPECS=json.loads((ROOT/'experiments/archive2025_r12_specs.json').read_bytes())
NAMES={row['name'] for row in SPECS}

@pytest.fixture(scope='module')
def assets():
    root=ROOT/'rules/yara/archive2025_candidates'
    return load_yara_engine(root,root/'metadata.json'),static_sigma.load_assets(ROOT/'rules/sigma/archive2025_static')

def control(spec,omit=None,variant=0):
    imports=[(dll,[api]) for dll,api in spec.get('imports',[])]
    raw=inert((False,[],imports)) if spec['pe'] else b'<!DOCTYPE html><html>INERT CONTROL '+b' '*256
    for n,group in enumerate(groups(spec)):
        if n==omit:continue
        value,modifiers=group[variant%len(group)]
        if variant and 'nocase' in modifiers:value=value.swapcase()
        raw+=b'\0'+value.encode('utf-16le' if 'wide' in modifiers and 'ascii' not in modifiers else 'ascii')+b'\0'
    return raw

def both(assets,raw):
    engine,static=assets
    y=hits(engine,raw)&NAMES
    s={m['feature_set'] for m in static_sigma.analyze(raw,static)['matches']}&NAMES
    assert y==s
    return y

@pytest.mark.parametrize('spec',SPECS,ids=lambda s:s['name'])
def test_each_conjunction_required_features_and_case_variants(assets,spec):
    assert spec['name'] in both(assets,control(spec))
    assert spec['name'] in both(assets,control(spec,variant=1))
    assert spec['name'] in both(assets,control(spec,variant=2))
    for n in range(len(groups(spec))):
        assert spec['name'] not in both(assets,control(spec,omit=n)),(spec['name'],n)
    assert spec['name'] in both(assets,control(spec)+b'UNRELATED INERT PADDING')

def test_ordinary_forms_and_security_research_sources_are_not_blanket_alerts(assets):
    forms=[
      b'<html><form method="post" action="https://login.microsoftonline.com/login"><input name="loginfmt"><input type="password" name="passwd"></form>Microsoft Office',
      b'<html><form method="post" action="https://accounts.google.com/login"><input name="email"><input type="password" name="password"></form>',
      b'<html><form method="post" action="/wp-login.php"><input name="log"><input type="password" name="pwd"></form>',
      b'<html><form method="post" action="https://example.invalid/login"><input name="UserName"><input type="password" name="PassWord"></form>',
      b'<html><form method="post" action="https://example.invalid/login"><input name="j_username"><input type="password" name="j_password"></form>WellsFargo',
      b'<html>Adobe help: view document. Office password is incorrect. Microsoft.',
      b'<html><form method="post" action="/signin"><input name="email"><input type="password" name="password"></form>Microsoft Office Outlook Adobe',
    ]
    for raw in forms:assert not both(assets,raw+b' '*256)
    # PE protocol markers quoted in ordinary text do not satisfy a PE guard.
    for spec in SPECS:
        if spec['pe']:assert spec['name'] not in both(assets,control(spec)[0x4000:]+b' '*256)

def test_static_sigma_remains_independent_of_yara(assets,monkeypatch):
    monkeypatch.setattr('aegisav.yara_engine.YaraEngine.scan',lambda *a,**k:pytest.fail('YARA must not generate Sigma telemetry'))
    for spec in SPECS:
        assert spec['name'] in {m['feature_set'] for m in static_sigma.analyze(control(spec),assets[1])['matches']}

def test_unquoted_attribute_boundaries_do_not_match_longer_names(assets):
    spec=next(r for r in SPECS if r['name']=='Archive_Feature_RadiantRobeWebmailPost')
    raw=control(spec,variant=2).lower()
    for before,after in [(b'method=post ',b'method=postpone '),(b'name=email\r',b'name=email_extra\r'),(b'name=passwd ',b'name=passwd_extra ')]:
        assert before in raw
        assert spec['name'] not in both(assets,raw.replace(before,after))

def test_public_derived_rules_keep_source_notices_and_no_digest_predicates(assets):
    for spec in SPECS:
        meta=assets[0].metadata[spec['name']]
        assert meta['automatic_malware_verdict_allowed'] is False and meta['reference_label']=='unknown'
        assert meta['enabled_by_default'] is False
        if spec.get('source'):assert 'GPL-2.0' in meta['license'] and meta['rule_origin']=='upstream_derived_reviewed_candidate'
    for path in (ROOT/'rules/yara/archive2025_candidates').glob('*r12.yar'):
        text=path.read_text();assert 'hash.' not in text and 'imphash' not in text

@pytest.mark.parametrize('spec',[s for s in SPECS if 'http' in s],ids=lambda s:s['name'])
def test_http_candidates_require_same_request_and_all_fields(spec):
    rules=[r for r in web_sigma.load_rules(ROOT/'rules/sigma/archive2025_web') if r['x_aegisav']['paired_static_feature_set']==spec['name']]
    assert len(rules)==1;target=spec['http']
    def request(names,host=None,method='POST'):
        return {'request':{'method':method,'url':'https://'+(host or target['host'])+target['path'],
          'headers':[],'postData':{'params':[{'name':name,'value':'DO_NOT_EXPORT'} for name in names]}}}
    def run(entries):return web_sigma.analyze(json.dumps({'log':{'version':'1.2','entries':entries}}).encode(),rules)
    result=run([request(target['fields'])]);assert result['matches']
    assert 'DO_NOT_EXPORT' not in json.dumps(result)
    assert not run([request(target['fields'],host='example.invalid')])['matches']
    assert not run([request(target['fields'],method='GET')])['matches']
    for n in range(len(target['fields'])):
        assert not run([request(target['fields'][:n]+target['fields'][n+1:])])['matches']
    if len(target['fields'])>1:
        assert not run([request(target['fields'][:1]),request(target['fields'][1:])])['matches']
    assert rules[0]['x_aegisav']['validation']=='unvalidated_on_real_request_telemetry'
