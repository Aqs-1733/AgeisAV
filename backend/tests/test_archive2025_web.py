"""Synthetic HTML bytes and HAR metadata only; no request or script is executed."""
from pathlib import Path
import copy
import json
import pytest
from aegisav import static_sigma, web_sigma
from aegisav.yara_engine import load_yara_engine

ROOT=Path(__file__).resolve().parents[2]
RULE='Archive_Feature_FrontierFormLure'
HOST='frontiermailservicesupdte.weebly.com'
FIELDS=['_u783834619867063179','_u579384067984577592']
TOKENS=[HOST,'acctedit.frontier.com/forgot-password','//www.weebly.com/weebly/apps/formSubmit.php',
        'method="POST"','name="'+FIELDS[0]+'"','name="'+FIELDS[1]+'"',
        'for="input-579384067984577592"','Password <span']

@pytest.fixture(scope='module')
def paired():
    p=ROOT/'rules/yara/archive2025_candidates'
    return load_yara_engine(p,p/'metadata.json'),static_sigma.load_assets(ROOT/'rules/sigma/archive2025_static')

def static_hit(paired,raw):
    y,a=paired
    expected=RULE in {h['rule_id'] for h in y.scan(raw)['evidence']}
    observed=RULE in {h['feature_set'] for h in static_sigma.analyze(raw,a)['matches']}
    assert expected==observed
    return observed

def page(tokens=TOKENS):
    return b'<!doctype html>\n'+('<!-- INERT CONTROL -->\n'.join(tokens)).encode()+b'\nINERT PADDING'*40

def test_campaign_form_conjunction_and_padding(paired):
    assert static_hit(paired,page())
    assert static_hit(paired,page()+b'UNRELATED PAGE PADDING')
    assert not static_hit(paired,b'MZ'+page()[2:])

@pytest.mark.parametrize('omitted',TOKENS)
def test_every_campaign_or_form_binding_is_required(paired,omitted):
    assert not static_hit(paired,page([v for v in TOKENS if v!=omitted]))

def test_legitimate_host_links_and_contact_forms_are_insufficient(paired):
    assert not static_hit(paired,page([v.replace(HOST,'ordinary-contact.weebly.com') for v in TOKENS]))
    assert not static_hit(paired,page(['acctedit.frontier.com/forgot-password','Password <span','method="POST"']))

def request():
    return {'method':'POST','url':'https://www.weebly.com/weebly/apps/formSubmit.php?session=DO_NOT_EXPORT',
            'headers':[{'name':'Referer','value':'https://'+HOST+'/?token=DO_NOT_EXPORT'},
                       {'name':'Cookie','value':'DO_NOT_EXPORT'},
                       {'name':'Authorization','value':'DO_NOT_EXPORT'}],
            'postData':{'mimeType':'multipart/form-data','params':[{'name':name,'value':'DO_NOT_EXPORT'} for name in FIELDS]}}

def wire(requests):
    return json.dumps({'log':{'version':'1.2','entries':[{'request':r} for r in requests]}}).encode()

def test_real_request_schema_and_no_sensitive_value_export(monkeypatch):
    def forbidden(*a,**k):pytest.fail('No network operations permitted')
    monkeypatch.setattr('socket.create_connection',forbidden)
    result=web_sigma.analyze(wire([request()]))
    assert result['status']=='matched' and len(result['matches'])==1
    assert 'DO_NOT_EXPORT' not in json.dumps(result)
    assert result['network_requests_performed'] is False
    assert result['input_authenticity_verified'] is False
    assert result['request_delivery_success_verified'] is False
    assert result['automatic_malware_verdict_allowed'] is False

@pytest.mark.parametrize('mutation',['method','destination','path','referrer','field0','field1'])
def test_all_request_conditions_and_no_host_suffix_confusion(mutation):
    r=request()
    if mutation=='method':r['method']='GET'
    elif mutation=='destination':r['url']='https://www.weebly.com.attacker.invalid/weebly/apps/formSubmit.php'
    elif mutation=='path':r['url']='https://www.weebly.com/other'
    elif mutation=='referrer':r['headers'][0]['value']='https://'+HOST+'.attacker.invalid/'
    else:del r['postData']['params'][int(mutation[-1])]
    assert web_sigma.analyze(wire([r]))['status']=='no_match'

def test_missing_referrer_or_body_is_incomplete_not_clean_and_requests_do_not_fuse():
    r=request();r.pop('postData')
    assert web_sigma.analyze(wire([r]))['status']=='incomplete'
    r=request();r['headers']=[]
    assert web_sigma.analyze(wire([r]))['status']=='incomplete'
    first=request();second=request()
    first['postData']['params']=first['postData']['params'][:1]
    second['postData']['params']=second['postData']['params'][1:]
    assert not web_sigma.analyze(wire([first,second]))['matches']
    assert web_sigma.analyze(wire([]))['status']=='not_observed'
    r=request();r['postData']={'text':'private=DO_NOT_EXPORT','mimeType':'multipart/form-data'}
    assert web_sigma.analyze(wire([r]))['status']=='incomplete'

def test_log_bounds_duplicate_fields_and_static_input_rejection():
    for data in [b'X'*(web_sigma.MAX_BYTES+1),wire([request()]*1001),b'{"log":{},"log":{}}',b'{"log":NaN}',page()]:
        with pytest.raises(ValueError):web_sigma.parse(data)
    r=request();r['postData']['params'][0]['name']='bad|\n|'+FIELDS[1]
    with pytest.raises(ValueError):web_sigma.parse(wire([r]))

def test_web_cli_is_explicit_and_keeps_output_private(tmp_path):
    from aegisav.course_sigma_cli import main
    source=tmp_path/'har.json';source.write_bytes(wire([request()]))
    output=tmp_path/'metadata.json'
    assert main(['web',str(source),'--output',str(output)])==2
    assert not output.exists()
    assert main(['--profile','archive2025_candidates','web',str(source),'--output',str(output)])==0
    assert 'DO_NOT_EXPORT' not in output.read_text()
    assert json.loads(output.read_bytes())['status']=='matched'
    assert main(['--profile','archive2025_candidates','web',str(source),'--output',str(output)])==2
