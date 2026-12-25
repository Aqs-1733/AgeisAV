import json
import pytest
from aegisav import web_sigma

def har(*requests):
 return json.dumps({'log':{'version':'1.2','entries':[{'request':r} for r in requests]}}).encode()

def rules():
 return [r for r in web_sigma.load_rules() if r['x_aegisav']['paired_static_feature_set'].startswith('Archive_Feature_PdfUplcv')]

def test_query_keys_are_exact_and_values_are_never_exported():
 raw=har({'method':'GET','url':'https://example.invalid/uplcv?utm%5fterm=DO_NOT_EXPORT_SECRET&password=DO_NOT_EXPORT_SECRET'})
 event=web_sigma.parse(raw)[0]['fields']
 assert event['RequestQueryKeys']=='|password|\n|utm_term|'
 assert 'DO_NOT_EXPORT_SECRET' not in repr(event)
 assert web_sigma.analyze(raw,rules())['matches']
 for key in ['utm_terms','xutm_term','utm_term_extra']:
  assert not web_sigma.analyze(har({'method':'GET','url':'https://example.invalid/uplcv?'+key+'=value'}),rules())['matches']

def test_method_path_and_query_must_belong_to_one_request():
 assert not web_sigma.analyze(har({'method':'GET','url':'https://example.invalid/uplcv'},
    {'method':'POST','url':'https://example.invalid/other?utm_term=value'}),rules())['matches']

def test_feedproxy_rule_requires_specific_host_and_hop_shape():
 rule=next(r for r in rules() if r['x_aegisav']['paired_static_feature_set'].endswith('FeedproxyLure'))
 def check(url):return web_sigma.analyze(har({'method':'GET','url':url}),[rule])['matches']
 assert check('https://feedproxy.google.com/~r/INERT/~3/INERT/uplcv?utm_term=INERT')
 assert not check('https://example.invalid/~r/INERT/~3/INERT/uplcv?utm_term=INERT')
 assert not check('https://feedproxy.google.com/approved/uplcv?utm_term=INERT')
 assert rule['x_aegisav']['document_origin_bound'] is False
 assert rule['x_aegisav']['validation']=='unvalidated_on_real_request_telemetry'

def test_query_resource_limits_are_explicit():
 with pytest.raises(ValueError,match='count limit'):
  web_sigma.parse(har({'url':'https://example.invalid/?'+'&'.join('x'+str(i)+'=v' for i in range(129))}))
