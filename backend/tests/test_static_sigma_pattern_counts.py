"""Saturating thresholds preserve YARA overlap semantics, not approximate counts."""
import pytest
import yaml
import yara_x
from aegisav import static_sigma
from experiments.build_static_sigma import recipe

def assets(source):
 name='Test_Feature_Count';item=recipe(name,source,'test-count.yar')
 rule={'title':'Inert count test','id':'00000000-0000-4000-8000-000000000001',
       'logsource':{'product':'aegisav','category':'static_file'},'detection':item['detection'],
       'x_aegisav':{'feature_set':name,'rule_kind':'heuristic'}}
 return item,([rule],{name:item})

@pytest.mark.parametrize('pattern,samples',[
 ('"AAA" ascii',[b'',b'AA',b'AAAA',b'AAAAA',b'A'*10000]),
 ('{ 41 41 41 }',[b'AAAA',b'AAAAA',b'A'*10000]),
])
def test_exact_count_threshold_and_overlaps(pattern,samples):
 body='{ strings: $uri='+pattern+'\n condition: #uri >= 3 }'
 # The builder intentionally accepts the project's multiline reviewed syntax.
 body=body.replace('strings: $uri=','strings:\n $uri=')
 _,a=assets(body);compiled=yara_x.compile('rule Test_Feature_Count '+body)
 for raw in samples:
  y=bool(yara_x.Scanner(compiled).scan(raw).matching_rules)
  s=bool(static_sigma.analyze(raw,a)['matches'])
  assert y==s

@pytest.mark.parametrize('pattern',[ '"AAA" wide','"AAA" nocase','"AAA" fullword'])
def test_unsupported_count_modifiers_are_rejected(pattern):
 with pytest.raises(ValueError):assets('{ strings:\n $uri='+pattern+'\n condition: #uri >= 3 }')

@pytest.mark.parametrize('threshold',[0,1001])
def test_unbounded_thresholds_are_rejected(threshold):
 with pytest.raises(ValueError):assets('{ strings:\n $uri="A" ascii\n condition: #uri >= '+str(threshold)+' }')
