"""Reject changed cache inputs and preserve incomplete inspections."""
import hashlib,json
import pytest
from vm.append_only_delta import verify_append_only,merge_evidence

def fixture_roots(tmp_path):
    old=tmp_path/'old';new=tmp_path/'new';manifest={}
    sources={'backend/aegisav/static_sigma.py':b'UNCHANGED SOURCE',
             'rules/yara/a.yar':b'rule Old {condition:true}',
             'rules/yara/metadata.json':json.dumps([{'rule_id':'Old','rule_kind':'heuristic'}]).encode(),
             'rules/sigma/a/features.json':json.dumps({'recipes':[{'feature_set':'Old','value':1}],'source_assets':{'a':'x'}}).encode()}
    for name,raw in sources.items():
        for root in (old,new):
            p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
        manifest[name]=hashlib.sha256(raw).hexdigest()
    return old,new,manifest

@pytest.mark.parametrize('name',['backend/aegisav/static_sigma.py','rules/yara/a.yar','rules/yara/metadata.json','rules/sigma/a/features.json'])
def test_changed_runtime_rule_metadata_or_recipe_rejects_reuse(tmp_path,name):
    old,new,manifest=fixture_roots(tmp_path)
    assert verify_append_only(old,new,manifest,{'New'})['old_rule_metadata_and_recipes_unchanged']
    p=new/name
    if name.endswith('metadata.json'):p.write_text('[{"rule_id":"Old","rule_kind":"exact_identity"}]')
    elif name.endswith('features.json'):p.write_text('{"recipes":[{"feature_set":"Old","value":2}],"source_assets":{"a":"x"}}')
    else:p.write_bytes(p.read_bytes()+b' CHANGED')
    with pytest.raises(AssertionError):verify_append_only(old,new,manifest,{'New'})

def row(status='completed',**changes):
    return {'index':1,'sha256':'0'*64,'size_bytes':10,'file_format':'other','processing_status':status,
            'yara_status':'no_match','sigma_status':'no_match','yara_evidence':[],'sigma_matches':[],**changes}

def test_incomplete_baseline_and_fresh_gaps_cannot_be_cleared():
    assert merge_evidence(row('container_inspection_gap'),row())['processing_status']=='container_inspection_gap'
    assert merge_evidence(row(),row('per_file_timeout'))['processing_status']=='per_file_timeout'
    with pytest.raises(AssertionError):merge_evidence(row(),row(sha256='1'*64))

def test_matches_are_deduplicated_and_provenance_is_retained():
    a={'rule_id':'Old','rule_kind':'heuristic'};b={'rule_id':'New','rule_kind':'heuristic','member_chain':[1]}
    result=merge_evidence(row(yara_evidence=[a]),row(yara_evidence=[a,b]))
    assert result['yara_evidence']==[a,b] and result['yara_status']=='matched'
    assert result['baseline_evidence_reused'] and b['member_chain']==[1]
