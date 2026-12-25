"""Inert metadata controls for resumable, label-neutral static review."""
import copy
import pytest
from vm.bulk_feature_review import Summary, checked_seed, clean_metadata, identity, triage

def expected(index=3):
    return {'index':index, 'sha256':'a'*64, 'size_bytes':128, 'file_format':'pe'}

def reviewed(index=3):
    e=expected(index)
    return {**e, 'status':'reviewed', 'features':{
        'sha256':e['sha256'], 'size_bytes':128, 'sample_execution':False,
        'indicators':['CurrentVersion\\Run'],
        'pe':{'imports':{'WS2_32.dll':['connect']}, 'sections':['.data']}},
        'bounded_literals':[]}

def test_reuse_requires_exact_original_and_static_review_proof():
    row=reviewed();seed=checked_seed(row,expected(),'trusted-prior-review.json')
    assert seed['literal_absence_proven'] is False and seed['label']=='unknown'
    for location,key,value in [('row','sha256','b'*64),('row','index',4),('row','size_bytes',129),
                               ('features','sha256','c'*64),('features','sample_execution',True)]:
        changed=copy.deepcopy(row)
        (changed if location=='row' else changed['features'])[key]=value
        assert checked_seed(changed,expected(),'prior.json') is None
    row['status']='feature_timeout_not_negative'
    assert checked_seed(row,expected(),'prior.json') is None

def test_secrets_and_url_query_values_are_not_in_exported_metadata():
    raw={'indicators':['https://discord.com/api/webhooks/123/INERT_SECRET_TOKEN',
                       'https://example.invalid/resource?password=INERT_VALUE&x=2',
                       'access_token=INERT_ACCESS; next'], 'nested':[{'x':'pwd=INERT_PASSWORD'}]}
    result=str(clean_metadata(raw))
    for value in ('INERT_SECRET_TOKEN','INERT_VALUE','INERT_ACCESS','INERT_PASSWORD'):
        assert value not in result
    assert '/resource?' in result and '/webhooks/123/' in result

def test_capabilities_and_pdf_links_never_become_malicious_or_runtime_events():
    r=triage(reviewed())
    assert 'network_imports' in r['triage_tags'] and r['malware_verdict'] is None
    assert not r['runtime_behavior_observed']
    row={**expected(), 'file_format':'pdf', 'status':'reviewed',
         'features':{'pdf_raw_markers':['/URI'], 'pdf_streams':[]}}
    r=triage(row)
    assert r['triage_tags']==['pdf_links_without_observed_active_marker']
    assert r['malware_verdict'] is None

def test_gap_denominator_and_reuse_counts_are_explicit_and_not_negatives():
    summary=Summary();row=checked_seed(reviewed(),expected(),'prior.json');summary.add(row)
    summary.add({**expected(4), 'status':'feature_timeout_not_negative', 'feature_source':'one_pass_static_read'})
    result=summary.report()
    assert result['counts']=={'recorded':2,'reviewed':1,'reused':1,'processing_gaps':1,'new_reads':1}
    assert result['accuracy'] is None
    assert sum(g['file_count'] for g in result['clusters'])==2
    with pytest.raises(ValueError,match='Duplicate'):summary.add(row)

def test_cache_identity_pins_both_selection_and_reuse_inputs():
    assert identity(b'scope',b'first')!=identity(b'scope',b'second')
    assert identity(b'scope',b'first')!=identity(b'changed',b'first')
