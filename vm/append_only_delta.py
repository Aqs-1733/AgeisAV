"""Verify append-only rule changes and conservatively join cached/fresh evidence.

This is static benchmark bookkeeping. It does not access or execute samples.
Changed old rule bodies, metadata, static recipes or runtime source invalidate reuse.
"""
from pathlib import Path
import hashlib,json,re

def digest(data):return hashlib.sha256(data).hexdigest()

def verify_append_only(old_root,new_root,old_manifest,new_names):
    old_root=Path(old_root);new_root=Path(new_root);new_names=set(new_names)
    checked=0
    for name,sha in old_manifest.items():
        old=old_root/name
        if name.startswith(('backend/aegisav/','vm/')) and name.endswith('.py') or name.startswith('rules/yara/') and name.endswith('.yar') or name.startswith('rules/sigma/') and name.endswith('.yml'):
            assert digest(old.read_bytes())==sha,'Unverified baseline source '+name
            assert digest((new_root/name).read_bytes())==sha,'Changed baseline source '+name
            if name.endswith('.yar'):
                assert not re.search(rb'(?m)^\s*(?:global\s+(?:private\s+)?|private\s+global\s+)rule\b',old.read_bytes()),'Global rules require a full scan'
            checked+=1
        elif name.startswith('rules/yara/') and name.endswith('/metadata.json'):
            assert digest(old.read_bytes())==sha
            before={r['rule_id']:r for r in json.loads(old.read_bytes())}
            after={r['rule_id']:r for r in json.loads((new_root/name).read_bytes())}
            assert all(after.get(key)==value for key,value in before.items()),'Changed baseline metadata '+name
            assert set(after)-set(before)<=new_names,'Unplanned appended metadata '+name
            checked+=1
        elif name.startswith('rules/sigma/') and name.endswith('/features.json'):
            assert digest(old.read_bytes())==sha
            before=json.loads(old.read_bytes());after=json.loads((new_root/name).read_bytes())
            a={r['feature_set']:r for r in before['recipes']};b={r['feature_set']:r for r in after['recipes']}
            assert all(b.get(key)==value for key,value in a.items()),'Changed baseline recipe '+name
            assert set(b)-set(a)<=new_names,'Unplanned appended recipe '+name
            assert all(after['source_assets'].get(key)==value for key,value in before['source_assets'].items())
            checked+=1
    assert checked>0
    return {'baseline_source_assets_verified':checked,'old_rule_metadata_and_recipes_unchanged':True,
            'global_rules_present':False,'new_rule_names':sorted(new_names),
            'method':'baseline evidence reused only with unchanged rule/runtime sources, identical member digests and fresh whole-profile comparison controls'}

def merge_evidence(baseline,fresh):
    for key in ('index','sha256','size_bytes','file_format'):
        assert baseline[key]==fresh[key],'Delta original identity mismatch'
    result={**fresh}
    for key in ('yara_evidence','sigma_matches'):
        unique={}
        for item in [*baseline.get(key,[]),*fresh.get(key,[])]:
            unique[json.dumps(item,sort_keys=True)]=dict(item)
        result[key]=list(unique.values())
    result['yara_status']='matched' if result['yara_evidence'] else fresh.get('yara_status','incomplete')
    result['sigma_status']='matched' if result['sigma_matches'] else fresh.get('sigma_status','incomplete')
    result['baseline_processing_status']=baseline['processing_status']
    result['fresh_delta_processing_status']=fresh['processing_status']
    if fresh['processing_status']=='completed' and baseline['processing_status']!='completed':
        result['processing_status']=baseline['processing_status']
    result['baseline_evidence_reused']=True
    result['fresh_delta_rule_ids']=sorted({r['rule_id'] for r in fresh.get('yara_evidence',[])})
    result['fresh_delta_sigma_features']=sorted({r['feature_set'] for r in fresh.get('sigma_matches',[])})
    if 'direct_parent_flags' in baseline or 'direct_parent_flags' in fresh:
        a=baseline.get('direct_parent_flags',{});b=fresh.get('direct_parent_flags',{})
        result['direct_parent_flags']={key:bool(a.get(key) or b.get(key)) for key in a.keys()|b.keys()}
    return result
