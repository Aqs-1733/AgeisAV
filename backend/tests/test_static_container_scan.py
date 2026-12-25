"""Cross-file binding, error attribution and deduplicated parent-file totals."""
from vm.static_container_scan import scan
from vm.batch_policy import BatchTally
from test_static_container_views import archive

def detector(raw):
 y=[{'rule_id':'InertYara','rule_kind':'heuristic'}] if b'INERT_ONE INERT_TWO' in raw else []
 s=[{'feature_set':'InertSigma','rule_kind':'heuristic'}] if b'INERT_THREE' in raw else []
 return {'yara_evidence':y,'sigma_matches':s,'yara_status':'matched' if y else 'no_match',
         'sigma_status':'matched' if s else 'no_match','processing_status':'completed'}

def test_child_union_counts_one_parent_and_records_both_origins():
 raw=archive([('first',b'INERT_ONE INERT_TWO'),('second',b'INERT_THREE')])
 r=scan(raw,detector)
 assert r['yara_evidence'][0]['member_chain']==[0]
 assert r['sigma_matches'][0]['member_chain']==[1]
 tally=BatchTally(0,1);tally.add({'index':0,**r})
 assert tally.summary(True)['counts']['effective_feature_match_files']==1

def test_different_members_are_not_concatenated_to_match():
 raw=archive([('first',b'INERT_ONE'),('second',b'INERT_TWO')])
 assert not scan(raw,detector)['yara_evidence']

def test_invalid_container_is_not_reported_as_a_completed_negative():
 r=scan(b'PK\x03\x04invalid',detector)
 assert r['processing_status']=='container_inspection_gap'
 assert r['container_inspection']['gaps'][0]['reason']=='invalid_zip_directory'
