import pytest

from vm.yara_batch_gate import decide


def result(index=0, origin='feedback_candidate', rule='Self_Feature_Example', info=False):
    engines={name:{'status':'no_match'} for name in ('sha256','fuzzy','yara_x','clamav','lightgbm')}
    engines['yara_x'].update(status='matched',artifact_version='frozen',evidence=[{
        'rule_id':rule,'rule_origin':origin,'informational':info}])
    return {'index':index,'sha256':str(index),'status':'completed','report':{'sha256':str(index),'engines':engines}}


def gate(rows, controls=None, **kwargs):
    return decide(rows,expected_indices=[0],approved_rule_ids={'Self_Feature_Example'},
                  controls=controls if controls is not None else [{'status':'completed','self_yara_rule_ids':[]}],**kwargs)


def test_real_authored_match_and_clean_controls_allow_only_next_small_batch():
    assert gate([result()])['allow_next_batch']


@pytest.mark.parametrize('origin,info',[('public',False),('course',True),('feedback_candidate',True)])
def test_public_and_informational_hits_cannot_unlock_batch(origin,info):
    assert not gate([result(origin=origin,info=info)])['allow_next_batch']


def test_zero_yara_hit_but_other_engine_alerts_do_not_unlock():
    row=result();row['report']['engines']['yara_x']['evidence']=[]
    row['report']['engines']['clamav']['status']='matched'
    assert not gate([row])['allow_next_batch']


def test_one_benign_false_positive_or_timeout_blocks_next_batch():
    assert not gate([result()],controls=[{'status':'completed','self_yara_rule_ids':['Self_Feature_Example']}])['allow_next_batch']
    row=result();row['report']['engines']['lightgbm']['status']='timeout'
    assert not gate([row])['allow_next_batch']


def test_missing_results_and_blocked_rules_cannot_unlock():
    assert not gate([])['allow_next_batch']
    assert not gate([result()],blocked_rule_ids={'Self_Feature_Example'})['allow_next_batch']


def test_large_or_noncontiguous_batches_are_rejected():
    for indices in ([],[0,2],list(range(17))):
        with pytest.raises(ValueError,match='contiguous'):
            decide([],expected_indices=indices,approved_rule_ids=set(),controls=[])
