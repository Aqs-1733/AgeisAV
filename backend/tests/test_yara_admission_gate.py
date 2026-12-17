import pytest

from quality.yara_admission_gate import assess


def row(digest, label, status, source='other'):
    return {'sha256': digest, 'label': label, 'candidate_status': status, 'source_kind': source,
            'label_verified': label != 'unknown', 'split': 'confirmation'}


def test_many_auxiliary_alerts_do_not_admit_unknown_labels():
    result = assess([row(str(i), 'unknown', 'matched') for i in range(100)], representative_benign=True)
    assert not result['admit']
    assert result['counts']['unknown_label'] == 100
    assert result['independent_accuracy'] is None


def test_one_benign_alert_blocks_despite_many_verified_positives():
    result = assess([row(str(i), 'malicious', 'matched') for i in range(20)] +
                    [row('safe', 'benign', 'matched')], representative_benign=True)
    assert not result['admit'] and 'benign_control_false_positive' in result['blockers']


def test_synthetic_false_positive_is_separate_and_blocks():
    result = assess([row('safe-example', 'benign', 'matched', 'fixture')])
    assert result['counts']['fixture_fp'] == 1
    assert result['counts'].get('confirmation_fp', 0) == 0
    assert not result['admit']


def test_duplicates_do_not_inflate_counts_and_conflicts_are_rejected():
    item = row('known', 'benign', 'no_match')
    assert assess([item, item])['counts']['confirmation_tn'] == 1
    with pytest.raises(ValueError, match='Conflicting labels'):
        assess([item, row('known', 'malicious', 'matched')])


def test_resource_failure_or_missing_benign_coverage_blocks():
    result = assess([row('positive', 'malicious', 'matched'), row('safe', 'benign', 'timeout')])
    assert not result['admit']
    assert 'incomplete_candidate_scans' in result['blockers']
    assert 'representative_real_benign_coverage_pending' in result['blockers']


def test_development_and_unverified_labels_cannot_supply_positive_confirmation():
    development = dict(row('development', 'malicious', 'matched'), split='development')
    weak = dict(row('weak', 'malicious', 'matched'), label_verified=False)
    result = assess([development, weak], representative_benign=True)
    assert result['counts']['development_tp'] == 1
    assert result['counts']['unknown_label'] == 1
    assert not result['admit']


def test_full_product_timeout_does_not_count_as_a_passed_benign_file():
    from quality.yara_admission_gate import product_control_summary
    engines = {name: {'status': 'no_match'} for name in ('sha256','fuzzy','yara_x','clamav','lightgbm')}
    valid = {'id':'valid','report':{'verdict':'undetermined','engines':engines}}
    incomplete = {'id':'incomplete','report':{'verdict':'undetermined','engines':{
        **engines,'lightgbm':{'status':'timeout'}}}}
    result = product_control_summary([valid,incomplete])
    assert result['observed_alerts']==0 and result['verified_no_alerts']==1 and result['covered']==1
    assert result['status']=='completed_with_gaps' and result['coverage_gaps'][0]['id']=='incomplete'
