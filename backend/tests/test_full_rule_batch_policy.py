import itertools
import random
import pytest
from aegisav import static_sigma
from vm.batch_policy import BatchTally


def row(index, kind='heuristic', status='completed', hit=True):
    return {'index': index, 'processing_status': status, 'yara_evidence': [{'rule_kind': kind}] if hit else [], 'sigma_matches': []}


def test_threshold_is_per_file_not_per_rule_and_blocks_advancement():
    tally = BatchTally(0, 10000)
    for i in range(10000):
        r = row(i, hit=i < 7999)
        if i == 0: r['yara_evidence'] *= 20
        tally.add(r)
    result = tally.summary(True)
    assert result['counts']['effective_feature_match_files'] == 7999
    assert result['state'] == 'needs_rule_review' and not result['advance_allowed']


def test_eighty_percent_needs_complete_processing_and_benign_gate():
    tally = BatchTally(10000, 10000)
    for i in range(10000): tally.add(row(10000 + i, hit=i < 8000))
    assert tally.summary(False)['state'] == 'needs_benign_validation'
    assert tally.summary(True)['advance_allowed']
    assert tally.summary(True)['independent_accuracy'] is None


@pytest.mark.parametrize('kind', ['exact_identity', 'analysis_helper', 'companion_artifact', 'teaching_artifact'])
def test_hash_and_helpers_do_not_inflate_gate(kind):
    tally = BatchTally(0, 2)
    tally.add(row(0, kind)); tally.add(row(1, kind))
    assert tally.summary(True)['effective_feature_match_rate'] == 0
    assert tally.summary(True)['counts']['any_yara_match_files'] == 2


def test_gap_uses_original_denominator_and_never_passes():
    tally = BatchTally(0, 10)
    for i in range(10): tally.add(row(i, status='timeout' if i == 9 else 'completed'))
    result = tally.summary(True)
    assert result['denominator'] == 10 and result['effective_feature_match_rate'] == .9
    assert result['state'] == 'needs_processing_review' and not result['advance_allowed']
    with pytest.raises(ValueError): tally.add(row(0))
    with pytest.raises(ValueError): tally.add(row(10))


def test_partial_and_last_short_batch_are_explicit():
    tally = BatchTally(60000, 5536)
    tally.add(row(60000))
    assert tally.summary(True)['state'] == 'scanning'
    assert tally.summary(True)['denominator'] == 5536


def test_fast_literal_search_matches_previous_regex_semantics():
    rng = random.Random(1047)
    samples = [b'', b'_TOKEN_', b'aTOKENb', b'Token\0', 'Token'.encode('utf-16le'), b'x\0Token\0', bytes(range(256)),
               b'XTokenX '*300+b' Token ', 'xTokenx '.encode('utf-16le')*300+' Token '.encode('utf-16le'),
               b'XTokenX '*300, b'a'+('Token!'.encode('utf-16le'))]
    samples += [bytes(rng.randrange(256) for _ in range(80)) for _ in range(20)]
    for ascii_enabled, wide, nocase, fullword in itertools.product([False, True], repeat=4):
        if not ascii_enabled and not wide: continue
        spec = {'kind': 'text', 'value': 'Token', 'ascii': ascii_enabled, 'wide': wide, 'nocase': nocase, 'fullword': fullword}
        expression = static_sigma._pattern(spec)
        for data in samples:
            assert static_sigma._present(spec, expression, data, data.lower()) == bool(expression.search(data))
    spec = {'kind': 'bytes', 'value': '0041ff'}
    for data in samples + [b'xx\0A\xffyy']:
        assert static_sigma._present(spec, static_sigma._pattern(spec), data) == bool(static_sigma._pattern(spec).search(data))
