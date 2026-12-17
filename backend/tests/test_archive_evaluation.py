import hashlib
import json

import pytest

from quality.evaluate_archive_report import evaluate


def fixture_reports(tmp_path):
    rows = []
    labels = []
    for index, (label, verdict) in enumerate([
        ('malicious', 'suspicious'), ('benign', 'undetermined'),
        ('benign', 'undetermined'), ('unknown', 'suspicious'), ('benign', 'undetermined')]):
        digest = hashlib.sha256(str(1 if index == 4 else index).encode()).hexdigest()
        engines = {name: {'status': 'no_match'} for name in ('sha256', 'fuzzy', 'yara_x', 'clamav', 'lightgbm')}
        if index == 0:
            engines['clamav']['status'] = 'matched'
        if index == 2:
            engines['lightgbm']['status'] = 'unavailable'
        rows.append({'index': index, 'status': 'duplicate' if index == 4 else 'completed',
                     'sha256': digest, 'report': {'verdict': verdict, 'engines': engines}})
        labels.append({'id': str(index), 'path': f'members/{index}', 'sha256': digest,
                       'archive_index': index, 'source_kind': 'course', 'source': 'test-fixture',
                       'cohort': 'test', 'label': label, 'label_basis': 'explicit fixture label',
                       'split': 'development' if index == 3 else 'confirmation',
                       'group': f'group-{1 if index == 4 else index}'})
    archive = 'a' * 64
    report = tmp_path / 'report.jsonl'
    report.write_text('\n'.join(json.dumps(row) for row in [
        {'archive_sha256': archive}, *rows,
        {'export_complete': True, 'recorded': 5, 'coverage_gaps': 1, 'traversal_complete': True},
    ]) + '\n', encoding='utf-8')
    manifest = tmp_path / 'labels.json'
    manifest.write_text(json.dumps({'schema': 1, 'archive_sha256': archive, 'files': labels}), encoding='utf-8')
    return report, manifest


def test_unlabelled_alerts_have_no_measured_accuracy(tmp_path):
    report, _ = fixture_reports(tmp_path)
    result = evaluate(report)
    assert result['unique_digest_records'] == 4
    assert result['known_label_records'] == 0
    assert result['descriptive_metrics']['accuracy'] is None
    assert result['confirmation_metrics']['recall'] is None


def test_labelled_metrics_deduplicate_and_abstain_on_missing_engines(tmp_path):
    report, manifest = fixture_reports(tmp_path)
    result = evaluate(report, manifest)
    counts = result['confirmation_metrics']['counts']
    assert counts == {'tp': 1, 'fp': 0, 'tn': 1, 'fn': 0, 'abstain_malicious': 0,
                      'abstain_benign': 1, 'unknown_label': 0}
    assert result['confirmation_metrics']['accuracy'] == 1
    assert result['confirmation_metrics']['labelled_coverage'] == 2 / 3
    assert result['descriptive_metrics']['counts']['unknown_label'] == 1


@pytest.mark.parametrize('field,value', [('archive_sha256', 'b' * 64), ('sha256', 'c' * 64), ('archive_index', 100)])
def test_labels_are_bound_to_report_identity(tmp_path, field, value):
    report, manifest = fixture_reports(tmp_path)
    labels = json.loads(manifest.read_text())
    if field == 'archive_sha256':
        labels[field] = value
    else:
        labels['files'][0][field] = value
    manifest.write_text(json.dumps(labels), encoding='utf-8')
    with pytest.raises(ValueError):
        evaluate(report, manifest)


def test_partial_export_is_rejected(tmp_path):
    report, _ = fixture_reports(tmp_path)
    report.write_text('\n'.join(report.read_text().splitlines()[:-1]), encoding='utf-8')
    with pytest.raises(ValueError, match='incomplete'):
        evaluate(report)
