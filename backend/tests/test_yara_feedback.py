import json
from pathlib import Path
import sqlite3
import sys
import zlib

import pytest

from vm.yara_feedback import committed_snapshot, review_cases
from vm.feedback_worker import features


@pytest.mark.skipif(sys.platform != 'linux', reason='Linux inode and rollback-journal snapshot workflow')
def test_live_exclusive_checkpoint_is_read_without_locking_or_mutating_it(tmp_path):
    from vm.archive_scan import Checkpoint
    path = tmp_path / 'results.sqlite3'
    identity = json.dumps({'archive': 'source', 'detector': {'rules': 'frozen'}})
    checkpoint = Checkpoint(path, identity)
    try:
        checkpoint.record({'index': 0, 'status': 'timed_out'})
        before = path.read_bytes()
        result = committed_snapshot(path)
        assert result['rows'] == [{'index': 0, 'status': 'timed_out'}]
        assert path.read_bytes() == before
        checkpoint.invalidate()
        with pytest.raises(ValueError, match='invalidated'):
            committed_snapshot(path)
    finally:
        checkpoint.close()


@pytest.mark.parametrize('suffix', ['-wal', '-shm', '-journal'])
@pytest.mark.skipif(sys.platform != 'linux', reason='Linux inode and rollback-journal snapshot workflow')
def test_active_sidecar_is_rejected(tmp_path, suffix):
    path = tmp_path / 'db'
    path.write_bytes(b'inert')
    Path(str(path)+suffix).write_bytes(b'ACTIVE')
    with pytest.raises(ValueError, match='stable'):
        committed_snapshot(path, attempts=1)


def test_review_splits_are_disjoint_by_sha_and_require_completed_auxiliary_alerts():
    rows = []
    for i in range(16):
        rows.append({'index': i, 'status': 'completed', 'sha256': str(i // 2), 'file_format': 'pdf',
                     'report': {'engines': {'yara_x': {'status': 'no_match'},
                                            'clamav': {'risk_signal': 'suspicious'}}}})
    rows.append({'index': 17, 'status': 'timed_out'})
    result = review_cases({'identity': {'archive': 'frozen', 'detector': {}},
                           'snapshot_sha256': 'snapshot', 'rows': rows}, per_format=3)
    development = {x['sha256'] for x in result['development']}
    holdout = {x['sha256'] for x in result['holdout']}
    assert len(development) == len(holdout) == 3 and not development & holdout
    assert all(x['reference_label'] == 'unverified_auxiliary_alert' for x in result['development'])


def test_pdf_inspection_decompresses_only_bounded_inert_text_and_never_executes_it():
    raw = b'%PDF-1.4\n<< /Filter /FlateDecode >>\nstream\n' + zlib.compress(b'INERT util.printf MARKER') + b'\nendstream'
    report = features(raw)
    assert report['sample_execution'] is False
    assert report['pdf_streams'][0]['markers'] == ['util.printf']
    bomb = raw.split(b'stream\n')[0] + b'stream\n' + zlib.compress(b'A' * (1024**2)) + b'\nendstream'
    assert features(bomb)['pdf_streams'][0]['status'] == 'decoded_size_limit'


def test_discovered_credential_values_are_not_exported():
    report=features(b'password=INERTSECRET;user id=INERTUSER;server=localhost;')
    text=json.dumps(report)
    assert 'INERTSECRET' not in text and 'INERTUSER' not in text
    assert 'password=<redacted>' in text
