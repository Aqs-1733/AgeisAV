"""Read committed scan metadata without changing a running detector or its checkpoint."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import time


def _identity(meta):
    return meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns


def _journal_state(path):
    try:
        with Path(str(path) + '-journal').open('rb') as stream:
            meta = os.fstat(stream.fileno())
            header = stream.read(28)
        return False if any(header) else (_identity(meta), header)
    except FileNotFoundError:
        return None


def committed_snapshot(path, *, attempts=100):
    """Accept only a stable rollback-mode image, then check it in memory.

    EXCLUSIVE SQLite locking retains a cleared rollback journal between commits.
    Reject active journals, WAL databases and images changing during the read.
    No SQLite connection or transaction is opened against the live file.
    """
    if sys.platform != 'linux':
        raise ValueError('Live checkpoint snapshots require the isolated Linux workflow')
    path = Path(path)
    for _ in range(attempts):
        journal = _journal_state(path)
        if journal is False or any(Path(str(path) + suffix).exists() for suffix in ('-wal', '-shm')):
            time.sleep(.05)
            continue
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
        with os.fdopen(fd, 'rb') as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 256 * 1024**2:
                raise ValueError('Expected a bounded regular scan checkpoint')
            raw = stream.read(before.st_size + 1)
            after = os.fstat(stream.fileno())
        if (_identity(before) != _identity(after) or _identity(after) != _identity(path.stat())
                or len(raw) != before.st_size or journal != _journal_state(path)
                or any(Path(str(path) + suffix).exists() for suffix in ('-wal', '-shm'))):
            time.sleep(.05)
            continue
        db = sqlite3.connect(':memory:')
        try:
            db.deserialize(raw)
            if db.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
                raise ValueError('Snapshot integrity failed')
            identity, invalid = db.execute('SELECT identity, invalid FROM metadata').fetchone()
            if invalid:
                raise ValueError('Checkpoint was invalidated')
            rows = [json.loads(row) for row, in db.execute('SELECT row_json FROM results ORDER BY member_index')]
            return {'identity': json.loads(identity), 'snapshot_sha256': hashlib.sha256(raw).hexdigest(),
                    'rows': rows}
        finally:
            db.close()
    raise ValueError('No stable committed checkpoint window; scanner was not interrupted')


def review_cases(snapshot, *, per_format=3, excluded=()):
    """Freeze disjoint development/holdout SHA sets; auxiliary alerts are weak labels."""
    if not 1 <= per_format <= 8:
        raise ValueError('Expected one to eight examples per format and split')
    seen = set(excluded)
    groups = {'pe': [], 'pdf': [], 'other': []}
    for row in snapshot['rows']:
        if row['status'] != 'completed' or row.get('sha256') in seen:
            continue
        engines = row['report']['engines']
        if engines['yara_x']['status'] != 'no_match':
            continue
        alerts = [name for name, engine in engines.items()
                  if name != 'yara_x' and engine.get('risk_signal') in ('suspicious', 'malicious')]
        if not alerts:
            continue
        kind = row.get('file_format', 'other')
        kind = kind if kind in groups else 'other'
        if len(groups[kind]) >= 2 * per_format:
            continue
        seen.add(row['sha256'])
        groups[kind].append({'index': row['index'], 'sha256': row['sha256'], 'file_format': kind,
                             'size_bytes': row.get('size_bytes'), 'auxiliary_alerts': alerts,
                             'reference_label': 'unverified_auxiliary_alert'})
    development, holdout = [], []
    for group in groups.values():
        # Interleave index order so all first examples do not automatically become development data.
        development.extend(group[::2]); holdout.extend(group[1::2])
    return {'schema': 1, 'archive_sha256': snapshot['identity']['archive'],
            'checkpoint_snapshot_sha256': snapshot['snapshot_sha256'],
            'baseline_detector': snapshot['identity']['detector'],
            'development': development, 'holdout': holdout,
            'policy': 'No automatic rule admission or malware labels; holdout bytes excluded from feature discovery'}
