"""Evaluate exported archive reports against an explicit label manifest, without sample access."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from aegisav.evidence_audit import ENGINES, MAX_RUN, metrics, read_json, strict_json, unique_confirmation, validate_manifest


def evaluate(report_path, labels_path=None):
    with report_path.open('rb') as source:
        raw = source.read(MAX_RUN + 1)
    if len(raw) > MAX_RUN:
        raise ValueError('Report size budget exceeded')
    lines = [strict_json(line) for line in raw.splitlines()]
    if len(lines) < 2 or lines[-1].get('export_complete') is not True:
        raise ValueError('Export is incomplete')
    header, footer = lines[0], lines[-1]
    records = lines[1:-1]
    if len(records) != footer['recorded'] or len(records) > 100000:
        raise ValueError('Report count mismatch')
    labels = {}
    label_digest = None
    if labels_path:
        manifest, label_digest = read_json(labels_path)
        validate_manifest(manifest)
        if manifest.get('archive_sha256') != header['archive_sha256']:
            raise ValueError('Label manifest archive identity mismatch')
        for entry in manifest['files']:
            index = entry.get('archive_index')
            if type(index) is not int or index < 0 or index in labels:
                raise ValueError('Label manifest requires distinct archive indices')
            labels[index] = entry
    converted = {}
    engine_rows = {}
    indices = set()
    engine_statuses = {name: Counter() for name in ENGINES}
    statuses = Counter()
    for record in records:
        index = record['index']
        if type(index) is not int or index < 0 or index in indices:
            raise ValueError('Report indices must be distinct nonnegative integers')
        indices.add(index)
        statuses[record['status']] += 1
        entry = labels.get(index)
        if entry is not None and record.get('sha256') != entry['sha256']:
            raise ValueError('Label manifest member digest mismatch')
        digest = record.get('sha256')
        if not digest:
            continue
        if len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
            raise ValueError('Invalid member digest')
        row = dict(entry or {}, id=str(index), sha256=digest,
                   label=entry['label'] if entry else 'unknown',
                   split=entry['split'] if entry else 'development',
                   source_kind=entry['source_kind'] if entry else 'course',
                   group=entry['group'] if entry else 'unlabelled_archive',
                   status=record['status'], report=record.get('report', {}))
        engines = row['report'].get('engines', {})
        engine_rows[str(index)] = dict(row, split='confirmation')
        for name in ENGINES:
            engine_statuses[name][engines.get(name, {}).get('status', 'missing')] += 1
        # Keep an observed alert, but abstain on a negative with any applicable engine missing.
        if (row['status'] == 'completed' and row['report']['verdict'] not in ('malicious', 'suspicious')
                and any(engines.get(name, {}).get('status') not in
                        ('matched', 'no_match', 'not_applicable') for name in ENGINES)):
            row['status'] = 'incomplete'
        converted[str(index)] = row
    if labels.keys() - indices:
        raise ValueError('Label manifest contains unscanned member indices')
    development = unique_confirmation({'rows': {
        key: dict(row, split='confirmation') for key, row in converted.items()}})
    confirmation = unique_confirmation({'rows': converted})
    known = {key: row for key, row in development.items() if row['label'] != 'unknown'}
    engine_unique = unique_confirmation({'rows': engine_rows})
    return {
        'schema': 1, 'report_sha256': hashlib.sha256(raw).hexdigest(),
        'archive_sha256': header['archive_sha256'], 'labels_sha256': label_digest,
        'label_source': 'operator_supplied' if labels_path else 'unlabelled',
        'recorded': len(records), 'status_counts': statuses,
        'coverage_gaps': footer.get('coverage_gaps'), 'traversal_complete': footer.get('traversal_complete'),
        'unique_digest_records': len(development), 'known_label_records': len(known),
        'engine_statuses': engine_statuses,
        'descriptive_metrics': metrics(development, 'product'),
        'confirmation_metrics': metrics(confirmation, 'product'),
        'per_engine_metrics': {
            name: metrics({key: row for key, row in engine_unique.items()
                           if row['report'].get('engines', {}).get(name, {}).get('status') != 'not_applicable'}, name)
            for name in ENGINES},
        'group_metrics': {group: metrics({key: row for key, row in development.items() if row['group'] == group},
                                        'product') for group in sorted({row['group'] for row in known.values()})},
        'interpretation': 'Labels and confirmation roles require independent verification. Unknown labels are excluded. '
                          'Negative results with missing applicable engines abstain. Development results describe observed files.',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('--labels', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    result = evaluate(args.report, args.labels)
    with args.output.open('x', encoding='utf-8') as output:
        json.dump(result, output, ensure_ascii=False, indent=2)
        output.write('\n')


if __name__ == '__main__':
    main()
