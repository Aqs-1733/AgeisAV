"""Conservative evidence gate: unknown labels and synthetic-only evidence cannot admit a rule."""
from collections import Counter


def product_control_summary(rows):
    """An absent alert with an engine timeout is an abstention, never a passed negative."""
    required = {'sha256', 'fuzzy', 'yara_x', 'clamav', 'lightgbm'}
    gaps = []; covered = 0; no_alert = 0; alerts = 0
    for row in rows:
        report = row['report']; engines = report.get('engines', {})
        alert = report.get('verdict') in ('malicious', 'suspicious')
        alerts += alert
        complete = (report.get('status') is None and set(engines) == required
                    and all(e.get('status') in ('matched', 'no_match', 'not_applicable') for e in engines.values()))
        if not complete:
            gaps.append({'id': row['id'], 'status': report.get('status'),
                         'engines': {name: e.get('status') for name, e in engines.items()}})
        else:
            covered += 1; no_alert += not alert
    return {'recorded': len(rows), 'covered': covered, 'verified_no_alerts': no_alert,
            'observed_alerts': alerts, 'coverage_gaps': gaps,
            'status': 'finished' if not gaps else 'completed_with_gaps'}


def assess(rows, *, representative_benign=False):
    counts = Counter()
    seen = {}
    for row in rows:
        if row['sha256'] in seen:
            if seen[row['sha256']] != row['label']:
                raise ValueError('Conflicting labels for one digest')
            continue
        seen[row['sha256']] = row['label']
        status = row['candidate_status']
        source = row['source_kind']
        if status not in ('matched', 'no_match'):
            counts['coverage_gaps'] += 1
            continue
        label = row['label']
        if label == 'unknown' or (source != 'fixture' and row.get('label_verified') is not True):
            counts['unknown_label'] += 1
            continue
        if label not in ('benign', 'malicious'):
            raise ValueError('Invalid label')
        prefix = ('fixture_' if source == 'fixture' else
                  'confirmation_' if row.get('split') == 'confirmation' else 'development_')
        counts[prefix + ('tp' if status == 'matched' else 'fn') if label == 'malicious'
               else prefix + ('fp' if status == 'matched' else 'tn')] += 1
    blockers = []
    if counts['confirmation_fp'] or counts['fixture_fp'] or counts['development_fp']:
        blockers.append('benign_control_false_positive')
    if counts['coverage_gaps']:
        blockers.append('incomplete_candidate_scans')
    if not counts['confirmation_tp']:
        blockers.append('no_independently_verified_positive_confirmation')
    if not representative_benign:
        blockers.append('representative_real_benign_coverage_pending')
    return {'admit': not blockers, 'blockers': blockers, 'counts': dict(counts),
            'independent_accuracy': None,
            'interpretation': 'Observed zero false positives is a gate, not a guarantee for all benign files; '
                              'fixture and weak-label results cannot establish independent accuracy.'}
