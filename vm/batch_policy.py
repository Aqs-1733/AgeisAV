"""File-count batch gate; feature matches are not verified malware labels."""
from collections import Counter

INFORMATIONAL = {'analysis_helper', 'companion_artifact', 'teaching_artifact'}


def match_flags(yara_evidence, sigma_matches):
    def effective(row):
        return (not row.get('informational', False)
                and row.get('rule_kind') not in INFORMATIONAL | {'exact_identity'})
    y = any(effective(r) for r in yara_evidence)
    s = any(effective(r) for r in sigma_matches)
    return {'any_yara_match': bool(yara_evidence), 'nonhash_yara_match': y,
            'static_sigma_match': bool(sigma_matches), 'effective_static_sigma_match': s,
            'effective_feature_match': y or s,
            'identity_only_match': bool(yara_evidence) and not y and any(r.get('rule_kind') == 'exact_identity' for r in yara_evidence)}


class BatchTally:
    def __init__(self, start_index, expected_files, threshold_percent=80):
        if type(start_index) is not int or start_index < 0 or type(expected_files) is not int or not 1 <= expected_files <= 10000:
            raise ValueError('Invalid batch bounds')
        if type(threshold_percent) is not int or not 0 <= threshold_percent <= 100:
            raise ValueError('Invalid threshold')
        self.start = start_index
        self.expected = expected_files
        self.threshold = threshold_percent
        self.seen = set()
        self.counts = Counter()

    def add(self, row):
        index = row['index']
        if type(index) is not int or not self.start <= index < self.start + self.expected or index in self.seen:
            raise ValueError('Duplicate or out-of-range batch member')
        self.seen.add(index)
        self.counts['recorded'] += 1
        if row['processing_status'] != 'completed':
            self.counts['processing_gaps'] += 1
            return
        self.counts['completed'] += 1
        for key, value in match_flags(row.get('yara_evidence', []), row.get('sigma_matches', [])).items():
            self.counts[key + '_files'] += bool(value)

    def summary(self, benign_validation_passed=False):
        counts = dict(self.counts)
        hits = counts.get('effective_feature_match_files', 0)
        complete = len(self.seen) == self.expected
        threshold_met = hits * 100 >= self.threshold * self.expected
        state = ('scanning' if not complete else 'needs_processing_review' if counts.get('processing_gaps', 0)
                 else 'needs_rule_review' if not threshold_met else 'needs_benign_validation' if not benign_validation_passed
                 else 'batch_passed')
        return {'state': state, 'start_index': self.start, 'expected_files': self.expected,
                'counts': counts, 'denominator': self.expected,
                'effective_feature_match_rate': hits / self.expected,
                'threshold_percent': self.threshold, 'threshold_met': threshold_met,
                'advance_allowed': state == 'batch_passed', 'all_members_processed': complete,
                'benign_validation_passed': bool(benign_validation_passed),
                'independent_accuracy': None, 'unknown_labels_assumed_malicious': False,
                'gaps_are_not_negatives': True}
