"""Metadata-only helpers for one-pass, resumable static feature discovery.

Triage groups organize observations for a human rule author. They are neither
malware classifications nor executable Sigma/YARA detections.
"""
from collections import Counter
import hashlib
import json
import re

SCHEMA = 'aegisav-bulk-feature-review-v1'
_WEBHOOK = re.compile(r'(https?://(?:discord|discordapp)\.com/api/webhooks/[^/\s"\']+/)[A-Za-z0-9_.-]+', re.I)
_SECRET = re.compile(r'(?i)(\b(?:password|pwd|api[_-]?key|access[_-]?token)\s*=\s*)([^;,\s"\'&]+)')
_QUERY = re.compile(r'(https?://[^\s"\'<>?]+)\?[^\s"\'<>]*', re.I)


def redact(value):
    """Retain URL host/path evidence while excluding URL queries and secrets."""
    return _QUERY.sub(r'\1?<redacted>', _SECRET.sub(r'\1<redacted>',
                      _WEBHOOK.sub(r'\1<redacted>', value)))


def clean_metadata(value):
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [clean_metadata(v) for v in value]
    if isinstance(value, dict):
        return {key: clean_metadata(v) for key, v in value.items()}
    return value


def checked_seed(row, expected, source):
    """Accept only prior reviewed metadata bound to the exact original identity.

    Reused bounded metadata never proves a missing literal is absent.
    """
    if row.get('status') != 'reviewed' or not isinstance(row.get('features'), dict):
        return None
    if any(row.get(k) != expected[k] for k in ('index', 'sha256', 'size_bytes')):
        return None
    features = row['features']
    if features.get('sha256') != expected['sha256'] or features.get('size_bytes') != expected['size_bytes']:
        return None
    if features.get('sample_execution') is not False:
        return None
    return {**expected, 'status': 'reviewed', 'feature_source': 'reused_previous_static_review',
            'source_review': source, 'sample_execution': False, 'label': 'unknown',
            'literal_absence_proven': False, 'bounded_metadata': True,
            'features': clean_metadata(features),
            'bounded_literals': clean_metadata(row.get('bounded_literals', []))[:160]}


def identity(scope_raw, seeds_raw):
    return {'schema': SCHEMA, 'scope_sha256': hashlib.sha256(scope_raw).hexdigest(),
            'seeds_sha256': hashlib.sha256(seeds_raw).hexdigest()}


def triage(row):
    """Group observed static capabilities, with no inference of execution."""
    features = row.get('features', {})
    text = '\n'.join(str(s) for s in [*features.get('indicators', []),
                                    *row.get('bounded_literals', [])]).casefold()
    imports = features.get('pe', {}).get('imports', {})
    calls = {api.casefold() for values in imports.values() for api in values}
    tags = []
    for tag, names in (
        ('network_imports', {'connect', 'internetreadfile', 'httpopenrequesta', 'httpopenrequestw'}),
        ('registry_write_imports', {'regsetvalueexa', 'regsetvalueexw'}),
        ('process_imports', {'createprocessa', 'createprocessw', 'shellexecutea', 'shellexecuteexw'}),
        ('remote_memory_imports', {'writeprocessmemory', 'virtualallocex', 'createremotethread'}),
        ('keyboard_imports', {'getasynckeystate', 'getkeyboardstate', 'setwindowshookexa'}),
        ('managed_entry', {'_corexemain', '_cordllmain'}),
    ):
        if calls & names:
            tags.append(tag)
    for tag, needles in (
        ('credential_artifacts', ('login data', 'passwords_report', 'form_grabber_report', 'cookies.sqlite', 'creditcards.txt')),
        ('script_staging_literals', ('adodb.stream', 'downloadstring', 'downloadfile(', 'winexec ', 'wscript.shell')),
        ('obfuscated_eval_literal', ('eval((', 'eval(ll0(', 'eval(vf)', 'fromcharcode')),
        ('external_office_literals', ('targetmode="external"', 'mhtml:', '/relationships/oleobject')),
        ('credential_form_literals', ('type="password"', "type='password'", 'password:password')),
        ('onion_literal', ('.onion/',)),
        ('run_key_literal', ('currentversion\\run',)),
    ):
        if any(needle in text for needle in needles):
            tags.append(tag)
    raw_pdf = set(features.get('pdf_raw_markers', []))
    active = {'/JavaScript', '/JS', '/OpenAction', '/AA', '/Launch', '/EmbeddedFile',
              '/RichMedia', 'Collab.getIcon', 'util.printf', 'exportDataObject', 'app.launchURL'}
    stream_markers = {marker for stream in features.get('pdf_streams', [])
                      for marker in stream.get('markers', [])}
    if (raw_pdf | stream_markers) & active:
        tags.append('pdf_active_marker')
    elif '/URI' in raw_pdf:
        tags.append('pdf_links_without_observed_active_marker')
    if row.get('status') != 'reviewed':
        tags.append('processing_gap_not_negative')
    kind = row['file_format']
    # Module/section shapes only help split development clusters; no hash rule,
    # label, execution event or automatic malicious verdict is produced.
    modules = sorted({dll.casefold() for dll in imports})[:12]
    sections = features.get('pe', {}).get('sections', [])[:12]
    shape = '|'.join([kind, ','.join(tags) or 'no_reviewed_capability_marker',
                      ','.join(modules), ','.join(sections)])
    return {'group_key': shape, 'triage_tags': tags, 'malware_verdict': None,
            'runtime_behavior_observed': False}


class Summary:
    def __init__(self):
        self.seen = set()
        self.counts = Counter()
        self.formats = Counter()
        self.groups = {}

    def add(self, row):
        if row['index'] in self.seen:
            raise ValueError('Duplicate member identity in feature summary')
        self.seen.add(row['index'])
        self.counts['recorded'] += 1
        self.counts['reviewed' if row['status'] == 'reviewed' else 'processing_gaps'] += 1
        self.counts['reused' if row.get('feature_source') == 'reused_previous_static_review' else 'new_reads'] += 1
        self.formats[row['file_format']] += 1
        item = triage(row)
        group = self.groups.setdefault(item['group_key'], {
            'group_key': item['group_key'], 'triage_tags': item['triage_tags'],
            'file_count': 0, 'examples': [], 'malware_verdict': None,
            'runtime_behavior_observed': False})
        group['file_count'] += 1
        if len(group['examples']) < 8:
            group['examples'].append({k: row[k] for k in ('index', 'sha256', 'file_format')})

    def report(self):
        return {'counts': dict(self.counts), 'formats': dict(self.formats),
                'cluster_count': len(self.groups),
                'clusters': sorted(self.groups.values(), key=lambda g: (-g['file_count'], g['group_key'])),
                'groups_are_not_detection_rules': True, 'accuracy': None}
