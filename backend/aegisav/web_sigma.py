"""Read a bounded HAR 1.2 request subset. Never fetch URLs or execute page content.

Only method, host, path, referrer host and posted field NAMES become Sigma
events. Cookies, authorization headers, URL queries and parameter VALUES are
not exported. Input authenticity and successful delivery are not inferred.
"""
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlsplit, unquote_to_bytes

from .behavior import condition, selector

ASSETS = Path(__file__).resolve().parents[2] / 'rules/sigma/archive2025_web'
MAX_BYTES = 4 * 1024**2


def load_rules(root=ASSETS):
    import yaml
    manifest = json.loads((root / 'manifest.json').read_bytes())
    if {r['file'] for r in manifest['rules']} != {p.name for p in root.glob('*.yml')}:
        raise ValueError('Unlisted or missing web Sigma rule')
    rules = []
    for row in manifest['rules']:
        path = root / row['file']
        if path.parent != root or path.suffix != '.yml':
            raise ValueError('Invalid web Sigma asset path')
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != row['sha256']:
            raise ValueError('Web Sigma integrity failed')
        rule = yaml.safe_load(raw)
        if rule['logsource'] != {'product': 'aegisav', 'category': 'web_request'}:
            raise ValueError('Unsupported web Sigma log source')
        rules.append(rule)
    if not rules or len({r['id'] for r in rules}) != len(rules):
        raise ValueError('Empty or duplicate web Sigma rules')
    return rules


def _url(value):
    if not isinstance(value, str) or len(value) > 4096 or re.search(r'[\x00-\x20\x7f]', value):
        raise ValueError('Invalid request URL')
    parsed = urlsplit(value)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or len(parsed.path) > 1024:
        raise ValueError('Expected an absolute HTTP URL')
    return parsed.hostname.rstrip('.').casefold(), parsed.path or '/'


def _query_names(value):
    """Export parameter names only; never query values or entire query strings."""
    query=urlsplit(value).query
    parts=query.split('&') if query else []
    if len(parts)>128:raise ValueError('Query field count limit')
    names=set()
    for part in parts:
        raw=part.split('=',1)[0]
        if re.search(r'%(?![0-9A-Fa-f]{2})',raw):raise ValueError('Invalid query field encoding')
        try:name=unquote_to_bytes(raw.replace('+',' ')).decode('ascii')
        except UnicodeError:continue
        if re.fullmatch(r'[A-Za-z0-9_.\[\]-]{1,128}',name):names.add(name)
    return '\n'.join('|'+name+'|' for name in sorted(names))


def parse(data):
    if not isinstance(data, bytes) or len(data) > MAX_BYTES:
        raise ValueError('Web log exceeds 4 MiB')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate web JSON field')
            result[key] = value
        return result
    def reject(value):
        raise ValueError('Non-finite web JSON value')
    try:
        body = json.loads(data.decode('utf-8-sig'), object_pairs_hook=unique, parse_constant=reject)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError('Invalid web JSON') from error
    log = body.get('log') if isinstance(body, dict) else None
    if not isinstance(log, dict) or log.get('version') != '1.2':
        raise ValueError('Expected HAR 1.2 request metadata; static HTML is not telemetry')
    entries = log.get('entries')
    if not isinstance(entries, list) or len(entries) > 1000:
        raise ValueError('Web request count limit')
    events = []
    for index, entry in enumerate(entries):
        request = entry.get('request') if isinstance(entry, dict) else None
        if not isinstance(request, dict):
            raise ValueError('Missing HAR request')
        fields = {}
        if 'method' in request:
            method = request['method']
            if not isinstance(method, str) or not re.fullmatch('[A-Za-z]{1,16}', method):
                raise ValueError('Invalid request method')
            fields['Method'] = method.upper()
        if 'url' in request:
            fields['RequestHost'], fields['RequestPath'] = _url(request['url'])
            fields['RequestQueryKeys'] = _query_names(request['url'])
        headers = request.get('headers', [])
        if not isinstance(headers, list) or len(headers) > 256:
            raise ValueError('Header count limit')
        referrers = []
        for header in headers:
            if not isinstance(header, dict) or not isinstance(header.get('name'), str):
                raise ValueError('Invalid request header')
            if header['name'].casefold() == 'referer':
                referrers.append(header.get('value'))
        if len(referrers) == 1:
            fields['ReferrerHost'] = _url(referrers[0])[0]
        post = request.get('postData')
        if post is not None:
            if not isinstance(post, dict):
                raise ValueError('Invalid postData')
            if 'params' in post and 'text' in post:
                raise ValueError('Ambiguous postData')
            if 'params' in post:
                params = post['params']
                if not isinstance(params, list) or len(params) > 1024:
                    raise ValueError('Posted field count limit')
                names = set()
                for param in params:
                    name = param.get('name') if isinstance(param, dict) else None
                    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.\[\]-]{1,128}', name):
                        raise ValueError('Invalid posted field name')
                    names.add(name)
                fields['FormFieldNames'] = '\n'.join('|' + name + '|' for name in sorted(names))
        events.append({'request_index': index, 'fields': fields})
    return events


def analyze(data, rules=None):
    events = parse(data);rules = load_rules() if rules is None else rules
    matches = [];incomplete = 0
    for event in events:
        for rule in rules:
            values = {k: selector(v, event['fields']) for k, v in rule['detection'].items() if k != 'condition'}
            result = condition(rule['detection']['condition'], values)
            incomplete += result is None
            if result is True:
                matches.append({'rule_id': rule['id'], 'request_index': event['request_index'],
                                'evidence_kind': 'request_metadata_in_supplied_log',
                                'paired_static_feature_set': rule['x_aegisav']['paired_static_feature_set']})
    return {'schema': 1, 'engine_id': 'sigma_web',
            'status': 'not_observed' if not events else 'matched' if matches else 'incomplete' if incomplete else 'no_match',
            'matches': matches, 'events': events, 'field_incompatible_rule_request_pairs': incomplete,
            'input_source': 'har_1_2_request_subset', 'input_authenticity_verified': False,
            'request_delivery_success_verified': False, 'sensitive_values_exported': False,
            'sample_execution': False, 'network_requests_performed': False,
            'automatic_malware_verdict_allowed': False, 'independent_accuracy_evaluation': False}
