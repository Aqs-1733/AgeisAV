"""Sigma over actual static feature events, separate from Sysmon runtime evidence.

Only bounded literal/byte/header predicates are extracted. No YARA engine,
shell, script interpreter, document renderer or sample entry point is invoked.
"""
import hashlib
import json
from pathlib import Path
import re
import struct

from .behavior import condition, selector

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / 'rules/sigma/static_course'
LIMIT = 16 * 1024**2
INFORMATIONAL = {'analysis_helper', 'companion_artifact', 'teaching_artifact'}


def input_limit():
    from .limits import file_limit
    return file_limit()


def load_assets(root=ASSETS):
    import yaml
    manifest = json.loads((root / 'manifest.json').read_bytes())
    if {row['file'] for row in manifest['rules']} != {path.name for path in root.glob('*.yml')}:
        raise ValueError('Unlisted or missing static Sigma rule')
    raw = (root / 'features.json').read_bytes()
    if len(raw) > 2 * 1024**2 or hashlib.sha256(raw).hexdigest() != manifest['features_sha256']:
        raise ValueError('Static feature catalog integrity failed')
    catalog = json.loads(raw)
    if catalog['schema'] != 1 or len(catalog['recipes']) > 256:
        raise ValueError('Unsupported static feature catalog')
    recipes = {row['feature_set']: row for row in catalog['recipes']}
    if len(recipes) != len(catalog['recipes']):
        raise ValueError('Duplicate static feature set')
    rules = []
    for asset in manifest['rules']:
        path = root / asset['file']
        if path.parent != root or path.suffix != '.yml':
            raise ValueError('Invalid static Sigma path')
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != asset['sha256']:
            raise ValueError('Static Sigma asset integrity failed')
        rule = yaml.safe_load(raw)
        if rule['logsource'] != {'product': 'aegisav', 'category': 'static_file'}:
            raise ValueError('Static Sigma must not masquerade as a runtime log rule')
        if rule['x_aegisav']['feature_set'] not in recipes:
            raise ValueError('Unknown static feature set')
        if rule['detection'] != recipes[rule['x_aegisav']['feature_set']]['detection']:
            raise ValueError('Rule and feature catalog differ; rebuild reviewed assets')
        rules.append(rule)
    if len({r['id'] for r in rules}) != len(rules) or len(rules) != len(recipes):
        raise ValueError('Duplicate or missing static Sigma rule')
    for name, digest in catalog['source_assets'].items():
        path = ROOT / name
        if not path.resolve().is_relative_to((ROOT / 'rules/yara').resolve()):
            raise ValueError('Invalid source asset')
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError('Feature source changed; rebuild static Sigma assets')
    return rules, recipes


def _integer(data, offset, width):
    if type(offset) is not int or offset < 0 or offset + width > len(data):
        return None
    return int.from_bytes(data[offset:offset + width], 'little')


def _ordinal(data, dll, ordinal):
    """Bounded PE import-table inspection, never loading an image as code."""
    pe = _integer(data, 60, 4)
    if data[:2] != b'MZ' or pe is None or data[pe:pe + 4] != b'PE\0\0':
        return False
    count, opt_size = _integer(data, pe + 6, 2), _integer(data, pe + 20, 2)
    if count is None or not 1 <= count <= 96 or opt_size is None:
        return False
    optional = pe + 24
    magic = _integer(data, optional, 2)
    directory = optional + (96 if magic == 0x10b else 112 if magic == 0x20b else len(data))
    if directory + 16 > optional + opt_size or optional + opt_size + count * 40 > len(data):
        return False
    width = 4 if magic == 0x10b else 8
    headers = _integer(data, optional + 60, 4) or 0

    def offset(rva, length):
        if rva is None or rva < 0:
            return None
        if rva + length <= min(headers, len(data)):
            return rva
        for index in range(count):
            section = optional + opt_size + index * 40
            va = _integer(data, section + 12, 4)
            size = _integer(data, section + 16, 4)
            raw = _integer(data, section + 20, 4)
            if va is not None and size is not None and raw is not None and va <= rva and rva + length <= va + size:
                result = raw + rva - va
                return result if result + length <= len(data) else None
        return None

    rva = _integer(data, directory + 8, 4)
    if not rva:
        return False
    for index in range(256):
        item = offset(rva + index * 20, 20)
        if item is None or not any(data[item:item + 20]):
            return False
        original, _, _, name_rva, first = struct.unpack_from('<IIIII', data, item)
        pos = offset(name_rva, 1)
        if pos is None:
            continue
        end = data.find(b'\0', pos, min(pos + 256, len(data)))
        if end < 0 or data[pos:end].lower() != dll.encode('ascii').lower():
            continue
        for entry in range(2048):
            pos = offset((original or first) + entry * width, width)
            value = _integer(data, pos, width)
            if not value:
                return False
            if value & (1 << (width * 8 - 1)) and value & 0xffff == ordinal:
                return True
        return False
    return False


def _pattern(spec):
    if spec['kind'] == 'bytes':
        return re.compile(re.escape(bytes.fromhex(spec['value'])))
    if spec['kind'] != 'text' or not spec['value'] or len(spec['value']) > 4096:
        raise ValueError('Invalid feature pattern')
    variants = []
    for encoding, enabled in [('ascii', spec['ascii']), ('utf-16le', spec['wide'])]:
        if not enabled:
            continue
        raw = spec['value'].encode(encoding)
        expression = re.escape(raw)
        if spec['fullword']:
            word = b'[A-Za-z0-9_]' if encoding == 'ascii' else b'[A-Za-z0-9_]\x00'
            expression = b'(?<!' + word + b')' + expression + b'(?!' + word + b')'
        variants.append(expression)
    if not variants:
        raise ValueError('No feature encoding')
    return re.compile(b'(?:' + b'|'.join(variants) + b')', re.I if spec['nocase'] else 0)


def extract_events(data, recipes):
    if not isinstance(data, bytes) or len(data) > input_limit():
        raise ValueError('Static Sigma input exceeds configured 16 MiB / 48 MiB limit')
    events = []
    ordinal_cache = {}
    for name, recipe in recipes.items():
        patterns = {key: _pattern(spec) for key, spec in recipe['patterns'].items()}
        fields = {'FeatureSet': name}
        for key, expression in patterns.items():
            fields['Pattern_' + key] = 'present' if expression.search(data) else 'absent'

        def primitive(spec, depth=0):
            if depth > 24:
                raise ValueError('Predicate nesting limit')
            if type(spec) in (int, str):
                return spec
            op = spec['op']
            args = [primitive(x, depth + 1) for x in spec.get('args', [])]
            if op == 'size':
                return len(data)
            if any(x is None for x in args):
                return None
            if op in ('uint8', 'uint16', 'uint32') and len(args) == 1:
                return _integer(data, args[0], {'uint8': 1, 'uint16': 2, 'uint32': 4}[op])
            if op in ('add', 'sub', 'bitand') and len(args) == 2:
                return args[0] + args[1] if op == 'add' else args[0] - args[1] if op == 'sub' else args[0] & args[1]
            if op == 'at' and len(args) == 2:
                return bool(patterns[args[0]].match(data, args[1])) if 0 <= args[1] <= len(data) else False
            if op == 'pe_imports' and len(args) == 2:
                key = tuple(args)
                if key not in ordinal_cache:
                    ordinal_cache[key] = _ordinal(data, *args)
                return ordinal_cache[key]
            if op in ('eq', 'ne', 'lt', 'le', 'gt', 'ge') and len(args) == 2:
                a, b = args
                if op == 'eq': return a == b
                if op == 'ne': return a != b
                if op == 'lt': return a < b
                if op == 'le': return a <= b
                if op == 'gt': return a > b
                return a >= b
            raise ValueError('Unsupported static predicate')

        for key, spec in recipe['predicates'].items():
            fields[key] = 'present' if primitive(spec) is True else 'absent'
        events.append({'product': 'aegisav', 'category': 'static_file', 'fields': fields})
    return events


def analyze(data, assets=None):
    rules, recipes = assets if assets is not None else load_assets()
    events = extract_events(data, recipes)
    by_feature = {event['fields']['FeatureSet']: event for event in events}
    matches = []
    for rule in rules:
        extra = rule['x_aegisav']
        fields = by_feature[extra['feature_set']]['fields']
        values = {key: selector(spec, fields) for key, spec in rule['detection'].items() if key != 'condition'}
        if condition(rule['detection']['condition'], values) is True:
            matches.append({'rule_id': rule['id'], 'feature_set': extra['feature_set'],
                            'rule_kind': extra['rule_kind'], 'informational': extra['rule_kind'] in INFORMATIONAL})
    return {'schema': 1, 'engine_id': 'sigma_static', 'status': 'matched' if matches else 'no_match',
            'matches': matches, 'events': events, 'sample_execution': False,
            'runtime_behavior_observed': False, 'independent_accuracy_evaluation': False,
            'automatic_malware_verdict_allowed': False}
