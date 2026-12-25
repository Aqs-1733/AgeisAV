"""Sigma over actual static feature events, separate from Sysmon runtime evidence.

Only bounded literal/byte/header predicates are extracted. No YARA engine,
shell, script interpreter, document renderer or sample entry point is invoked.
"""
import hashlib
import json
from pathlib import Path
import re
import struct
from functools import lru_cache

from .behavior import condition, selector

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / 'rules/sigma/static_course'
LIMIT = 16 * 1024**2
INFORMATIONAL = {'analysis_helper', 'companion_artifact', 'teaching_artifact'}
# Reviewed Winsock ordinal names required by the paired candidate rules.
# Compatibility reference: VirusTotal/yara at 323356eed, libyara/modules/pe/pe_utils.c.
# Other DLLs and unknown ordinal names remain unresolved.
SOCKET_ORDINAL_NAMES = {4: 'connect', 16: 'recv', 19: 'send'}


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


def _pe_header(data):
    pe = _integer(data, 60, 4)
    if data[:2] != b'MZ' or pe is None or data[pe:pe + 4] != b'PE\0\0':
        return None
    count, opt_size = _integer(data, pe + 6, 2), _integer(data, pe + 20, 2)
    if count is None or not 1 <= count <= 96 or opt_size is None:
        return None
    optional = pe + 24
    magic = _integer(data, optional, 2)
    minimum = 96 if magic == 0x10b else 112 if magic == 0x20b else None
    if minimum is None or opt_size < minimum or optional + opt_size + count * 40 > len(data):
        return None
    return pe, count, opt_size, optional, magic


def _parse_imports(data):
    """Parse one bounded import table for all predicates on the same file."""
    header = _pe_header(data)
    if header is None:
        return {}
    pe, count, opt_size, optional, magic = header
    directory = optional + (96 if magic == 0x10b else 112 if magic == 0x20b else len(data))
    if directory + 16 > optional + opt_size or optional + opt_size + count * 40 > len(data):
        return {}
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
        return {}
    result = {}
    for index in range(256):
        item = offset(rva + index * 20, 20)
        if item is None or not any(data[item:item + 20]):
            break
        original, _, _, name_rva, first = struct.unpack_from('<IIIII', data, item)
        pos = offset(name_rva, 1)
        if pos is None:
            continue
        end = data.find(b'\0', pos, min(pos + 256, len(data)))
        if end < 0:
            continue
        dll_name = data[pos:end].lower()
        names, ordinals = result.setdefault(dll_name, (set(), set()))
        for entry in range(2048):
            pos = offset((original or first) + entry * width, width)
            value = _integer(data, pos, width)
            if not value:
                break
            if value & (1 << (width * 8 - 1)):
                ordinals.add(value & 0xffff)
            else:
                name = offset(value, 3)
                if name is not None:
                    end = data.find(b'\0', name + 2, min(name + 515, len(data)))
                    if end >= 0:
                        names.add(data[name + 2:end])
    return result


def _has_import(imports, dll, ordinal):
    if not isinstance(dll, str) or not dll.isascii() or not 0 < len(dll) <= 255:
        return False
    if not ((type(ordinal) is int and 0 <= ordinal <= 65535) or
            (isinstance(ordinal, str) and ordinal.isascii() and 0 < len(ordinal) <= 512)):
        return False
    key = dll.encode('ascii').lower()
    names, ordinals = imports.get(key, ((), ()))
    if type(ordinal) is int:
        return ordinal in ordinals
    return ordinal.encode('ascii') in names or (key in (b'ws2_32.dll', b'wsock32.dll')
            and any(SOCKET_ORDINAL_NAMES.get(value) == ordinal for value in ordinals))


def _ordinal(data, dll, ordinal):
    """Compatibility lookup for bounded static tests and individual callers."""
    return _has_import(_parse_imports(data), dll, ordinal)


def _pattern(spec):
    if spec['kind'] == 'bytes':
        return _cached_pattern('bytes', spec['value'])
    if spec['kind'] != 'text':
        raise ValueError('Invalid feature pattern')
    return _cached_pattern('text', spec['value'], spec['ascii'], spec['wide'], spec['nocase'], spec['fullword'])


@lru_cache(maxsize=8192)
def _cached_pattern(kind, value, ascii_enabled=False, wide_enabled=False, nocase=False, fullword=False):
    if kind == 'bytes':
        return re.compile(re.escape(bytes.fromhex(value)))
    if not value or len(value) > 4096:
        raise ValueError('Invalid feature pattern')
    variants = []
    for encoding, enabled in [('ascii', ascii_enabled), ('utf-16le', wide_enabled)]:
        if not enabled:
            continue
        raw = value.encode(encoding)
        expression = re.escape(raw)
        if fullword:
            word = b'[A-Za-z0-9_]' if encoding == 'ascii' else b'[A-Za-z0-9_]\x00'
            expression = b'(?<!' + word + b')' + expression + b'(?!' + word + b')'
        variants.append(expression)
    if not variants:
        raise ValueError('No feature encoding')
    return re.compile(b'(?:' + b'|'.join(variants) + b')', re.I if nocase else 0)


def _present(spec, expression, data, lower_data=None):
    if spec['kind'] == 'bytes':
        return bytes.fromhex(spec['value']) in data
    haystack = lower_data if spec['nocase'] else data
    if haystack is None:
        haystack = data.lower()
    for encoding, enabled in [('ascii', spec['ascii']), ('utf-16le', spec['wide'])]:
        if enabled:
            needle = spec['value'].encode(encoding)
            needle = needle.lower() if spec['nocase'] else needle
            if not spec['fullword']:
                if needle in haystack:
                    return True
                continue
            width = 1 if encoding == 'ascii' else 2
            def word_at(offset):
                if offset < 0 or offset + width > len(data):
                    return False
                value = data[offset]
                return (48 <= value <= 57 or 65 <= value <= 90 or 97 <= value <= 122 or value == 95) and (width == 1 or data[offset + 1] == 0)
            offset = 0
            for attempt in range(257):
                at = haystack.find(needle, offset)
                if at < 0:
                    break
                if not word_at(at - width) and not word_at(at + len(needle)):
                    return True
                offset = at + 1
            else:
                # Bound Python-level iteration on adversarial repeated literals.
                return bool(expression.search(data))
    return False


@lru_cache(maxsize=512)
def _required_literal_plan(feature_set, expression, definitions, pattern_names):
    """Missing one of these literals proves false even with unknown guards."""
    result=[]
    for pattern in pattern_names:
        fields={'FeatureSet':feature_set,'Pattern_'+pattern:'absent'}
        values={name:selector({field:expected},fields) for name,field,expected in definitions}
        if condition(expression,values) is False:result.append(pattern)
    return tuple(result)


def _required_literals(name,recipe):
    # Cache only immutable selector values. Mutating a caller's recipe changes
    # the cache key; unsupported selector shapes keep the original full walk.
    definitions=[]
    for key,spec in recipe['detection'].items():
        if key=='condition':continue
        if not isinstance(spec,dict) or len(spec)!=1:return ()
        field,expected=next(iter(spec.items()))
        if type(field) is not str or type(expected) is not str or '|' in field:return ()
        definitions.append((key,field,expected))
    return _required_literal_plan(name,recipe['detection']['condition'],tuple(definitions),tuple(recipe['patterns']))


def extract_events(data, recipes):
    if not isinstance(data, bytes) or len(data) > input_limit():
        raise ValueError('Static Sigma input exceeds configured 16 MiB / 48 MiB limit')
    events = []
    ordinal_cache = {}
    import_table = None
    lower_data = None
    for name, recipe in recipes.items():
        patterns = {key: _pattern(spec) for key, spec in recipe['patterns'].items()}
        fields = {'FeatureSet': name}
        required=_required_literals(name,recipe)
        ordered=(*required,*(key for key in patterns if key not in required))
        excluded=False
        for key in ordered:
            expression=patterns[key]
            spec = recipe['patterns'][key]
            if spec['kind'] == 'text' and spec['nocase'] and lower_data is None:
                lower_data = data.lower()
            fields['Pattern_' + key] = 'present' if _present(spec, expression, data, lower_data) else 'absent'
            if key in required and fields['Pattern_'+key]=='absent':
                excluded=True;break
        if excluded:
            events.append({'product':'aegisav','category':'static_file','fields':fields,
                           'guard_evaluation':'skipped_literal_conditions_exclude_match',
                           'literal_evaluation':'short_circuit_required_literal_absent',
                           'uncomputed_fields_are_unknown':True})
            continue
        literal_values = {key: selector(spec, fields) for key, spec in recipe['detection'].items()
                          if key != 'condition'}
        if condition(recipe['detection']['condition'], literal_values) is False:
            # Missing guards remain unknown. Skip parsing only when observed
            # literals already make the entire rule false under three-valued logic.
            events.append({'product': 'aegisav', 'category': 'static_file', 'fields': fields,
                           'guard_evaluation': 'skipped_literal_conditions_exclude_match'})
            continue

        def primitive(spec, depth=0):
            nonlocal import_table
            if depth > 24:
                raise ValueError('Predicate nesting limit')
            if type(spec) in (int, str):
                return spec
            op = spec['op']
            args = [primitive(x, depth + 1) for x in spec.get('args', [])]
            if op == 'size':
                return len(data)
            if op == 'count_ge' and len(args)==2:
                key,threshold=args
                if type(key) is not str or type(threshold) is not int or not 1<=threshold<=1000:
                    raise ValueError('Invalid bounded count predicate')
                pattern=recipe['patterns'][key]
                if pattern['kind']=='bytes':needle=bytes.fromhex(pattern['value'])
                elif (pattern['kind']=='text' and pattern['ascii'] and not pattern['wide']
                      and not pattern['nocase'] and not pattern['fullword']):
                    needle=pattern['value'].encode('ascii')
                else:raise ValueError('Count predicates require exact bytes or plain ASCII')
                if not needle:raise ValueError('Empty count pattern')
                offset=0
                for _ in range(threshold):
                    at=data.find(needle,offset)
                    if at<0:return False
                    offset=at+1  # YARA counts overlapping literal occurrences.
                return True
            if op in ('pe_is_pe', 'pe_machine', 'pe_section_count') and not args:
                header = _pe_header(data)
                if op == 'pe_is_pe':
                    return header is not None
                if header is None:
                    return None
                return header[1] if op == 'pe_section_count' else _integer(data, header[0] + 4, 2)
            if op == 'pe_section_name' and len(args) == 1:
                header = _pe_header(data)
                if header is None or type(args[0]) is not int or not 0 <= args[0] < header[1]:
                    return None
                offset = header[3] + header[2] + args[0] * 40
                return data[offset:offset + 8].split(b'\0', 1)[0].decode('latin-1')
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
                    if import_table is None:
                        import_table = _parse_imports(data)
                    ordinal_cache[key] = _has_import(import_table, *args)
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
