"""Translate reviewed course feature predicates into explicit static-log Sigma assets.

This is a build tool for the project's small literal/exact-byte YARA subset. It
never reads sample files, invokes a sample, or treats YARA matches as telemetry.
Unknown source syntax is an error, not an approximate translation.
"""
import ast
import fnmatch
import hashlib
import itertools
import json
from pathlib import Path
import re
import uuid


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / 'rules/sigma/static_course'


def primitive(node):
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == 'pe':
        if node.attr in ('is_pe', 'machine', 'number_of_sections'):
            return {'op': {'is_pe': 'pe_is_pe', 'machine': 'pe_machine',
                           'number_of_sections': 'pe_section_count'}[node.attr]}
        if node.attr in ('MACHINE_I386', 'MACHINE_AMD64'):
            return 0x14c if node.attr == 'MACHINE_I386' else 0x8664
    if isinstance(node, ast.Attribute) and node.attr == 'name' and isinstance(node.value, ast.Subscript):
        section = node.value
        if (isinstance(section.value, ast.Attribute) and isinstance(section.value.value, ast.Name)
                and section.value.value.id == 'pe' and section.value.attr == 'sections'
                and isinstance(section.slice, ast.Constant) and type(section.slice.value) is int
                and 0 <= section.slice.value < 96):
            return {'op': 'pe_section_name', 'args': [section.slice.value]}
    if isinstance(node, ast.Constant) and type(node.value) in (int, str):
        return node.value
    if isinstance(node, ast.Name) and node.id == 'filesize':
        return {'op': 'size'}
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.BitAnd)):
        return {'op': {ast.Add: 'add', ast.Sub: 'sub', ast.BitAnd: 'bitand'}[type(node.op)],
                'args': [primitive(node.left), primitive(node.right)]}
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        name = node.func.id
        if name in ('uint8', 'uint16', 'uint32', 'pe_imports', 'at', 'count_ge') and not node.keywords:
            return {'op': name, 'args': [primitive(x) for x in node.args]}
    raise ValueError('Unsupported source predicate: ' + ast.dump(node))


def recipe(name, block, source):
    before, condition = block.split('condition:', 1)
    condition = condition.rsplit('}', 1)[0].strip()
    patterns = {}
    declarations = re.findall(r'^\s*\$(\w+)\s*=\s*("(?:\\.|[^"\\])*"|\{[^}]*\})([^\r\n]*)', before, re.M)
    for key, value, suffix in declarations:
        modifiers = suffix.split()
        if set(modifiers) - {'ascii', 'wide', 'nocase', 'fullword'}:
            raise ValueError('Unreviewed pattern modifier')
        if value.startswith('{'):
            value = bytes.fromhex(value[1:-1]).hex()
            patterns[key] = {'kind': 'bytes', 'value': value}
        else:
            patterns[key] = {'kind': 'text', 'value': json.loads(value),
                             'ascii': 'ascii' in modifiers or 'wide' not in modifiers,
                             'wide': 'wide' in modifiers, 'nocase': 'nocase' in modifiers,
                             'fullword': 'fullword' in modifiers}
    if not patterns or len(patterns) != len(re.findall(r'^\s*\$\w+\s*=', before, re.M)):
        raise ValueError('Unreviewed pattern declaration: ' + name)

    def quantified(match):
        count, group = match.groups()
        selected = []
        for token in group.split(','):
            token = token.strip().lstrip('$')
            selected.extend(key for key in patterns if fnmatch.fnmatchcase(key, token))
        selected = list(dict.fromkeys(selected))
        count = len(selected) if count == 'all' else int(count)
        if not selected or count < 1 or count > len(selected) or len(selected) > 20:
            raise ValueError('Unsupported quantifier')
        choices = list(itertools.combinations(selected, count))
        if len(choices) > 100:
            raise ValueError('Excessive quantifier expansion')
        return '(' + ' or '.join('(' + ' and '.join('$' + key for key in choice) + ')' for choice in choices) + ')'

    def counted(match):
        key, threshold=match.groups();threshold=int(threshold)
        if key not in patterns or not 1<=threshold<=1000:
            raise ValueError('Unsupported bounded count predicate')
        spec=patterns[key]
        if spec['kind']=='text' and (not spec['ascii'] or spec['wide'] or spec['nocase'] or spec['fullword']):
            raise ValueError('Count predicates require exact bytes or plain ASCII')
        return f'count_ge("{key}",{threshold})'
    condition = re.sub(r'#(\w+)\s*>=\s*(\d+)\b', counted, condition)
    condition = re.sub(r'\ball of them\b', '(' + ' and '.join('$' + key for key in patterns) + ')', condition)
    condition = re.sub(r'\b(all|\d+) of\s*\(([^()]*)\)', quantified, condition)
    condition = re.sub(r'\$(\w+)\s+at\s+(0x[0-9a-fA-F]+|\d+)', r'at("\1",\2)', condition)
    condition = re.sub(r'\$(\w+)', r'pattern_\1', condition)
    condition = re.sub(r'\b(\d+)(KB|MB)\b', lambda m: str(int(m[1]) * (1024 if m[2] == 'KB' else 1024**2)), condition)
    condition = condition.replace('pe.imports', 'pe_imports')
    tree = ast.parse(' '.join(condition.split()), mode='eval').body
    predicates = {}
    selectors = {'scope': {'FeatureSet': name}}

    def convert(node):
        if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
            joiner = ' and ' if isinstance(node.op, ast.And) else ' or '
            return '(' + joiner.join(convert(x) for x in node.values) + ')'
        if isinstance(node, ast.Name) and node.id.startswith('pattern_'):
            key = node.id[len('pattern_'):]
            if key not in patterns:
                raise ValueError('Unknown pattern')
            field = 'Pattern_' + key
        else:
            field = 'Guard_' + str(len(predicates))
            if isinstance(node, ast.Compare) and len(node.ops) == 1:
                operators = {ast.Eq: 'eq', ast.NotEq: 'ne', ast.Gt: 'gt', ast.GtE: 'ge', ast.Lt: 'lt', ast.LtE: 'le'}
                if type(node.ops[0]) not in operators:
                    raise ValueError('Unsupported comparison')
                spec = {'op': operators[type(node.ops[0])], 'args': [primitive(node.left), primitive(node.comparators[0])]}
            else:
                spec = primitive(node)
            predicates[field] = spec
        selector = 'select_' + field
        selectors[selector] = {field: 'present'}
        return selector

    expression = 'scope and ' + convert(tree)
    return {'feature_set': name, 'source': source, 'patterns': patterns, 'predicates': predicates,
            'detection': {**selectors, 'condition': expression}}


def build():
    import yaml
    OUTPUT.mkdir(exist_ok=True)
    recipes = []
    metadata = {}
    for directory, filename in [('course', None), ('report_candidates', 'report_features.yar'),
                                ('report_candidates', 'textbook_behavior_features.yar'),
                                ('report_candidates', 'hrtg_features.yar')]:
        base = ROOT / 'rules/yara' / directory
        metadata.update({m['rule_id']: m for m in json.loads((base / 'metadata.json').read_bytes())})
        files = [base / filename] if filename else sorted(base.glob('*.yar'))
        for path in files:
            parts = re.split(r'(?m)^rule\s+(\w+)\b', path.read_text(encoding='utf-8'))
            for i in range(1, len(parts), 2):
                name, body = parts[i:i+2]
                if metadata[name].get('rule_kind') == 'exact_identity':
                    continue
                row = recipe(name, body, path.relative_to(ROOT).as_posix())
                row['rule_kind'] = metadata[name]['rule_kind']
                recipes.append(row)
    manifest = {'schema': 1, 'version': 'static-course-sigma-v1',
                'license': 'project authored; private course use',
                'logsource': {'product': 'aegisav', 'category': 'static_file'},
                'sample_execution': False, 'rules': []}
    for item in recipes:
        name = item['feature_set']
        meta = metadata[name]
        supporting = item['rule_kind'] in ('analysis_helper', 'companion_artifact', 'teaching_artifact')
        row = {'title': 'AegisAV Static Features - ' + name,
               'id': str(uuid.uuid5(uuid.NAMESPACE_URL, 'https://aegisav.local/static-sigma/' + name)),
               'status': 'experimental',
               'description': 'Non-hash static feature recognition from independently extracted literals, byte anchors and file structure. Requires AegisAV static_file events; does not establish observed runtime behavior or a malware family.',
               'author': 'AegisAV course integration', 'logsource': manifest['logsource'],
               'detection': item['detection'], 'falsepositives': ['Authorized teaching fixtures, security research and programs with the same feature combination'],
               'level': 'informational' if supporting else 'medium',
               'x_aegisav': {'feature_set': name, 'yara_source': item['source'],
                            'rule_kind': item['rule_kind'], 'sample_execution': False,
                            'validation': 'unvalidated_on_real_samples', 'runtime_behavior_claim': False,
                            'automatic_malware_verdict_allowed': False}}
        filename = name.lower() + '.yml'
        raw = yaml.safe_dump(row, allow_unicode=True, sort_keys=False, width=110).encode()
        (OUTPUT / filename).write_bytes(raw)
        samples = meta.get('samples', [])
        if meta.get('sample'):
            samples = list(dict.fromkeys([*samples, meta['sample']]))
        manifest['rules'].append({'file': filename, 'sha256': hashlib.sha256(raw).hexdigest(),
                                  'source': item['source'], 'kind': 'static_feature', 'samples': samples,
                                  'feature_set': name, 'validation': 'unvalidated_on_real_samples'})
    catalog = {'schema': 1, 'extractor': 'bounded-literal-byte-structure-v1', 'recipes': recipes,
               'source_assets': {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                 for name in sorted({r['source'] for r in recipes})}}
    raw = (json.dumps(catalog, ensure_ascii=False, indent=2) + '\n').encode()
    (OUTPUT / 'features.json').write_bytes(raw)
    manifest['features_sha256'] = hashlib.sha256(raw).hexdigest()
    (OUTPUT / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'static_sigma_rules': len(recipes), 'uses_yara_matches': False, 'sample_execution': False}))


if __name__ == '__main__':
    build()
