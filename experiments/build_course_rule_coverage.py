"""Join the explicit course roster to non-hash rules; does not scan samples."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def build():
    scope = json.loads((ROOT / 'rules/course_scope.json').read_bytes())
    metadata = []
    for path in [ROOT / 'rules/yara/course/metadata.json', ROOT / 'rules/yara/report_candidates/metadata.json']:
        metadata.extend(json.loads(path.read_bytes()))
    by_id = {row['rule_id']: row for row in metadata}
    static = json.loads((ROOT / 'rules/sigma/static_course/manifest.json').read_bytes())
    by_feature = {row['feature_set']: row['file'] for row in static['rules']}
    runtime = json.loads((ROOT / 'rules/sigma/textbook_runtime/manifest.json').read_bytes())
    sysmon = [json.loads(path.read_bytes()) for path in [ROOT / 'rules/sigma/course/manifest.json',
              ROOT / 'rules/sigma/report_candidates/manifest.json', ROOT / 'rules/sigma/textbook_sysmon/manifest.json']]
    rows = []
    for sample in scope['samples']:
        name = sample['name']
        declared = [row['rule_id'] for row in metadata if name in [row.get('sample'), *row.get('samples', [])]]
        candidates = list(dict.fromkeys([*sample.get('historically_observed_yara', []), *declared]))
        nonhash = [identity for identity in candidates if by_id[identity].get('rule_kind') != 'exact_identity']
        runtime_assets = [row['file'] for row in runtime['rules'] if name in row['samples']]
        conventional = [dict(directory=directory, file=row['file'])
                        for directory, manifest in zip(['course', 'report_candidates', 'textbook_sysmon'], sysmon)
                        for row in manifest['rules'] if name in row.get('samples', []) and row.get('kind') not in ('hash', 'sample_identity')]
        rows.append({'sample': name, 'scope_group': sample['scope_group'], 'role': sample['role'],
                     'nonhash_yara': nonhash, 'static_sigma': [by_feature[key] for key in nonhash if key in by_feature],
                     'runtime_sigma': runtime_assets, 'sysmon_sigma': conventional,
                     'required_runtime_sensors': sorted({row['required_sensor'] for row in runtime['rules'] if name in row['samples']}),
                     'real_sample_validation': 'deferred_by_user', 'reference_based_behavior_rule_only': True,
                     'nonhash_gap': [] if nonhash else ['specific_nonhash_static_feature_not_established'],
                     'runtime_gap': [] if runtime_assets or conventional else ['source_supported_runtime_constellation_not_established']})
    book = [row for row in rows if row['scope_group'] == 'textbook_supplied_72']
    result = {'schema': 1, 'scope': scope['scope'], 'independent_accuracy_claim': False,
              'real_sample_execution_performed': False, 'real_sample_testing_performed': False,
              'static_sigma_is_runtime_evidence': False,
              'summary': {'textbook_files': len(book), 'textbook_nonhash_yara_mapped': sum(bool(r['nonhash_yara']) for r in book),
                          'textbook_static_sigma_mapped': sum(bool(r['static_sigma']) for r in book),
                          'textbook_runtime_sigma_mapped': sum(bool(r['runtime_sigma']) for r in book),
                          'textbook_sysmon_sigma_mapped': sum(bool(r['sysmon_sigma']) for r in book)},
              'samples': rows}
    (ROOT / 'rules/course_coverage.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result['summary']))


if __name__ == '__main__':
    build()
