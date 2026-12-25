"""Reviewed PDF campaign variants; no sample access and no digest predicates."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPECS = [
    {'name': 'Archive_Feature_PdfUplcvSingleCmsVariant', 'indices': [93, 180, 414, 695],
     'description': 'Uplcv route, UTF-16BE producer, image and numerous link actions with either observed CMS distribution path',
     'route': '/uplcv?utm_term=', 'extra': 'cms'},
    {'name': 'Archive_Feature_PdfStrikQtLinkFarm', 'indices': [11, 61, 221, 2408, 5397],
     'description': 'Strik query route, UTF-16BE wkhtmltopdf/Qt markers, image and numerous PDF link actions; experimental campaign similarity',
     'route': '/strik?utm_term=', 'extra': 'qt'},
    {'name': 'Archive_Feature_PdfUplcvFeedproxyProducerVariant', 'indices': [242],
     'description': 'Uplcv Feedproxy redirect chain with UTF-16BE producer and numerous image/link actions, without mandatory CMS co-occurrence',
     'route': '/uplcv?utm_term=', 'extra': 'feed'},
]
NAMES = {row['name'] for row in SPECS}


def block(spec):
    producer = ' '.join(f'{b:02X}' for b in 'wkhtmltopdf'.encode('utf-16be'))
    patterns = [f'        $producer = {{ {producer} }}',
                '        $route = ' + json.dumps(spec['route']) + ' ascii',
                '        $image = "/Subtype /Image" ascii',
                '        $link = "/Subtype /Link" ascii',
                '        $action = "/S /URI" ascii',
                '        $uri = "/URI (http" ascii']
    if spec['extra'] == 'cms':
        patterns += ['        $cms1 = "/wp-content/plugins/formcraft/file-upload/server/content/files/" ascii',
                     '        $cms2 = "/wp-content/plugins/super-forms/uploads/php/files/" ascii']
        extra = '1 of ($cms*)'
    elif spec['extra'] == 'qt':
        qt = ' '.join(f'{b:02X}' for b in 'Qt 4.8.7'.encode('utf-16be'))
        patterns.append(f'        $qt = {{ {qt} }}')
        extra = '$qt'
    else:
        patterns += ['        $feed = "feedproxy.google.com/~r/" ascii', '        $hop = "/~3/" ascii']
        extra = '$feed and $hop'
    return ('rule ' + spec['name'] + ' : feedback_candidate pdf heuristic\n{\n    meta:\n'
            '        author = "AegisAV course integration"\n        version = "1.0.0"\n'
            '        description = ' + json.dumps(spec['description']) + '\n    strings:\n' + '\n'.join(patterns) +
            '\n    condition:\n        filesize >= 256 and filesize <= 48MB and uint32(0) == 0x46445025 and uint8(4) == 0x2d and\n'
            '        $producer and $route and $image and #link >= 8 and #action >= 8 and #uri >= 8 and ' + extra + '\n}\n')


def build():
    directory = ROOT / 'rules/yara/archive2025_candidates'
    (directory / 'zzzzzzzzzz_pdf_variants_r13.yar').write_text(
        '/* Project-authored PDF feature combinations. No decryption or execution.\n'
        ' * Candidate similarity is not an independently confirmed malicious label. */\n\n' +
        '\n'.join(block(spec) for spec in SPECS), encoding='utf-8')
    metadata = [r for r in json.loads((directory / 'metadata.json').read_bytes()) if r['rule_id'] not in NAMES]
    for spec in SPECS:
        metadata.append({'rule_id': spec['name'], 'family': 'Archive', 'feature_type': 'Feature',
            'description': spec['description'], 'author': 'AegisAV course integration',
            'source': '; '.join(f'archive:Malware2025_1/index{i}/r13-variant-review' for i in spec['indices']),
            'version': '1.0.0', 'confidence': 'experimental; candidate corpus, independent labels unavailable',
            'scope': 'Static PDF structure and route conjunction; does not establish a rendered lure or runtime behavior',
            'rule_origin': 'project_authored_reviewed_candidate', 'rule_kind': 'heuristic',
            'enabled_by_default': False, 'automatic_malware_verdict_allowed': False,
            'reference_label': 'unknown', 'admission_status': 'awaiting_original_benign_and_independent_confirmation'})
    (directory / 'metadata.json').write_text(json.dumps(metadata, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'new_yara': len(SPECS), 'nonhash': True, 'sample_execution': False}))


if __name__ == '__main__':
    build()
