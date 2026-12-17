"""Assemble the pinned official general PE deployment from acquired trusted assets."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = '0ef753e81d98bf209f71b03cd331dfc190b5b54d'
MODEL_REVISION = 'e5b945dd90e1a1a1ec0cc07b3a17b52e9ba2d0c2'
EXPECTED = {
    'features.py': '58a085e9ad307aa2c52e165985ff80db8fd5b763891c0cba2d1758a4825f7273',
    'pefile_warnings.txt': 'a23a9d0a7a938b19390a75fe0eb024dbc9bad7a134bb1511a2913f365a52e5fb',
    'EMBER2024_PE.model': '4252027863492ac138785c8c18576f43dad77d00faddc14e8c0072e8db419f99',
    'LICENSE': 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30',
}


def build(source, output):
    contents = {name: (source / name).read_bytes() for name in EXPECTED}
    for name, expected in EXPECTED.items():
        if hashlib.sha256(contents[name]).hexdigest() != expected:
            raise ValueError(f'Pinned official asset digest mismatch: {name}')
    registry = {
        'schema': 2, 'feature_dim': 2568,
        'files': {name: digest for name, digest in EXPECTED.items() if name != 'LICENSE'},
        'feature_implementation': 'chunked-histogram-v1',
        'feature_adapter_sha256': hashlib.sha256((ROOT / 'backend/aegisav/ember_features.py').read_bytes()).hexdigest(),
        'upstream_revision': UPSTREAM, 'model_revision': MODEL_REVISION,
        'deployment': 'official-general-pe-only',
        'models': {'general': {
            'file': 'EMBER2024_PE.model', 'scope': ['win32', 'win64', 'dot_net'],
            'version': 'official-PE-e5b945dd-42520278', 'threshold': .5,
            'threshold_source': 'frozen upstream default; independent deployment calibration pending',
        }},
        'provenance': {
            'extractor': f'https://github.com/FutureComputing4AI/EMBER2024/tree/{UPSTREAM}/src/thrember',
            'model': f'https://huggingface.co/joyce8/EMBER2024-benchmark-models/tree/{MODEL_REVISION}',
            'license': 'Apache-2.0',
        },
    }
    output.mkdir(parents=True, exist_ok=False)
    for name, raw in contents.items():
        (output / name).write_bytes(raw)
    (output / 'registry.json').write_text(json.dumps(registry, indent=2) + '\n', encoding='utf-8')
    return registry


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    build(args.source, args.output)
    print(args.output.resolve())


if __name__ == '__main__':
    main()
