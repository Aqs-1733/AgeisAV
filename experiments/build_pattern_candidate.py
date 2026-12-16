"""Create an isolated EMBER candidate using compiled pattern search directly."""
import argparse
import hashlib
import json
from pathlib import Path


def build(source, destination):
    raw = (source / 'registry.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != '13f35d8cd69b71e1f07f205b4ec633aafacce80423a10ebf4052293aa100b6f5':
        raise ValueError('Expected the frozen EMBER2024 registry')
    manifest = json.loads(raw)
    assets = {}
    for name, digest in manifest['files'].items():
        data = (source / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f'Unexpected asset: {name}')
        assets[name] = data
    # The pinned StringExtractor stores compiled patterns. Avoid re-dispatching
    # through the module-level cache for each pattern and each printable string.
    before = b'if re.search(r, s):'
    if assets['features.py'].count(before) != 1:
        raise ValueError('Unexpected pattern loop')
    assets['features.py'] = assets['features.py'].replace(before, b'if r.search(s):')
    manifest['files']['features.py'] = hashlib.sha256(assets['features.py']).hexdigest()
    manifest['experiment'] = 'compiled-pattern-search-v1'
    destination.mkdir()
    for name, data in assets.items():
        (destination / name).write_bytes(data)
    # The registry's byte digest is the model identity on both Windows and Linux.
    (destination / 'registry.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8', newline='\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    build(args.source, args.destination)
