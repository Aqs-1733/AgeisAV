"""Validate course rules or analyze explicit static/API log inputs without execution."""
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=('textbook', 'archive2025_candidates'), default='textbook')
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('validate')
    static = sub.add_parser('static')
    static.add_argument('input', type=Path)
    scope = static.add_mutually_exclusive_group(required=True)
    scope.add_argument('--benign-control', action='store_true')
    scope.add_argument('--existing-isolated-ubuntu-vm', action='store_true')
    runtime = sub.add_parser('runtime')
    runtime.add_argument('input', type=Path, help='CAPE/Cuckoo JSON or normalized actual API trace JSON')
    web = sub.add_parser('web')
    web.add_argument('input', type=Path, help='Existing HAR 1.2 request metadata; no URL is fetched')
    for command in [static, runtime, web]:
        command.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    from . import static_sigma, runtime_sigma, web_sigma
    from .behavior import load_rules
    def assets():
        static_rules, recipes = static_sigma.load_assets()
        runtime_rules = runtime_sigma.load_rules()
        if args.profile == 'archive2025_candidates':
            base = Path(__file__).resolve().parents[2] / 'rules/sigma'
            added, extra = static_sigma.load_assets(base / 'archive2025_static')
            if set(recipes) & set(extra):
                raise ValueError('Duplicate static feature set')
            static_rules += added
            recipes = {**recipes, **extra}
            runtime_rules += runtime_sigma.load_rules(base / 'archive2025_runtime')
            if len({r['id'] for r in runtime_rules}) != len(runtime_rules):
                raise ValueError('Duplicate runtime Sigma rule')
        return (static_rules, recipes), runtime_rules
    if args.action == 'validate':
        (static_rules, _), runtime_rules = assets()
        sysmon = load_rules(rule_profile=args.profile)
        print(json.dumps({'static_sigma_rules': len(static_rules), 'runtime_sigma_rules': len(runtime_rules),
                          'web_sigma_rules': len(web_sigma.load_rules()) if args.profile == 'archive2025_candidates' else 0,
                          'sysmon_sigma_rules': len(sysmon), 'sample_execution': False,
                          'real_sample_validation': 'not_performed'}))
        return 0
    root = Path(__file__).resolve().parents[2]
    output = args.output.resolve()
    if output.is_relative_to(root) and not output.is_relative_to(root / 'artifacts'):
        parser.error('Keep private telemetry outside source or under ignored artifacts/')
    try:
        if args.action == 'static' and args.existing_isolated_ubuntu_vm:
            if sys.platform != 'linux' or 'microsoft' in Path('/proc/version').read_text().lower() or platform.freedesktop_os_release().get('ID') != 'ubuntu':
                raise ValueError('Real samples are restricted to the existing isolated Ubuntu VM')
            check = subprocess.run(['/usr/local/bin/aegisav-isolation-check'], capture_output=True, timeout=15)
            if check.returncode:
                raise ValueError('Guest isolation check failed')
        if output.exists():
            raise ValueError('Refuse existing output')
        limit = static_sigma.input_limit() if args.action == 'static' else runtime_sigma.MAX_BYTES
        with args.input.open('rb') as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError('Input size limit')
        if args.action == 'web':
            if args.profile != 'archive2025_candidates':
                raise ValueError('Web candidates require the explicit archive profile')
            result = web_sigma.analyze(raw)
        else:
            static_assets, runtime_rules = assets()
            result = static_sigma.analyze(raw, static_assets) if args.action == 'static' else runtime_sigma.analyze(raw, runtime_rules)
        output.parent.mkdir(exist_ok=True, parents=True)
        with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w', encoding='utf-8') as stream:
            json.dump(result, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
    except (OSError, ValueError, subprocess.SubprocessError):
        print('Analysis rejected; check input format, isolation, limits and a new private output path.', file=sys.stderr)
        return 2
    print(json.dumps({'status': result['status'], 'matches': len(result['matches']), 'sample_execution': False}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
