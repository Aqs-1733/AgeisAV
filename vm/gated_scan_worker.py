"""Full contained scanner with one explicitly scoped, versioned authored-rule addition."""
from pathlib import Path
import json
import sys


def main():
    from aegisav.scan_process import contain_worker
    contain_worker()
    root=Path(__file__).resolve().parents[1]
    raw=sys.stdin.buffer.read(16*1024**2+1)
    if not 0 < len(raw) <= 16*1024**2:
        raise ValueError('Gated input outside byte budget')
    from aegisav.yara_engine import load_yara_engine
    config=json.loads((root/'gate-config.json').read_text())
    rules=root/'rules/yara'
    engine=load_yara_engine(rules,rules/'metadata.json',extra_dirs=(rules/'course',rules/'batch_candidates'),
        compiled_file=root/'gated-yara.bundle',compiled_sha256=config['bundle_sha256'])
    assert not set(config['blocked_rule_ids']) & set(engine.metadata)
    if sys.argv[1:] == ['--yara-only']:
        import hashlib
        result=engine.scan(raw)
        report={'sha256':hashlib.sha256(raw).hexdigest(),'size_bytes':len(raw),'yara':result}
    else:
        from aegisav.file_formats import require_static_format
        from aegisav.runtime import build_scanner
        kind=require_static_format(raw,include_other=True)
        scanner=build_scanner(use_yara_bundle=True,enable_ml=kind=='pe')
        scanner.yara_engine=engine
        report=scanner.scan(raw,include_other=True,scan_invalid_pe=True)
    payload=json.dumps({'report':report},ensure_ascii=True).encode()
    if len(payload)>2*1024**2:
        raise ValueError('Gated report outside byte limit')
    sys.stdout.buffer.write(payload)


if __name__=='__main__':
    main()
