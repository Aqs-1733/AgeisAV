"""Contained APK route, with explicitly opt-in large native fuzzy hashing."""
from pathlib import Path
import hashlib
import json
import os
import sys
import time


def main():
    from aegisav.scan_process import contain_worker
    contain_worker()
    root=Path(__file__).resolve().parents[1]
    sys.path.insert(0,str(root))
    import aegisav
    aegisav.__path__.insert(0,str(root/'backend/aegisav'))
    from vm.apk_yara import APKYara
    from vm.nested_zip_catalog import catalog
    raw=sys.stdin.buffer.read(32*1024**2+1)
    if not 0<len(raw)<=32*1024**2:raise ValueError('Input byte budget')
    is_apk=raw.startswith(b'PK\x03\x04')
    if is_apk:
        catalog(raw,profile='apk')
    elif len(raw)>16*1024**2:
        raise ValueError('Non-APK input retains 16 MiB limit')
    os.environ['AEGISAV_LARGE_FILES']='1' if is_apk else '0'
    def trace(stage,value):
        if is_apk:
            with Path('/home/malware/aegisav-gated-repair-20261217-2006/v3d-trace.jsonl').open('a') as out:
                out.write(json.dumps({'time':time.monotonic(),'stage':stage,'value':value})+'\n')
    from aegisav.yara_engine import load_yara_engine
    config=json.loads((root/'gate-config.json').read_text())
    rules=root/'rules/yara'
    base=load_yara_engine(rules,rules/'metadata.json',extra_dirs=(rules/'course',rules/'batch_candidates'),
        compiled_file=root/'gated-yara.bundle',compiled_sha256=config['bundle_sha256'])
    assert not set(config['blocked_rule_ids'])&set(base.metadata)
    engine=APKYara(base,progress=trace)
    if sys.argv[1:]==['--yara-only']:
        report={'sha256':hashlib.sha256(raw).hexdigest(),'size_bytes':len(raw),'yara':engine.scan(raw)}
    else:
        from aegisav.runtime import build_scanner
        from aegisav.file_formats import require_static_format
        from aegisav.native_ssdeep import NativeSSDeep
        from aegisav.scanner import FUZZY_VERSION
        # This frozen trial owns its separately verified native build; never replace old assets.
        os.environ['AEGISAV_SSDEEP_BACKEND']='python'
        scanner=build_scanner(use_yara_bundle=True,enable_ml=require_static_format(raw,include_other=True)=='pe')
        class TracedNative(NativeSSDeep):
            def hash(self,data):
                trace('ssdeep_start',len(data))
                value=super().hash(data)
                trace('ssdeep_done',len(data))
                return value
        scanner.ssdeep_backend=TracedNative(root/'native')
        scanner.fuzzy_version=FUZZY_VERSION+' '+scanner.ssdeep_backend.engine_version
        if is_apk:
            original_scan=scanner.clamav_engine.scan
            scanner.clamav_engine.timeout_seconds=240
            def clam_scan(data):
                trace('clamav_start',len(data))
                value=original_scan(data)
                trace('clamav_done',value['status'])
                return value
            scanner.clamav_engine.scan=clam_scan
        scanner.yara_engine=engine
        report=scanner.scan(raw,include_other=True,scan_invalid_pe=True)
    payload=json.dumps({'report':report},ensure_ascii=True).encode()
    if len(payload)>2*1024**2:raise ValueError('Report byte budget')
    sys.stdout.buffer.write(payload)


if __name__=='__main__':main()
