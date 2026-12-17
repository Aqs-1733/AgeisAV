"""Disposable candidate-only scanner; reports never replace baseline results."""
from pathlib import Path
import hashlib
import json
import sys


def main():
    from aegisav.scan_process import contain_worker
    contain_worker()
    raw=sys.stdin.buffer.read(16*1024**2+1)
    if not 0 < len(raw) <= 16*1024**2:
        raise ValueError('Candidate input outside byte budget')
    from aegisav.yara_engine import load_yara_engine
    rules=Path(__file__).resolve().parents[1]/'rules/yara/feedback_candidates'
    engine=load_yara_engine(rules,rules/'metadata.json')
    result=engine.scan(raw)
    report={'sha256':hashlib.sha256(raw).hexdigest(),'size_bytes':len(raw),
            'status':result['status'],'candidate_version':engine.artifact_version,
            'rule_ids':[hit['rule_id'] for hit in result['evidence']],
            'sample_execution':False,'stage':'exploratory_candidate_only'}
    sys.stdout.buffer.write(json.dumps({'report':report}).encode())


if __name__=='__main__':
    main()
