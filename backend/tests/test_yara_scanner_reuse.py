from pathlib import Path
import yara_x
from aegisav.yara_engine import load_yara_engine


def test_reused_native_scanner_has_no_stale_hits(tmp_path):
    import json
    name='Fixture_Feature_Reuse'
    (tmp_path/'one.yar').write_text('rule '+name+' { strings: $a="inert-test-marker" condition: $a }')
    (tmp_path/'metadata.json').write_text(json.dumps([{'rule_id':name,'family':'Fixture','feature_type':'Feature',
        'description':'inert unit fixture','author':'test','source':'fixture','version':'1','confidence':'low','scope':'test'}]))
    engine=load_yara_engine(tmp_path,tmp_path/'metadata.json')
    scanner=yara_x.Scanner(engine.rules)
    for raw in (b'inert-test-marker',b'ordinary-benign',b'inert-test-marker',b''):
        shared=engine.scan(raw,_scanner=scanner);fresh=engine.scan(raw)
        for key in ('status','evidence','artifact_version','risk_signal'):
            assert shared[key]==fresh[key]
