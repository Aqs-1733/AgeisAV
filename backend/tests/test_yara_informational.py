"""Recognition of a course helper must not by itself claim malware."""
import json

from aegisav.evidence_audit import classification
from aegisav.hashes import HashDatabase
from aegisav.scanner import StaticScanner
from aegisav.yara_engine import load_yara_engine


def engine(tmp_path, kind):
    rules = tmp_path / 'rules'
    rules.mkdir()
    (rules / 'helper.yar').write_text('rule Course_Helper_Inert { strings: $m = "SAFE_HELPER_MARKER" condition: $m }')
    metadata = [{'rule_id': 'Course_Helper_Inert', 'family': 'Course', 'feature_type': 'Helper',
                 'description': 'inert helper fixture', 'author': 'test', 'source': 'fixture', 'version': '1',
                 'confidence': 'fixture', 'scope': 'fixture', 'rule_origin': 'course', 'rule_kind': kind}]
    (rules / 'metadata.json').write_text(json.dumps(metadata))
    return load_yara_engine(rules, rules / 'metadata.json')


def test_helper_match_is_informational_and_survives_summary(tmp_path, pe_bytes):
    from vm.zip64_pilot import summarize_engine
    yara = engine(tmp_path, 'analysis_helper')
    report = StaticScanner(HashDatabase.from_records([]), yara_engine=yara).scan(pe_bytes + b'SAFE_HELPER_MARKER')
    result = report['engines']['yara_x']
    assert result['status'] == 'matched' and result['informational_only'] is True
    assert result['risk_signal'] is None and report['verdict'] == 'undetermined'
    assert result['evidence'][0]['informational'] is True
    summary = summarize_engine(result)
    assert summary['informational_only'] is True and summary['evidence'][0]['informational'] is True
    row = {'status': 'completed', 'report': report}
    assert classification(row, 'yara_x') == 'no_alert'
    assert classification(row, 'course_yara', {'course'}) == 'no_alert'


def test_unknown_kind_remains_a_risk_signal(tmp_path, pe_bytes):
    yara = engine(tmp_path, 'unrecognized_kind')
    result = yara.scan(pe_bytes + b'SAFE_HELPER_MARKER')
    assert result['status'] == 'matched' and result['risk_signal'] == 'suspicious'
    assert not result.get('informational_only')
