import hashlib
import unittest

from shadow_yara import compile_sources, scan_evidence


class ShadowTests(unittest.TestCase):
    def test_same_rule_name_in_separate_sources(self):
        sources = {}
        for marker in ("alpha", "beta"):
            text = f'rule Example {{ strings: $a = "{marker}" condition: $a }}'
            sources[hashlib.sha256(text.encode()).hexdigest()] = text
        rules = compile_sources(sources)
        result = scan_evidence(rules, b"alpha beta")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["hits"], {f"file_{key}.Example": ["$a"] for key in sources})
        self.assertEqual(scan_evidence(rules, b"unrelated")["hits"], {})
        with self.assertRaises(ValueError):
            scan_evidence(rules, b"")
        with self.assertRaisesRegex(ValueError, "digest"):
            compile_sources({"0" * 64: text})
