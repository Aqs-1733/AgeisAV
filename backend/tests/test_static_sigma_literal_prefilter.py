"""Preserve unknown guard evidence while avoiding provably irrelevant PE parses."""
from aegisav import static_sigma


def recipes(expression):
    return {'fixture': {'patterns': {'token': {'kind': 'text', 'value': 'INERT REQUIRED MARKER',
        'ascii': True, 'wide': False, 'nocase': False, 'fullword': False}},
        'predicates': {'Guard_0': {'op': 'pe_imports', 'args': ['WS2_32.dll', 'connect']}},
        'detection': {'scope': {'FeatureSet': 'fixture'}, 'literal': {'Pattern_token': 'present'},
                      'guard': {'Guard_0': 'present'}, 'condition': expression}}}


def test_absent_required_literal_skips_parser_without_claiming_absent_import(monkeypatch):
    def forbidden(*args):
        raise AssertionError('Irrelevant PE parse attempted')
    monkeypatch.setattr(static_sigma, '_parse_imports', forbidden)
    event = static_sigma.extract_events(b'ORDINARY INERT TEXT', recipes('scope and literal and guard'))[0]
    assert event['guard_evaluation'] == 'skipped_literal_conditions_exclude_match'
    assert 'Guard_0' not in event['fields']
    assert event['fields']['Pattern_token'] == 'absent'


def test_unknown_alternative_and_negated_guard_are_evaluated(monkeypatch):
    calls = []
    monkeypatch.setattr(static_sigma, '_parse_imports', lambda *args: calls.append(args) or {b'ws2_32.dll': ({b'connect'}, set())})
    for expression in ('scope and (literal or guard)', 'scope and not guard'):
        event = static_sigma.extract_events(b'ORDINARY INERT TEXT', recipes(expression))[0]
        assert event['fields']['Guard_0'] == 'present'
        assert 'guard_evaluation' not in event
    assert len(calls) == 2


def test_present_literals_do_not_bypass_required_imports(monkeypatch):
    calls = []
    monkeypatch.setattr(static_sigma, '_parse_imports', lambda *args: calls.append(args) or {})
    event = static_sigma.extract_events(b'INERT REQUIRED MARKER', recipes('scope and literal and guard'))[0]
    assert calls and event['fields']['Guard_0'] == 'absent'
