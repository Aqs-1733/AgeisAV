"""Short-circuit only logical necessities; never invent absent observations."""
import copy
import itertools
from aegisav import static_sigma

def recipe(expression):
 return {'fixture':{'patterns':{k:{'kind':'text','value':'INERT_'+k,'ascii':True,'wide':False,'nocase':False,'fullword':False} for k in ('a','b','c')},
  'predicates':{'Guard_0':{'op':'pe_is_pe'}},
  'detection':{'scope':{'FeatureSet':'fixture'},'a':{'Pattern_a':'present'},
    'b':{'Pattern_b':'present'},'c':{'Pattern_c':'present'},'g':{'Guard_0':'present'},'condition':expression}}}

def evaluated(data,recipes):
 event=static_sigma.extract_events(data,recipes)[0]
 detection=recipes['fixture']['detection']
 return static_sigma.condition(detection['condition'],{k:static_sigma.selector(v,event['fields']) for k,v in detection.items() if k!='condition'})

def test_excluded_patterns_are_unknown_not_fabricated_absent():
 r=recipe('scope and a and b and g');event=static_sigma.extract_events(b'ORDINARY DATA',r)[0]
 assert event['fields']['Pattern_a']=='absent'
 assert 'Pattern_b' not in event['fields'] and 'Guard_0' not in event['fields']
 assert event['uncomputed_fields_are_unknown'] is True

def test_all_boolean_combinations_match_full_literal_reference(monkeypatch):
 expressions=['scope and a and b and g','scope and (a or b) and g',
  'scope and ((a and g) or (b and c))','scope and not a','scope and (not g or b)']
 original=static_sigma._required_literals
 for pe_guard in (False,True):
  monkeypatch.setattr(static_sigma,'_pe_header',lambda *_:(0,1,0,0) if pe_guard else None)
  for expression in expressions:
   recipes=recipe(expression)
   for states in itertools.product((False,True),repeat=3):
    data=b' '.join(('INERT_'+k).encode() for k,enabled in zip(('a','b','c'),states) if enabled)
    monkeypatch.setattr(static_sigma,'_required_literals',original);actual=evaluated(data,recipes)
    monkeypatch.setattr(static_sigma,'_required_literals',lambda *_:());reference=evaluated(data,recipes)
    assert actual is reference

def test_selector_mutation_does_not_reuse_an_inapplicable_cached_plan():
 r=recipe('scope and a')
 assert evaluated(b'ORDINARY DATA',r) is False
 r['fixture']['detection']['a']['Pattern_a']='absent'
 assert evaluated(b'ORDINARY DATA',r) is True

def test_unknown_or_alternative_cannot_short_circuit_a_valid_branch():
 r=recipe('scope and ((a and g) or b)')
 event=static_sigma.extract_events(b'INERT_b',r)[0]
 assert event['fields']['Pattern_b']=='present'
 assert evaluated(b'INERT_b',r) is True
