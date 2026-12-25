"""Consolidated nonexecuting controls: no source paths, hashes or sample code."""
import json
from pathlib import Path
import pytest
from aegisav import behavior,runtime_sigma,static_sigma,web_sigma
from aegisav.yara_engine import load_yara_engine
from test_archive2025_candidates import inert,hits
ROOT=Path(__file__).resolve().parents[2]
PE_CASES={
 'EmbeddedP2PLures':(['Microsoft I Service',r'\3D Gamestudio Updatepatch for A6.exe',
   r'\Adobe_After_Effects_5.0_Crack_Serial.exe',r'Software\Microsoft\Windows\CurrentVersion\Run'],
   [('advapi32.dll',['RegSetValueExA'])]),
 'KeylogRemoteThread':(['keylog.txt'], [('ntdll.dll',['RtlCreateUserThread']),
   ('KERNEL32.dll',['CreateRemoteThread','VirtualAllocEx','WriteProcessMemory']),('ADVAPI32.dll',['RegSetValueExA'])]),
}
WEB_CASES={
 'MusnscerCredentialPost':('musnsceruk3v.co.uk','/vb/next.php','secure.aadcdn.microsoftonline-p.com'),
 'JonassingCredentialPost':('jonassing.cc','/hello/database.php','logincdn.msauth.net'),
 'FormspreeCredentialPost':('formspree.io','/f/mnqlkdov','aadcdn.msauth.net'),
}
@pytest.fixture(scope='module')
def assets():
 p=ROOT/'rules/yara/archive2025_candidates'
 return load_yara_engine(p,p/'metadata.json'),static_sigma.load_assets(ROOT/'rules/sigma/archive2025_static')
def matched(assets,raw):
 y,a=assets;yh=hits(y,raw);sh={r['feature_set'] for r in static_sigma.analyze(raw,a)['matches']}
 assert yh==sh
 return yh
@pytest.mark.parametrize('name',PE_CASES)
def test_pe_literals_and_each_import_are_required(assets,name):
 values,imports=PE_CASES[name];key='Archive_Feature_'+name
 for wide in (False,True):
  assert matched(assets,inert((False,values,imports),wide=wide))=={key}
  for i in range(len(values)):
   assert key not in matched(assets,inert((False,values[:i]+values[i+1:],imports),wide=wide))
 for _,apis in imports:
  for api in apis:assert key not in matched(assets,inert((False,values,imports),omit_import=api))
 assert key not in matched(assets,b'INERT TEXT\n'+'\n'.join(values).encode())
def form_markers(name,single=False):
 host,path,brand=WEB_CASES[name];q="'" if single else '"'
 return [host+path,brand,'<form',f'id={q}contact{q}',f'type={q}password{q}',
         f'name={q}password{q}','$.post' if single else '$.ajax',f'{q}POST{q}']
def web_fixture(markers,wide=False):
 return b'INERT NONEXECUTABLE CONTROL'+b'\0'*256+'\n'.join(markers).encode('utf-16le' if wide else 'ascii')
@pytest.mark.parametrize('name',WEB_CASES)
def test_form_variants_and_each_semantic_group(assets,name):
 key='Archive_Feature_'+name
 for single in (False,True):
  values=form_markers(name,single)
  for wide in (False,True):
   assert matched(assets,web_fixture(values,wide))=={key}
   for i in range(len(values)):
    assert key not in matched(assets,web_fixture(values[:i]+values[i+1:],wide))
def test_benign_components_are_not_sufficient(assets):
 ordinary=[b'crack keygen Share Incoming eMule',b'keylog.txt',
           b'<form id="contact"><input type="password" name="password">',
           b'$.ajax Microsoft login.live.com secure.aadcdn.microsoftonline-p.com POST']
 for raw in ordinary:assert not matched(assets,raw+b'\0'*256)
 for name in WEB_CASES:
  markers=form_markers(name);markers[0]='example.invalid/approved-corporate-login'
  assert not matched(assets,web_fixture(markers))
@pytest.mark.parametrize('name',WEB_CASES)
def test_http_rules_match_only_actual_destination_and_post(name):
 host,path,_=WEB_CASES[name]
 rule=next(r for r in web_sigma.load_rules() if r['x_aegisav']['paired_static_feature_set']=='Archive_Feature_'+name)
 def check(method,hostname=host,pathname=path):
  raw=json.dumps({'log':{'version':'1.2','entries':[{'request':{'method':method,'url':'https://'+hostname+pathname,'headers':[]}}]}}).encode()
  return web_sigma.analyze(raw,[rule])['matches']
 assert check('POST')
 assert not check('GET') and not check('POST','example.invalid') and not check('POST',pathname='/other')
 assert rule['x_aegisav']['validation']=='unvalidated_on_real_request_telemetry'
def test_vb_runtime_uses_literal_capability_basis():
 rule=next(r for r in runtime_sigma.load_rules(ROOT/'rules/sigma/archive2025_runtime') if r['x_aegisav']['paired_static_feature_set']=='Archive_Feature_BlackshadesReportArtifacts')
 assert rule['x_aegisav']['basis']=='static_literal_capability_candidate_only'
 assert rule['x_aegisav']['validation']=='unvalidated_on_real_sample_telemetry'
def test_p2p_file_event_needs_both_folder_and_exact_embedded_lure():
 rule=next(r for r in behavior.load_rules(rule_profile='archive2025_candidates') if r.get('x_aegisav',{}).get('paired_static_feature_set')=='Archive_Feature_EmbeddedP2PLures')
 def check(path):return behavior.evaluate_rule(rule,{'event_id':11,'fields':{'TargetFilename':path}})['status']
 assert check(r'C:\eMule\Incoming\3D Gamestudio Updatepatch for A6.exe')=='matched'
 assert check(r'C:\ordinary\3D Gamestudio Updatepatch for A6.exe')!='matched'
 assert check(r'C:\eMule\Incoming\ordinary.exe')!='matched'
