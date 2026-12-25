"""Nonexecuting predicate ablations and near-benign controls for the bulk batch."""
import json
from pathlib import Path
import pytest
from aegisav import behavior,runtime_sigma,static_sigma,web_sigma
from aegisav.yara_engine import load_yara_engine
from test_archive2025_candidates import inert,hits
ROOT=Path(__file__).resolve().parents[2]
CASES={
 'ClientKeylogPasswords': (['Client.Modules.Keylogger','Client.Modules.Passwords.Targets.Browsers.Chromium',
   'Client.Modules.Passwords.Targets.VPN','GetKeylogsHistory'], [('mscoree.dll',['_CorExeMain'])]),
 'PsiXCollectorArtifacts': ([r'\NoName\PsiX\obj\x86\Release\source2.pdb','GetSteallerPasswords',
   'GetKeylogs','KeyLogger already works','http://getreserv.su/safedomain.txt'],
   [('mscoree.dll',['CLRCreateInstance','CorBindToRuntimeEx'])]),
 'User32BatchPolicyStage': ([r'copy %0 %WinDir%\user32dll.bat > nul','rundll32 keyboard,disable > nul',
   'rundll32 mouse,disable > nul',r'Policies\System /v DisableRegistryTools /t REG_DWORD /d 1',
   r'Policies\Explorer /v NoViewOnDrive /t REG_DWORD /d 67108863'],
   [('KERNEL32.dll',['CreateProcessA','WriteFile']),('SHELL32.dll',['ShellExecuteExA'])]),
 'TermServiceWinsArtifacts': ([r'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\wins.lnk',
   r'CMD /C Attrib +H +S +R %SystemRoot%\System32\termsrvs.dll',r'Microsoft\3389.bat',
   r'Software\Microsoft\Windows\CurrentVersion\Run\360safo',r'Software\Microsoft\Windows\CurrentVersion\Run\360sofe'],
   [('WININET.dll',['InternetReadFile']),('SHELL32.dll',['ShellExecuteA']),('ADVAPI32.dll',['RegSetValueExA'])]),
 'OptimOleIframeArtifacts': (['<iframe src=http://www.q520.cn/88/index.htm width=100 height=100 frameborder=0></iframe>',
   '<OBJECT type="application/x-oleobject"CLASSID="CLSID:','ms-its:mhtml:file://','WScript.ScriptFullName'], []),
 'IotMultiEndpointBundle': (['pp/invokefunction&function=call_user_func_array&vars[0]=shell_exec',
   'SOAPAction: http://purenetworks.com/HNAP1/`cd /tmp','http://209.141.42.149/bins/os.x86',
   '<NewDownloadURL>$(echo HUAWEIUPNP)'], []),
 'PhpSpyCommandConsole': (['<?php','P.h.p.S.p.y','$res = @shell_exec($cfe);',
   "$downloaders = array('wget','fetch','lynx','links','curl','get','lwp-mirror');","'title'=>'Eval PHP Code'"], []),
 'XiaodiAttachedTemplate': (['/relationships/attachedTemplate" Target="',
   'Target="http://www.xiaodi8.com/1.dotm','TargetMode="External"'], []),
 'SvchostDropPathScript': (['DropFileName = "svchost.exe"',
   'Set WSHshell = CreateObject("WScript.Shell")','WSHshell.Run DropPath, 0'], []),
}
@pytest.fixture(scope='module')
def assets():
 p=ROOT/'rules/yara/archive2025_candidates'
 return load_yara_engine(p,p/'metadata.json'),static_sigma.load_assets(ROOT/'rules/sigma/archive2025_static')
def fixture(name,markers=None,omit=None,wide=False):
 values,imports=CASES[name];values=values if markers is None else markers
 if imports or name=='OptimOleIframeArtifacts':
  raw=inert((False,values,imports),wide=wide,omit_import=omit)
  if name=='OptimOleIframeArtifacts':
   raw=bytearray(raw);raw[0x178:0x180]=b'OPTIM\0\0\0';raw=bytes(raw)
  return raw
 return b'INERT NONEXECUTABLE CONTROL'+b'\0'*256+'\0'.join(values).encode('utf-16le' if wide else 'ascii')
def matched(assets,raw):
 y,a=assets;yh=hits(y,raw);sh={r['feature_set'] for r in static_sigma.analyze(raw,a)['matches']}
 assert yh==sh
 return yh
@pytest.mark.parametrize('name',CASES)
def test_required_literals_and_supported_encodings(assets,name):
 key='Archive_Feature_'+name;values,_=CASES[name]
 assert matched(assets,fixture(name))=={key}
 if name not in ('IotMultiEndpointBundle','PhpSpyCommandConsole'):
  assert matched(assets,fixture(name,wide=True))=={key}
 for i in range(len(values)):
  assert key not in matched(assets,fixture(name,values[:i]+values[i+1:]))
@pytest.mark.parametrize('name',[n for n,(_,imports) in CASES.items() if imports])
def test_each_import_and_header_is_required(assets,name):
 key='Archive_Feature_'+name
 for _,imports in CASES[name][1]:
  for api in imports:assert key not in matched(assets,fixture(name,omit=api))
 assert key not in matched(assets,fixture(name).replace(b'MZ',b'ZZ',1))
def test_optim_section_guard_is_not_a_literal_only_match(assets):
 key='Archive_Feature_OptimOleIframeArtifacts';raw=fixture('OptimOleIframeArtifacts')
 assert key not in matched(assets,raw[:0x178]+b'.data\0\0\0'+raw[0x180:])
 assert key not in matched(assets,b'INERT TEXT '+raw[0x4000:])
def test_near_benign_controls_do_not_match(assets):
 for raw in [b'Normal admin script rundll32 keyboard,disable',
  b'<?php $res = @shell_exec($cfe); // approved maintenance',
  b'DropFileName = "notepad.exe"\nSet WSHshell = CreateObject("WScript.Shell")\nWSHshell.Run DropPath, 0',
  b'/relationships/attachedTemplate" Target="https://example.invalid/approved.dotm" TargetMode="External"']:
  assert not matched(assets,raw+b'\0'*256)
@pytest.mark.parametrize('name',['User32BatchPolicyStage','TermServiceWinsArtifacts'])
def test_api_candidates_need_each_call_in_one_process(name):
 rule=next(r for r in runtime_sigma.load_rules(ROOT/'rules/sigma/archive2025_runtime') if r['x_aegisav']['paired_static_feature_set']=='Archive_Feature_'+name)
 calls=[{'api':v.strip('|'),'arguments':{}} for v in rule['detection']['selection_apis']['ApiNames|contains|all']]
 def check(groups):return runtime_sigma.analyze(json.dumps({'schema':'aegisav-runtime-v1','processes':[{'calls':c} for c in groups]}).encode(),[rule])['matches']
 assert check([calls])
 for i in range(len(calls)):assert not check([calls[:i]+calls[i+1:]])
 assert not check([calls[:1],calls[1:]])
 assert rule['x_aegisav']['validation']=='unvalidated_on_real_sample_telemetry'
def test_xiaodi_http_candidate_needs_actual_matching_request_metadata():
 rule=next(r for r in web_sigma.load_rules() if r['x_aegisav']['paired_static_feature_set']=='Archive_Feature_XiaodiAttachedTemplate')
 def check(method,host):return web_sigma.analyze(json.dumps({'log':{'version':'1.2','entries':[{'request':{'method':method,'url':'http://'+host+'/1.dotm','headers':[]}}]}}).encode(),[rule])['matches']
 assert check('GET','www.xiaodi8.com')
 assert not check('POST','www.xiaodi8.com') and not check('GET','example.invalid')
 assert rule['x_aegisav']['validation']=='unvalidated_on_real_request_telemetry'
def test_input_disable_sysmon_requires_executable_and_command():
 rule=next(r for r in behavior.load_rules(rule_profile='archive2025_candidates') if r.get('x_aegisav',{}).get('paired_static_feature_set')=='Archive_Feature_User32BatchPolicyStage')
 fields={'Image':r'C:\Windows\System32\rundll32.exe','CommandLine':'rundll32 keyboard,disable'}
 assert behavior.evaluate_rule(rule,{'event_id':1,'fields':fields})['status']=='matched'
 for key in fields:
  assert behavior.evaluate_rule(rule,{'event_id':1,'fields':{k:v for k,v in fields.items() if k!=key}})['status']!='matched'
 assert behavior.evaluate_rule(rule,{'event_id':11,'fields':fields})['status']!='matched'
