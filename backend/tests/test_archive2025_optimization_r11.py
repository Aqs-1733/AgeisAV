"""Missing-file feature conjunctions, independent parsing and negative controls."""
from pathlib import Path
import pytest
from aegisav import static_sigma
from aegisav.yara_engine import load_yara_engine
from test_archive2025_candidates import inert, hits

ROOT=Path(__file__).resolve().parents[2]
CASES={
 'PasswordGuardInjectionArtifacts': (
  ['PasswordGuard.exe','InjectCode','InjectData','Software\\Soft\\DownloadWWW\\'],
  [('kernel32.dll',['WriteProcessMemory','VirtualAllocEx']),('advapi32.dll',['RegSetValueExA'])]),
 'MercurialCollectionArtifacts': (
  ['Mercurial Grabber','github.com/nightfallgt/mercurial-grabber','StealPasswords',
   r'\Google\Chrome\User Data\default\Login Data',r'\passwords.txt','.ROBLOSECURITY'],
  [('mscoree.dll',['_CorExeMain'])]),
 'DelphiKeylogCommandArtifacts': (
  ['![keyloggerlogs]','![download_and_execute]','[+] Download & Execute : OK'],
  [('user32.dll',['GetAsyncKeyState']),('URLMON.dll',['URLDownloadToFileW']),('shell32.dll',['ShellExecuteW'])]),
 'CcsuRemoteCommandArtifacts': (
  ['CCSURAT_Client.ClientMainForm.resources','CCSURAT-Client.exe','[[CMD]]','[[/CMD]]',
   'DOWNLOADRUN',r'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'],
  [('mscoree.dll',['_CorExeMain'])]),
 'DcSendFilePluginArtifacts': (
  [r'\DcRat\Binaries\Release\Plugins\SendFile.pdb','/c start /b powershell ',
   'AppMutex','CloseMutex',r'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'],
  [('mscoree.dll',['_CorDllMain'])]),
 'SbuddyCollectionArtifacts': (
  ['sBuddy.Stealer.Browsers.Chromium','sBuddy.Stealer.Browsers.Gecko','sBuddy.Stealer.Wallets',
   'GrabOutlook','SendDiscordWebhookMultipart'],[('mscoree.dll',['_CorExeMain'])]),
}

@pytest.fixture(scope='module')
def assets():
 p=ROOT/'rules/yara/archive2025_candidates'
 return load_yara_engine(p,p/'metadata.json'),static_sigma.load_assets(ROOT/'rules/sigma/archive2025_static')

def paired(assets,raw):
 y,s=assets
 a=hits(y,raw)
 b={r['feature_set'] for r in static_sigma.analyze(raw,s)['matches']}
 assert a==b
 return a

@pytest.mark.parametrize('name',CASES)
def test_each_literal_import_and_pe_guard(assets,name):
 strings,imports=CASES[name];key='Archive_Feature_'+name
 for wide in ((False,) if name=='SbuddyCollectionArtifacts' else (False,True)):
  raw=inert((False,strings,imports),wide=wide)
  assert paired(assets,raw)=={key}
  assert key in paired(assets,raw+b'INERT PADDING')
  assert not paired(assets,b'INERT TEXT '+raw[0x4000:])
  for i in range(len(strings)):
   assert key not in paired(assets,inert((False,strings[:i]+strings[i+1:],imports),wide=wide))
 for _,apis in imports:
  for api in apis:
   assert key not in paired(assets,inert((False,strings,imports),omit_import=api))

def test_common_admin_and_browser_artifacts_are_insufficient(assets):
 strings=['PasswordGuard.exe','StealPasswords','Login Data','.ROBLOSECURITY',r'\passwords.txt']
 imports=[('kernel32.dll',['WriteProcessMemory','VirtualAllocEx']),('advapi32.dll',['RegSetValueExA'])]
 assert not paired(assets,inert((False,strings,imports)))
 assert not paired(assets,b'INERT research note Mercurial Grabber github.com/nightfallgt/mercurial-grabber')
