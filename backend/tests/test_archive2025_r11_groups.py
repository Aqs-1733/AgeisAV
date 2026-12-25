"""Family conjunctions and near-benign PDF citation controls, without malware."""
from pathlib import Path
import pytest
from aegisav import static_sigma
from aegisav.yara_engine import load_yara_engine
from test_archive2025_candidates import inert,hits
ROOT=Path(__file__).resolve().parents[2]

@pytest.fixture(scope='module')
def assets():
 p=ROOT/'rules/yara/archive2025_candidates'
 return load_yara_engine(p,p/'metadata.json'),static_sigma.load_assets(ROOT/'rules/sigma/archive2025_static')
def matched(assets,raw):
 engine,a=assets;y=hits(engine,raw)
 s={r['feature_set'] for r in static_sigma.analyze(raw,a)['matches']}
 assert y==s;return y

def document(markers,actions=8):
 return b'%PDF-1.7\n'+b'INERT CONTROL '*24+b'\n'.join(s.encode() for s in markers)+b'\n/S /URI'*actions

def test_pdf_campaign_needs_context_action_count_and_both_cms_paths(assets):
 key='Archive_Feature_PdfUplcvCmsLinkFarm'
 markers=['/uplcv?utm_term=INERT','/Subtype /Link','/Subtype /Image',
  '/wp-content/plugins/formcraft/file-upload/server/content/files/',
  '/wp-content/plugins/super-forms/uploads/php/files/']
 assert key in matched(assets,document(markers))
 assert key not in matched(assets,document(markers,7))
 for i in range(len(markers)):assert key not in matched(assets,document(markers[:i]+markers[i+1:]))
 # A research note quoting the same paths lacks the repeated action objects.
 assert not matched(assets,document(markers,0))
 assert not matched(assets,document(['/Subtype /Link','/Subtype /Image','https://example.invalid/document.pdf'],20))

def test_feedproxy_lure_requires_route_hop_and_cms_corroboration(assets):
 key='Archive_Feature_PdfUplcvFeedproxyLure'
 markers=['/uplcv?utm_term=INERT','feedproxy.google.com/~r/','/~3/',
   '/Subtype /Link','/Subtype /Image','/wp-content/plugins/super-forms/uploads/php/files/']
 assert key in matched(assets,document(markers))
 for i in range(len(markers)):assert key not in matched(assets,document(markers[:i]+markers[i+1:]))

def test_protocol_and_delayed_delete_needs_each_artifact(assets):
 key='Archive_Feature_ManagedRemoteDeleteProtocol'
 values=["|'|'|",'netsh firewall','OSFullName','DeleteSubKey','cmd.exe /c ping 0 -n 2 & del']
 imports=[('mscoree.dll',['_CorExeMain'])]
 assert key in matched(assets,inert((False,values,imports),wide=True))
 for i in range(len(values)):
  assert key not in matched(assets,inert((False,values[:i]+values[i+1:],imports),wide=True))

def test_sandbox_or_generic_config_alone_does_not_classify_binary(assets):
 key='Archive_Feature_ManagedRunTaskConfigArtifacts'
 values=[r'\nuR\noisreVtnerruC\swodniW\tfosorciM\erawtfoS',
  '(ext8,ext16,ex32) type $c7,$c8,$c9','(never used) type $c1',
  'VIRTUAL','vmware','VirtualBox','SbieDll.dll','Antivirus','Pastebin','HWID','Installed']
 imports=[('mscoree.dll',['_CorExeMain'])]
 assert key in matched(assets,inert((False,values,imports),wide=True))
 for i in range(len(values)):
  assert key not in matched(assets,inert((False,values[:i]+values[i+1:],imports),wide=True))
 assert not matched(assets,inert((False,['VIRTUAL','vmware','VirtualBox','SbieDll.dll','Antivirus','HWID'],imports),wide=True))

def test_linux_markers_need_elf_header_and_both_strings(assets):
 key='Archive_Feature_LinuxVersionProtocolArtifacts'
 raw=b'\x7fELF'+b'\0'*256+b'3AES\0VERSONEX'
 assert key in matched(assets,raw)
 for data in [raw.replace(b'\x7fELF',b'TEXT'),raw.replace(b'3AES',b'XXXX'),raw.replace(b'VERSONEX',b'XXXXXXXX')]:
  assert key not in matched(assets,data)

def test_public_derived_rules_keep_attribution(assets):
 for name in ['ManagedRemoteDeleteProtocol','ManagedRunTaskConfigArtifacts','LinuxVersionProtocolArtifacts']:
  meta=assets[0].metadata['Archive_Feature_'+name]
  assert meta['rule_origin']=='upstream_derived_reviewed_candidate' and 'GPL-2.0' in meta['license']
