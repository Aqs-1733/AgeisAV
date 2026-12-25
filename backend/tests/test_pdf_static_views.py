"""PDF data streams remain inert and all decompression bounds are enforced."""
import zlib
from vm.pdf_static_views import normalize
from vm.static_container_scan import scan
from test_static_container_scan import detector
from test_static_container_views import archive

def pdf(payload,indirect=False,filter_spec=b'/FlateDecode'):
 compressed=zlib.compress(payload)
 length=b'2 0 R' if indirect else str(len(compressed)).encode()
 return b'%PDF-1.4\n1 0 obj\n<< /Length '+length+b' /Filter '+filter_spec+b' >>\nstream\n'+compressed+b'\nendstream\nendobj\n'+(
     b'2 0 obj\n'+str(len(compressed)).encode()+b'\nendobj\n' if indirect else b'')

def test_direct_and_indirect_lengths_produce_declared_static_view():
 for indirect in (False,True):
  raw=pdf(b'INERT_ONE INERT_TWO',indirect)
  result=normalize(raw)
  assert result['data'].startswith(raw) and result['data'].endswith(b'INERT_ONE INERT_TWO')
  assert not result['gaps'] and result['sample_execution'] is False and result['rendered'] is False
  r=scan(raw,detector)
  assert r['yara_evidence'][0]['container']=='pdf_flate_normalized'

def test_pdf_bomb_and_stream_budget_fail_closed():
 r=normalize(pdf(b'A'*1000000),max_expanded=1000)
 assert r['data'] is None and r['gaps'][0]['reason']=='pdf_expanded_or_ratio_limit'
 raw=pdf(b'INERT_A')+pdf(b'INERT_B')
 assert normalize(raw,max_streams=1)['gaps'][0]['reason']=='pdf_stream_count_limit'

def test_boundary_and_corruption_are_gaps_and_not_completed_negatives():
 raw=pdf(b'INERT_ONE INERT_TWO').replace(b'endstream',b'badstream')
 assert normalize(raw)['gaps'][0]['reason']=='invalid_pdf_stream_boundary'
 assert scan(raw,detector)['processing_status']=='container_inspection_gap'

def test_unknown_filters_and_encryption_are_never_interpreted():
 assert normalize(pdf(b'INERT',filter_spec=b'[/ASCII85Decode /FlateDecode]'))['data'] is None
 encrypted=pdf(b'INERT')+b'\n/Encrypt 5 0 R'
 r=normalize(encrypted)
 assert r['data'] is None and r['gaps'][0]['reason']=='encrypted_pdf_not_attempted'

def test_pdf_inside_zip_keeps_member_identity_when_normalized():
 r=scan(archive([('report.pdf',pdf(b'INERT_ONE INERT_TWO'))]),detector)
 hit=next(x for x in r['yara_evidence'] if x['container']=='pdf_flate_normalized')
 assert hit['member_chain']==[0] and r['container_inspection']['pdf_expanded_bytes']==19

def test_misdeclared_length_recovers_only_with_valid_zlib_eof_and_boundary():
 raw=pdf(b'INERT_ONE INERT_TWO')
 import re
 malformed=re.sub(rb'/Length [0-9]+',b'/Length 999999999',raw)
 r=normalize(malformed)
 assert not r['gaps'] and r['data'].endswith(b'INERT_ONE INERT_TWO')
 assert r['streams'][0]['length_recovered_from_zlib_eof'] is True
 bad=malformed.replace(b'endstream',b'badstream')
 assert normalize(bad)['data'] is None
 assert normalize(bad)['gaps'][0]['reason']=='invalid_pdf_stream_boundary'
