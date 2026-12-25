"""Container traversal safety and observable coverage, using inert byte strings."""
import gzip
import io
import stat
import struct
import zipfile
import pytest
from vm.static_views import inspect

def archive(entries,compression=zipfile.ZIP_DEFLATED):
 out=io.BytesIO()
 with zipfile.ZipFile(out,'w',compression) as z:
  for name,data in entries:z.writestr(name,data)
 return out.getvalue()

def test_nested_views_keep_provenance_and_do_not_use_member_paths(tmp_path,monkeypatch):
 monkeypatch.chdir(tmp_path)
 raw=archive([('../../outside.txt',b'INERT ONE'),('nested.zip',archive([('/absolute.txt',b'INERT TWO')]))])
 r=inspect(raw)
 assert [(v.chain,v.data) for v in r['views'] if v.data.startswith(b'INERT')]==[((0,),b'INERT ONE'),((1,0),b'INERT TWO')]
 assert not r['gaps'] and not list(tmp_path.iterdir())
 assert r['password_attempts']==0 and r['sample_execution'] is False

def test_cumulative_byte_member_and_depth_limits():
 raw=archive([('a',b'A'*8),('b',b'B'*8)])
 r=inspect(raw,max_bytes=12)
 assert sum(len(v.data) for v in r['views'])<=12
 assert r['gaps'][0]['reason']=='container_expanded_byte_limit'
 assert inspect(raw,max_members=1)['gaps'][0]['reason']=='container_member_limit'
 nested=archive([('a.zip',raw)])
 assert inspect(nested,max_depth=1)['gaps'][0]['reason']=='container_depth_limit'

def test_zip_bomb_and_gzip_bomb_stop_at_ratio_budget():
 raw=archive([('repeat',b'A'*1000000)])
 assert inspect(raw,max_ratio=4)['views']==[]
 gz=gzip.compress(b'A'*1000000)
 r=inspect(gz,max_ratio=4)
 assert r['views']==[] and r['gaps'][0]['reason']=='container_expanded_or_ratio_limit'
 assert inspect(gzip.compress(b'INERT MEMBER'))['views'][0].data==b'INERT MEMBER'

def test_corrupt_crc_is_a_gap_not_a_negative():
 raw=bytearray(archive([('member',b'INERT DATA')],zipfile.ZIP_STORED))
 at=raw.index(b'INERT DATA');raw[at]^=1
 r=inspect(bytes(raw))
 assert not r['views'] and r['gaps'][0]['reason']=='invalid_zip_member'
 assert inspect(b'PK\x03\x04bad')['gaps'][0]['reason']=='invalid_zip_directory'
 assert inspect(b'\x1f\x8bbad')['gaps'][0]['reason']=='invalid_gzip_stream'

def test_encryption_flag_is_never_treated_as_a_password_request():
 raw=bytearray(archive([('member',b'INERT DATA')],zipfile.ZIP_STORED))
 central=raw.index(b'PK\x01\x02')
 struct.pack_into('<H',raw,6,struct.unpack_from('<H',raw,6)[0]|1)
 struct.pack_into('<H',raw,central+8,struct.unpack_from('<H',raw,central+8)[0]|1)
 r=inspect(bytes(raw))
 assert not r['views'] and r['password_attempts']==0
 assert r['gaps'][0]['reason']=='encrypted_member_not_attempted'

def test_symlinks_are_skipped_and_no_target_is_followed():
 member=zipfile.ZipInfo('link');member.create_system=3;member.external_attr=(stat.S_IFLNK|0o777)<<16
 raw=archive([(member,b'/etc/passwd')])
 r=inspect(raw)
 assert not r['views'] and r['gaps'][0]['reason']=='symlink_member_not_followed'

@pytest.mark.parametrize('kwargs',[{'max_bytes':0},{'max_depth':False},{'max_ratio':-1}])
def test_invalid_limits_fail_closed(kwargs):
 with pytest.raises(ValueError):inspect(b'INERT',**kwargs)
