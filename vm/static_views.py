"""Bounded in-memory ZIP/GZIP views for static scanning inside the lab guest.

Never writes members, follows paths, launches files, or attempts passwords.
Limits and unsupported/encrypted members remain explicit inspection gaps.
"""
from dataclasses import dataclass
import gzip
import io
import stat
import zipfile
import zlib


@dataclass(frozen=True)
class View:
    data: bytes
    chain: tuple[int, ...]
    container: str


def container_kind(data):
    if data.startswith((b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08')):
        return 'zip'
    if data.startswith(b'\x1f\x8b'):
        return 'gzip'
    return None


def inspect(data, *, max_members=64, max_bytes=16*1024**2, max_depth=2, max_ratio=200):
    """Return child byte views and gap metadata; caller still scans the parent.

    All descendants share one member/expanded-byte budget. Numeric member
    chains preserve provenance without exporting untrusted archive filenames.
    """
    if not isinstance(data, bytes):
        raise TypeError('Expected immutable bytes')
    if any(type(v) is not int or v < 1 for v in (max_members,max_bytes,max_depth,max_ratio)):
        raise ValueError('Invalid static container limits')
    views=[];gaps=[];used=0;visited=0

    def gap(chain,reason):
        gaps.append({'chain':list(chain),'reason':reason})

    def visit(raw,chain,depth):
        nonlocal used,visited
        kind=container_kind(raw)
        if kind is None:return
        if depth>=max_depth:
            gap(chain,'container_depth_limit');return
        if kind=='gzip':
            if visited>=max_members:
                gap(chain,'container_member_limit');return
            visited+=1
            available=max_bytes-used
            if available<=0:
                gap(chain,'container_expanded_byte_limit');return
            # Cap before allocation and decompression, then validate full stream.
            bound=min(available,max(1,len(raw))*max_ratio)
            try:
                with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                    child=stream.read(bound+1)
            except (OSError,EOFError,ValueError,zlib.error):
                gap(chain,'invalid_gzip_stream');return
            if len(child)>bound:
                gap(chain,'container_expanded_or_ratio_limit');return
            used+=len(child);child_chain=chain+(0,)
            views.append(View(child,child_chain,kind));visit(child,child_chain,depth+1)
            return
        try:
            archive=zipfile.ZipFile(io.BytesIO(raw))
        except (OSError,ValueError,zipfile.BadZipFile):
            gap(chain,'invalid_zip_directory');return
        with archive:
            for index,member in enumerate(archive.infolist()):
                if member.is_dir():continue
                child_chain=chain+(index,)
                if visited>=max_members:
                    gap(child_chain,'container_member_limit');break
                visited+=1
                if member.flag_bits&1:
                    gap(child_chain,'encrypted_member_not_attempted');continue
                mode=member.external_attr>>16
                if stat.S_ISLNK(mode):
                    gap(child_chain,'symlink_member_not_followed');continue
                if member.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):
                    gap(child_chain,'unsupported_member_compression');continue
                available=max_bytes-used
                if member.file_size>available:
                    gap(child_chain,'container_expanded_byte_limit');continue
                if member.file_size>max(1,member.compress_size)*max_ratio:
                    gap(child_chain,'container_ratio_limit');continue
                try:
                    with archive.open(member) as stream:
                        child=stream.read(available+1)
                    if len(child)!=member.file_size or len(child)>available:
                        gap(child_chain,'container_member_size_mismatch');continue
                except (OSError,EOFError,RuntimeError,ValueError,zipfile.BadZipFile,zlib.error):
                    gap(child_chain,'invalid_zip_member');continue
                used+=len(child);views.append(View(child,child_chain,kind))
                visit(child,child_chain,depth+1)
    visit(data,(),0)
    return {'views':views,'gaps':gaps,'expanded_bytes':used,'members_considered':visited,
            'sample_execution':False,'writes_members':False,'password_attempts':0}
