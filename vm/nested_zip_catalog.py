"""Bounded metadata-only catalog; it never labels the container or its children as scanned."""
import hashlib
import io
from pathlib import PurePosixPath
import struct
import stat
import zipfile

APK_MAX_ENTRIES = 4096

def catalog(raw, *, max_entries=None, max_total=64*1024**2, profile='zip'):
    if profile not in ('zip','apk') or not 0<max_total<=64*1024**2:
        raise ValueError('Unverified nested catalog profile')
    profile_limit=APK_MAX_ENTRIES if profile=='apk' else 512
    max_entries=profile_limit if max_entries is None else max_entries
    if not 0<max_entries<=profile_limit:raise ValueError('Entry count outside selected profile')
    if not 0 < len(raw) <= 32*1024**2:
        raise ValueError('Nested container outside 32 MiB catalog budget')
    offset=raw.rfind(b'PK\x05\x06',max(0,len(raw)-65557))
    if offset<0 or offset+22>len(raw):raise ValueError('Missing nested ZIP directory')
    disk,start,local,total,size,position,comment=struct.unpack_from('<4H2IH',raw,offset+4)
    if (disk or start or local!=total or total>max_entries or size>4*1024**2
            or position+size>offset or offset+22+comment!=len(raw)):
        raise ValueError('Nested directory exceeds verified catalog scope')
    with zipfile.ZipFile(io.BytesIO(raw)) as package:
        entries=package.infolist()
        if len(entries)!=total or sum(e.file_size for e in entries)>max_total:
            raise ValueError('Nested metadata/count/expanded-byte budget mismatch')
        if profile=='apk':
            names=[e.filename for e in entries]
            if ('AndroidManifest.xml' not in names or not any(
                    e.filename.startswith('classes') and e.filename.endswith('.dex') and '/' not in e.filename
                    for e in entries) or len(names)!=len(set(names))):
                raise ValueError('APK layout missing or ambiguous')
            for entry in entries:
                path=PurePosixPath(entry.filename)
                if (path.is_absolute() or '..' in path.parts or '\\' in entry.filename
                        or stat.S_ISLNK(entry.external_attr>>16) or entry.flag_bits&1
                        or entry.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)):
                    raise ValueError('APK member outside verified scope')
        return {'container_sha256':hashlib.sha256(raw).hexdigest(),'entries':len(entries),
                'catalog_profile':profile,
                'regular_files':sum(not e.is_dir() for e in entries),'total_declared_bytes':sum(e.file_size for e in entries),
                'children':[{'index':i,'name_sha256':hashlib.sha256(e.filename.encode()).hexdigest(),
                    'suffix':PurePosixPath(e.filename).suffix[:16],'size_bytes':e.file_size,
                    'compressed_bytes':e.compress_size,'encrypted':bool(e.flag_bits&1),
                    'method':e.compress_type} for i,e in enumerate(entries) if not e.is_dir()],
                'children_scanned':False,'parent_complete_scan':False}
