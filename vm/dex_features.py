"""Bounded DEX string-table inspection for static APK review; never executes Dalvik code."""
import re
import struct
from urllib.parse import urlsplit


SUSPICIOUS=re.compile(r'sendsms|readsms|recordaudio|recordcall|keylog|accessibility|deviceadmin|'
                      r'spy|ratservice|screenrecord|uploadfile|readcontacts|remoteshell|'
                      r'getallsms|getallcontacts|/su\b|dexclassloader|loadlibrary|botnet|ransom',re.I)
REDACT=re.compile(r"(?i)(\b(?:password|pwd|user\s+id|userid|api[_-]?key|access[_-]?token)\s*=\s*)([^;,\s\"'&]+)")


def strings(raw):
    if not raw.startswith(b'dex\n') or len(raw)<112 or len(raw)>16*1024**2:
        raise ValueError('Expected DEX input within 16 MiB')
    size,header,endian=struct.unpack_from('<III',raw,32)
    count,offset=struct.unpack_from('<II',raw,56)
    if size!=len(raw) or header!=112 or endian!=0x12345678 or count>250000 or offset+4*count>len(raw):
        raise ValueError('DEX table outside verified scope')
    values=[]
    for i in range(count):
        pos=struct.unpack_from('<I',raw,offset+4*i)[0]
        if pos>=len(raw):raise ValueError('DEX string offset outside input')
        for _ in range(5):
            if pos>=len(raw):raise ValueError('Truncated DEX string prefix')
            byte=raw[pos];pos+=1
            if not byte&0x80:break
        else:raise ValueError('Oversized DEX string prefix')
        end=raw.find(b'\0',pos,min(pos+513,len(raw)))
        if end<0:continue
        value=raw[pos:end].decode('utf-8','replace')
        values.append(value)
    return values


def summarize(raw):
    values=strings(raw);interesting=[];hosts=set();packages=set()
    for value in values:
        if value.startswith(('http://','https://')):
            host=urlsplit(value).hostname
            if host:hosts.add(host)
        if value.startswith('L') and value.endswith(';') and '/' in value and len(value)<180:
            package=value[1:].rsplit('/',1)[0]
            if not package.startswith(('android/','androidx/','java/','javax/','kotlin/','kotlinx/','org/','com/google/','com/facebook/','com/squareup/','retrofit2/','okhttp3/','okio/')):
                packages.add(package)
        if SUSPICIOUS.search(value) and len(interesting)<100:
            interesting.append(REDACT.sub(r'\1<redacted>',value)[:240])
    return {'strings_inspected':len(values),'hostnames':sorted(hosts)[:80],
            'application_package_hints':sorted(packages)[:80],'review_tokens':interesting,
            'malware_label':'unknown','sample_execution':False}
