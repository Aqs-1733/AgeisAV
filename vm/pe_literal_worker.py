"""Bounded PE literal review, with no sample execution or raw payload export."""
import hashlib,json,re,sys


def main():
    from aegisav.scan_process import contain_worker
    contain_worker()
    from pathlib import Path
    trusted=Path(sys.argv[1]).resolve()
    if not trusted.is_relative_to('/opt') or any(p.stat().st_uid!=0 or p.stat().st_mode&0o022 for p in (trusted,*trusted.parents)):
        raise ValueError('Root-controlled review source required')
    sys.path.insert(0,str(trusted))
    from vm.feedback_worker import CREDENTIAL
    raw=sys.stdin.buffer.read(16*1024**2+1)
    if not 0<len(raw)<=16*1024**2:raise ValueError('Literal review byte budget')
    report={'sha256':hashlib.sha256(raw).hexdigest(),'size_bytes':len(raw),'sample_execution':False}
    if not raw.startswith(b'MZ'):
        report['format_clues']={'zip':raw.startswith(b'PK'),'gzip':raw.startswith(b'\x1f\x8b'),
            'elf':raw.startswith(b'\x7fELF'),'ole':raw.startswith(bytes.fromhex('d0cf11e0a1b11ae1')),
            'ascii_fraction':round(sum(32<=b<=126 or b in (9,10,13) for b in raw)/len(raw),3)}
        report['literal_fragments']=[CREDENTIAL.sub(r'\1<redacted>',m.group().decode())[:64]
            for m in list(re.finditer(rb'[\x20-\x7e]{8,64}',raw))[:3]]
        text=raw.decode('ascii','replace')
        report['script_structure']={'eval_calls':len(re.findall(r'\beval\s*\(',text)),
            'hex_escapes':len(re.findall(r'\\x[0-9a-fA-F]{2}',text)),
            'char_code_reads':len(re.findall(r'\.charCodeAt\s*\(',text)),
            'char_code_writes':len(re.findall(r'\.fromCharCode\s*\(',text)),
            'array_transforms':re.findall(r'xl\[\w+\]\s*=\s*([^;]{1,200});',text)[:6],
            'literal_key_calls':re.findall(r'\btl\s*\(\s*(-?\d{1,9})\s*\)',text)[-3:]}
    else:
        import pefile
        pe=pefile.PE(data=raw,fast_load=True);pe.parse_data_directories(directories=[1])
        imports={x.name.decode('ascii','replace') for dll in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]) for x in dll.imports if x.name}
        sections=[]
        for section in pe.sections[:24]:
            name=section.Name.rstrip(b'\0').decode('ascii','replace')
            if name not in ('.data','.rdata','.rsrc'):continue
            data=section.get_data();assert len(data)<=4*1024**2
            values=[];seen=set()
            for pattern,encoding in ((rb'(?:[\x20-\x7e]\x00){6,120}','utf-16le'),(rb'[\x20-\x7e]{8,120}','ascii')):
                for match in re.finditer(pattern,data):
                    text=match.group().decode(encoding)
                    if text in imports or text.lower().endswith('.dll') or text in seen:continue
                    if sum(c.isalpha() for c in text)<4:continue
                    seen.add(text);values.append(CREDENTIAL.sub(r'\1<redacted>',text))
                    if len(values)>=100:break
                if len(values)>=100:break
            sections.append({'section':name,'size':len(data),'literals':values})
        report['sections']=sections
        pe.close()
    payload=json.dumps({'report':report},ensure_ascii=True).encode()
    if len(payload)>128*1024:raise ValueError('Literal metadata output budget')
    sys.stdout.buffer.write(payload)


if __name__=='__main__':main()
