"""Bounded static feature discovery worker. Never executes input or PDF JavaScript."""
import hashlib
import json
import re
import sys
import zlib


INTERESTING = re.compile(r'https?://|powershell|cmd\.exe|\.pdb|mutex|regsvr|rundll|schtasks|'
                         r'keylog|password|credential|crypt|inject|download|shell|/JavaScript|'
                         r'getIcon|printf|unescape|CharCode|URI|OpenAction|Launch|EmbeddedFile', re.I)
PDF_MARKERS = (b'/JavaScript', b'/JS', b'/OpenAction', b'/AA', b'/Launch', b'/EmbeddedFile',
               b'/RichMedia', b'Collab.getIcon', b'util.printf', b'unescape', b'String.fromCharCode',
               b'getAnnots', b'getPageNumWords', b'/URI', b'exportDataObject', b'app.launchURL')
CREDENTIAL = re.compile(r"(?i)(\b(?:password|pwd|user\s+id|userid|api[_-]?key|access[_-]?token)\s*=\s*)([^;,\s\"'&]+)")


def indicators(raw):
    # Bounded text fragments, never base64/shellcode dumps or a complete script body.
    found = set()
    for pattern, encoding in ((rb'[\x20-\x7e]{5,140}', 'ascii'),
                              (rb'(?:[\x20-\x7e]\x00){5,140}', 'utf-16le')):
        for match in re.finditer(pattern, raw):
            value = match.group().decode(encoding)
            if INTERESTING.search(value):
                found.add(CREDENTIAL.sub(r'\1<redacted>',value))
            if len(found) >= 100:
                break
    return sorted(found)[:100]


def features(raw):
    out = {'sha256': hashlib.sha256(raw).hexdigest(), 'size_bytes': len(raw),
           'indicators': indicators(raw), 'sample_execution': False}
    if raw.startswith(b'MZ'):
        import pefile
        try:
            pe = pefile.PE(data=raw, fast_load=True)
            pe.parse_data_directories(directories=[0, 1])
            out['pe'] = {'machine': pe.FILE_HEADER.Machine,
                         'sections': [s.Name.rstrip(b'\0').decode('ascii', 'replace') for s in pe.sections[:32]],
                         'imports': {entry.dll.decode('ascii', 'replace'): [
                             x.name.decode('ascii', 'replace') if x.name else '#'+str(x.ordinal)
                             for x in entry.imports[:100]]
                             for entry in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', [])[:32]},
                         'exports': [x.name.decode('ascii', 'replace') for x in
                             getattr(getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', [])[:100] if x.name]}
            pe.close()
        except pefile.PEFormatError:
            out['pe_parse'] = 'invalid_pe'
    if raw.startswith(b'%PDF-'):
        out['pdf_raw_markers'] = [p.decode('ascii') for p in PDF_MARKERS if p in raw]
        streams = []; total = 0
        for i, match in enumerate(re.finditer(rb'stream\r?\n(.*?)\r?\n?endstream', raw, re.S)):
            if i >= 16 or total >= 4 * 1024**2:
                break
            part = match.group(1)
            header = raw[max(0, match.start()-300):match.start()]
            if b'/FlateDecode' in header:
                try:
                    part = zlib.decompressobj().decompress(part, 512 * 1024 + 1)
                except zlib.error:
                    streams.append({'index': i, 'status': 'decode_failed'}); continue
                if len(part) > 512 * 1024:
                    streams.append({'index': i, 'status': 'decoded_size_limit'}); continue
            elif len(part) > 512 * 1024:
                streams.append({'index': i, 'status': 'stream_size_limit'}); continue
            total += len(part)
            streams.append({'index': i, 'status': 'inspected', 'decoded_size': len(part),
                            'markers': [p.decode('ascii') for p in PDF_MARKERS if p in part],
                            'indicators': indicators(part)[:30]})
        out['pdf_streams'] = streams
    return out


def main():
    from aegisav.scan_process import contain_worker
    contain_worker()
    raw = sys.stdin.buffer.read(16 * 1024**2 + 1)
    if not 0 < len(raw) <= 16 * 1024**2:
        raise ValueError('Feature input outside byte limit')
    result = features(raw)
    payload = json.dumps({'report': result}, ensure_ascii=True).encode()
    if len(payload) > 256 * 1024:
        raise ValueError('Feature metadata outside report limit')
    sys.stdout.buffer.write(payload)


if __name__ == '__main__':
    main()
