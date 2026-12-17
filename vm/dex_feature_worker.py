from pathlib import Path
import hashlib,json,re,sys


def main():
    from aegisav.scan_process import contain_worker
    contain_worker()
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
    raw=sys.stdin.buffer.read(16*1024**2+1)
    if not 0<len(raw)<=16*1024**2:raise ValueError('APK feature input outside member budget')
    if sys.argv[1:]==['--manifest']:
        found=set()
        for pattern,encoding in ((rb'[\x20-\x7e]{5,180}','ascii'),(rb'(?:[\x20-\x7e]\x00){5,180}','utf-16le')):
            for match in re.finditer(pattern,raw):
                value=match.group().decode(encoding)
                if re.search(r'android\.permission|com\.[A-Za-z]|accessibility|device_admin|receiver|service',value,re.I):found.add(value)
        features={'manifest_tokens':sorted(found)[:100],'sample_execution':False}
    else:
        from vm.dex_features import summarize
        features=summarize(raw)
    result={'sha256':hashlib.sha256(raw).hexdigest(),'size_bytes':len(raw),'features':features}
    sys.stdout.buffer.write(json.dumps({'report':result},ensure_ascii=True).encode())


if __name__=='__main__':main()
