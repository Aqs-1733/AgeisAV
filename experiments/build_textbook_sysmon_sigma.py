"""Build source-derived Sysmon candidates; this reads no real sample or log."""
from pathlib import Path
import hashlib
import json
import uuid

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'rules/sigma/textbook_sysmon'


def build():
    import yaml
    cases = []
    def add(name, samples, category, selection, pages, note=''):
        cases.append((name, samples.split(), category, selection, pages, note))
    add('fake_kernel_dll_created', 'Lab01-01.exe Lab07-03.exe', 'file_event',
        {'TargetFilename|endswith': '\\Windows\\System32\\kerne132.dll'}, [465, 513])
    add('fake_kernel_dll_loaded', 'Lab01-01.dll Lab07-03.dll', 'image_load',
        {'ImageLoaded|endswith': '\\System32\\kerne132.dll'}, [465, 514])
    add('malservice_imagepath', 'Lab01-02.exe Lab07_01.exe Lab17-01.exe Lab18_05.exe', 'registry_set',
        {'TargetObject|endswith': '\\Services\\Malservice\\ImagePath', 'Details|contains': '.exe'}, [467, 508, 656, 678])
    add('updater_download_drop', 'Lab01-04.exe Lab12-04.exe', 'file_event',
        {'TargetFilename|endswith': '\\System32\\wupdmgrd.exe'}, [469, 588, 591])
    add('pma_keylog_file', 'Lab03-03.exe Lab12-02.exe Lab12-03.exe Lab17-03.exe', 'file_event',
        {'Image|endswith': ['\\svchost.exe', '\\Lab12-03.exe'], 'TargetFilename|endswith': '\\practicalmalwareanalysis.log'}, [478, 585, 664])
    add('rdo_dns', 'Lab05-01.dll Lab17-02.dll', 'dns_query',
        {'Image|endswith': ['\\rundll32.exe', '\\svchost.exe'], 'QueryName': 'pics.practicalmalwareanalysis.com'}, [482, 483])
    add('cc_run_value', 'Lab06-03.exe Lab06-04.exe', 'registry_set',
        {'TargetObject|endswith': '\\CurrentVersion\\Run\\Malware', 'Details|contains': '\\Temp\\cc.exe'}, [498, 501])
    add('xps_configuration', 'Lab03-04.exe Lab09-01.exe Lab16-01.exe Lab18-04.exe', 'registry_set',
        {'TargetObject|endswith': '\\SOFTWARE\\Microsoft \\XPS\\Configuration'}, [523, 524, 678], 'Preserve the space after Microsoft.')
    add('lab09_dll3_load', 'Lab09-03.exe DLL3.dll', 'image_load',
        {'Image|endswith': '\\Lab09-03.exe', 'ImageLoaded|endswith': '\\DLL3.dll'}, [532, 533])
    add('lab10_driver_load', 'Lab10-01.exe Lab10-01.sys', 'driver_load',
        {'ImageLoaded|endswith': '\\System32\\Lab10-01.sys'}, [536, 540])
    add('lab10_rootkit_driver', 'Lab10-02.exe', 'driver_load',
        {'ImageLoaded|endswith': '\\Lab10-02.sys'}, [541, 542])
    add('gina_hijack', 'Lab11-01.exe', 'registry_set',
        {'TargetObject|endswith': '\\Windows NT\\CurrentVersion\\Winlogon\\GinaDLL', 'Details|contains': 'msgina32.dll'}, [551, 552])
    add('gina_credential_file', 'Lab11-01.exe', 'file_event',
        {'Image|endswith': '\\winlogon.exe', 'TargetFilename|endswith': '\\System32\\msutil32.sys'}, [553, 554])
    add('appinit_mail_hook', 'Lab11-02.dll', 'registry_set',
        {'TargetObject|endswith': '\\Windows NT\\CurrentVersion\\Windows\\AppInit_DLLs', 'Details|contains': 'spoolvxx32.dll'}, [557, 558, 559])
    add('appinit_mail_module', 'Lab11-02.dll', 'image_load',
        {'Image|endswith': ['\\OUTLOOK.EXE', '\\MSIMN.EXE', '\\THEBAT.EXE'], 'ImageLoaded|endswith': '\\spoolvxx32.dll'}, [560, 561])
    add('cisvc_keylog_drop', 'Lab11-03.exe', 'file_event',
        {'TargetFilename|endswith': '\\System32\\inet_epar32.dll'}, [568, 569, 570])
    add('cisvc_keylog_output', 'Lab11-03.dll', 'file_event',
        {'Image|endswith': '\\cisvc.exe', 'TargetFilename|endswith': '\\System32\\kernel64x.dll'}, [571, 572])
    add('explorer_remote_thread', 'Lab12-01.exe Lab21-02.exe', 'create_remote_thread',
        {'SourceImage|endswith': ['\\Lab12-01.exe', '\\Lab21-02.exe', '\\Lab21-02x.exe'],
         'TargetImage|endswith': '\\explorer.exe'}, [573, 575, 716, 718, 720], 'Remote-thread creation is an attempt indicator; sequence, payload identity and success need corroboration.')
    add('svchost_image_replaced', 'Lab03-03.exe Lab12-02.exe Lab17-03.exe', 'process_tampering',
        {'Image|endswith': '\\svchost.exe', 'Type|contains': 'Image is replaced'}, [478, 578, 664], 'Depends on a Sysmon version/configuration that emits Event 25; older course systems may lack it.')
    add('autobat_write', 'Lab14-03.exe', 'file_event',
        {'TargetFilename': 'C:\\autobat.exe'}, [627, 628])
    add('shellcode_remote_connection', 'Lab19-02.exe', 'network_connection',
        {'DestinationIp': '192.168.200.2', 'DestinationPort': '13330', 'Initiated': 'true'}, [686, 689], 'Laboratory address and port only; controlled teaching traffic can legitimately match.')
    add('hrtg_system32_ownership_attempt', '2-hrtg', 'process_creation',
        {'Image|endswith': '\\takeown.exe', 'CommandLine|contains|all': [' /f ', 'system32', ' /r', ' /d ']}, [35, 36, 37],
        'User Sigma report pp.35-37: ownership attempts, not proof of successful modification or exclusive HRTG identity.')
    add('hrtg_system32_acl_attempt', '2-hrtg', 'process_creation',
        {'Image|endswith': '\\cacls.exe', 'CommandLine|contains|all': ['system32', ' /t', ' /g ', ':F']}, [35],
        'User Sigma report p.35: displayed command candidate; actual argument-level event replay remains pending.')
    add('hrtg_system32_delete_attempt', '2-hrtg', 'process_creation',
        {'Image|endswith': '\\cmd.exe', 'CommandLine|contains|all': ['del ', 'system32', '/s', '/q', '/f']}, [35],
        'User Sigma report p.35: displayed deletion command candidate; access denial is not successful deletion.')
    OUT.mkdir(exist_ok=True)
    manifest = {'schema': 1, 'version': 'textbook-sysmon-v1', 'license': 'project authored; private course use', 'rules': []}
    for name, samples, category, selection, pages, note in cases:
        row = {'title': 'AegisAV Textbook Sysmon - ' + name,
               'id': str(uuid.uuid5(uuid.NAMESPACE_URL, 'https://aegisav.local/textbook-sysmon/' + name)),
               'status': 'experimental', 'description': 'Reference-derived non-hash behavioral indicator. ' + note,
               'author': 'AegisAV course integration',
               'references': (['course:user_sigma_report#pdf-pages-35-37,60-63'] if name.startswith('hrtg_') else
                              ['course:provided_textbook#pdf-page-' + str(page) for page in pages]),
               'logsource': {'product': 'windows', 'service': 'sysmon', 'category': category},
               'detection': {'selection': selection, 'condition': 'selection'},
               'falsepositives': ['Authorized coursework, renamed components and legitimate administration; corroborate the process and additional evidence'],
               'level': 'medium', 'x_aegisav': {'samples': samples, 'basis': 'reference_described_behavior',
                                             'validation': 'unvalidated_on_real_sample_telemetry', 'automatic_malware_verdict_allowed': False}}
        filename = name + '.yml'
        raw = yaml.safe_dump(row, allow_unicode=True, sort_keys=False, width=110).encode()
        (OUT / filename).write_bytes(raw)
        manifest['rules'].append({'file': filename, 'sha256': hashlib.sha256(raw).hexdigest(),
                                  'source': 'course:user_sigma_report' if name.startswith('hrtg_') else 'course:provided_textbook', 'samples': samples,
                                  'kind': 'behavior_candidate', 'reference_pages': pages,
                                  'validation': 'unvalidated_on_real_sample_telemetry'})
    (OUT / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'new_sysmon_rules': len(cases)}))


if __name__ == '__main__':
    build()
