"""Project-authored behavior rules derived from the supplied textbook references.

Input is source text/metadata only. This tool never opens or runs a sample.
API summaries require real API telemetry, independently of static YARA rules.
"""
from pathlib import Path
import hashlib
import json
import re
import uuid

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'rules/sigma/textbook_runtime'


def build():
    import yaml
    definitions = []
    def add(names, apis, pages, arguments=(), any_arguments=(), informational=False, sensor='user_mode_api_trace', notes=''):
        definitions.append({'samples': names.split(), 'apis': apis.split(), 'pages': pages,
                            'arguments': list(arguments), 'any_arguments': list(any_arguments),
                            'informational': informational, 'required_sensor': sensor, 'notes': notes})

    add('Lab01-01.exe Lab07-03.exe', 'file_copy', [465, 466, 513], ['kerne132.dll'])
    add('Lab01-01.dll Lab07-03.dll', 'socket_connect process_create', [465, 514, 515], ['127.26.152.13'])
    add('Lab01-02.exe Lab07_01.exe Lab17-01.exe', 'service_create', [467, 508, 656], ['Malservice'])
    add('Lab01-03.exe Lab07-02.exe Lab18-02.exe', 'CoCreateInstance OleInitialize', [468, 510, 672],
        ['malwareanalysisbook.com/ad.html'], sensor='api_and_com_navigation_trace',
        notes='COM initialization alone is insufficient. Requires capturing the reference navigation URL; DNS alone is not equivalent.')
    add('Lab01-04.exe Lab12-04.exe', 'http_fetch', [469, 588, 591], ['practicalmalwareanalysis.com/updater.exe'])
    add('Lab03-01.exe', 'mutex_create registry_set', [470, 471, 473], ['WinVMX32', 'VideoDriver', 'vmx32to64.exe'])
    add('Lab03-02.dll', 'service_create', [473, 474, 477], ['IPRIP'])
    add('Lab03-03.exe Lab12-02.exe Lab17-03.exe', 'process_create memory_write context_set thread_resume', [478, 578, 579, 664],
        ['svchost.exe'], notes='Hollowing constellation is per process; this summary does not prove API sequence order or successful injection.')
    add('Lab03-04.exe', 'process_create', [480, 481], ['cmd.exe', 'del'], ['Lab03-04.exe', 'Lab03-04'])
    add('Lab05-01.dll Lab17-02.dll', 'dns_query process_create', [482, 483, 659],
        ['cmd.exe'], ['pics.practicalmalwareanalysis.com', 'practicalmalwareanalysis.com'], notes='The anti-VM branch can terminate before the payload; absence of payload calls is not a clean verdict.')
    add('Lab05-01.py', 'ida_screen_ea ida_patch_byte', [488], informational=True,
        sensor='ida_python_function_trace', notes='Benign IDA helper behavior, never a malware verdict. Ordinary Sysmon cannot observe these Python calls.')
    add('Lab06-01.exe', 'InternetGetConnectedState', [489, 490], informational=True)
    add('Lab06-02.exe Lab06-03.exe Lab06-04.exe', 'http_fetch http_read', [491, 495, 501],
        ['practicalmalwareanalysis.com/cc.htm'])
    add('Lab09-01.exe Lab16-01.exe', 'registry_set', [523, 524, 641, 642],
        ['Microsoft \\XPS', 'Configuration'], notes='The space after Microsoft is significant. Anti-debug branches may exit before registry writes.')
    add('Lab09-02.exe', 'socket_connect process_create', [527, 530, 531], ['cmd'], ['practicalmalwareanalysis.com'],
        notes='Program may require its documented ocl.exe name; rule tests behavior without selecting the input filename.')
    add('Lab09-03.exe', 'module_load NetScheduleJobAdd', [532, 533, 535], ['DLL3.dll'])
    add('DLL1.dll', 'console_write', [532, 534], ['DLL 1 mystery data'], informational=True,
        notes='Console-output recognition; exported teaching DLL, not an autonomous malicious program.')
    add('DLL2.dll', 'console_write', [532, 534], ['DLL 2 data'], informational=True)
    add('DLL3.dll', 'DLL3GetStructure', [532, 534], informational=True,
        sensor='teaching_dll_export_call_trace', notes='Requires tracing the teaching DLL export; a normal Sysmon or default CAPE trace cannot observe this function.')
    add('Lab10-01.exe', 'service_create', [536, 537], ['Lab10-01.sys'])
    add('Lab10-01.sys', 'ZwSetValueKey', [536, 537, 540], ['WindowsFirewall', 'EnableFirewall'],
        sensor='kernel_registry_api_trace', notes='CAPE user-mode calls alone cannot prove a kernel driver registry operation; kernel telemetry is required.')
    add('Lab10-02.exe', 'file_open file_write service_create', [541, 542], ['Lab10-02.sys'])
    add('Lab10-03.exe', 'file_open DeviceIoControl', [547, 548, 549], ['ProcHelper'])
    add('Lab10-03.sys', 'IoCreateDevice IoCreateSymbolicLink', [547, 548], ['ProcHelper'], sensor='kernel_driver_api_trace')
    add('Lab11-01.exe', 'registry_set', [551, 552, 553], ['GinaDLL', 'msgina32.dll'])
    add('Lab11-02.dll', 'registry_set', [557, 558, 559], ['AppInit_DLLs', 'spoolvxx32.dll'])
    add('Lab11-02.ini', 'file_open', [558, 559], ['Lab11-02.ini'], informational=True,
        notes='Configuration consumption in its loader process; the configuration does not execute itself.')
    add('Lab11-03.exe', 'file_copy', [568, 569, 570], ['inet_epar32.dll'])
    add('Lab11-03.dll', 'key_state file_open file_write', [568, 571, 572], ['kernel64x.dll'])
    add('Lab12-01.exe', 'process_open memory_write remote_thread', [573, 574, 575], ['Lab12-01.dll'])
    add('Lab12-01.dll', 'MessageBoxA', [573, 574, 577], any_arguments=['Practical Malware Analysis', 'Press OK to reboot'],
        informational=True, notes='Display-only teaching DLL; GUI-call sensor required.', sensor='user_mode_gui_api_trace')
    add('Lab12-03.exe', 'hook_install file_open file_write', [585, 586, 587], ['practicalmalwareanalysis.log'])
    add('Lab13-01.exe', 'http_fetch http_read', [595, 596, 597], ['practicalmalwareanalysis.com'])
    add('Lab13-02.exe', 'screenshot bitmap_read file_write', [600, 601, 602], ['temp'],
        notes='Capture/write conjunction recognizes attempted screenshot collection. File encryption is not inferred from imports or ciphertext alone.')
    add('Lab13-03.exe', 'pipe_create socket_connect process_create', [607, 608, 609], ['cmd'],
        notes='Networked pipe-backed command shell; command arguments and APIs must be present in the same process trace.')
    add('Lab14-01.exe', 'http_fetch', [613, 614], ['practicalmalwareanalysis.com/', '.png'])
    add('Lab14-02.exe', 'http_fetch pipe_create', [616, 617, 618], ['127.0.0.1/tenfour.html'])
    add('Lab14-03.exe', 'file_open file_write process_create', [625, 626, 627, 628], ['autobat.exe'])
    add('Lab15-01.exe', 'console_write', [631, 632], any_arguments=['Son, I am disappoint.', 'Good Job!'], informational=True)
    add('Lab15-02.exe', 'http_fetch', [634, 635, 636], ['Bamboo::'],
        notes='URL User-Agent marker requires HTTP API argument capture; not a claim that every sandbox records this field.')
    add('Lab15-03.exe', 'http_fetch WinExec', [639, 640], ['practicalmalwareanalysis.com/tt.html'],
        notes='Textbook describes a hidden downloader inside the process-viewer facade; it must not be cleared solely because viewer strings are present.')
    add('Lab16-02.exe', 'window_find debug_output', [647, 648, 649], ['OLLYDBG'], informational=True,
        notes='Anti-debug teaching puzzle. Termination and branch behavior vary; no malware classification from debugger detection alone.')
    add('Lab16-03.exe', 'QueryPerformanceCounter socket_connect process_create', [651, 652, 653], ['cmd'],
        notes='Timing checks can suppress the shell branch; incomplete trace does not prove absence.')
    add('findAntiVM.py', 'ida_mnemonic ida_set_color', [656, 657], informational=True, sensor='ida_python_function_trace')
    add('Lab18-01.exe', 'http_fetch', [671, 672], ['practicalmalwareanalysis.com/', '.png'],
        notes='The reference identifies the unpacked payload as Lab14-01, not the service-creation sample.')
    add('Lab18-03.exe', 'socket_connect process_create', [676], ['cmd'],
        notes='The reference identifies the unpacked payload as Lab09-02; generic unpacker APIs alone do not identify it.')
    add('Lab18-04.exe', 'registry_set', [678], ['Microsoft \\XPS', 'Configuration'],
        notes='The reference identifies the unpacked payload as Lab09-01; preserve the space after Microsoft.')
    add('Lab18_05.exe', 'service_create', [678, 680], ['Malservice'],
        notes='The reference identifies the unpacked payload as Lab07-01. Nonstandard PE headers may prevent the sample from launching.')
    add('Lab19-01.bin', 'http_fetch WinExec', [682, 684, 685], ['practicalmalwareanalysis.com/shellcode/annoy-user.exe'],
        notes='Shellcode must be observed in an authorized isolated harness; raw byte files do not create their own runtime logs.')
    add('Lab19-02.exe', 'registry_query process_create memory_write', [685, 686, 687], ['http', 'shell'],
        notes='Documented default-browser lookup plus suspended-process injection; registry path text may be split across calls.')
    add('Lab19-03.pdf Lab19-03_sc.bin', 'GetTempPathA SetCurrentDirectoryA file_open file_write process_create ShellExecuteA', [690, 691, 695, 697, 698],
        any_arguments=['.exe', '.pdf'], notes='Embedded shellcode drops and starts a bundled executable and document. Requires reader/harness API trace; not PDF text parsing.')
    add('shellcode_launcher.exe', 'VirtualAlloc', [681, 682], informational=True,
        notes='Harness memory allocation alone is informational; inspect the loaded shellcode behavior separately.')
    add('Lab20-01.exe', 'http_fetch', [699], ['practicalmalwareanalysis.com/'], ['.exe', '.html'])
    add('Lab20-02.exe', 'ftp_transfer', [700, 701, 702, 703], ['ftp.practicalmalwareanalysis.com'])
    add('Lab20-03.exe', 'file_open socket_connect socket_send socket_recv', [704, 707, 710, 711], ['config.dat'])
    add('config.dat', 'file_open', [707], ['config.dat'], informational=True,
        notes='Configuration consumption; generic config filename is informational and not malware evidence.')
    add('Lab21-01.exe', 'socket_connect process_create', [712, 714, 715], ['cmd'],
        notes='Documented jzm.exe launch-name gate can suppress payload. Detection does not use the submitted filename.')
    add('Lab21-02.exe', 'IsWow64Process process_open memory_write remote_thread', [716, 717, 718, 719, 720],
        any_arguments=['Lab21-02.dll', 'Lab21-02x.dll'], notes='DLL resource drop/injection path depends on guest architecture; per-process summary does not merge child-process calls.')
    add('2-hrtg', 'process_create', [35, 36, 37, 60, 61, 63], ['system32', 'takeown'],
        notes='User Sigma report pp.35-37 shows attempted System32 ownership operations. This behavior is shared with administrative tools and does not independently prove sample identity.')

    OUT.mkdir(exist_ok=True)
    manifest = {'schema': 1, 'version': 'textbook-runtime-sigma-v1', 'license': 'project authored; private course use',
                'sample_execution': False, 'rules': []}
    for item in definitions:
        for sample in item['samples']:
            detection = {'selection_apis': {'ApiNames|contains|all': ['|' + api.casefold() + '|' for api in item['apis']]}}
            if sample == '2-hrtg':
                detection['selection_apis'] = {'ApiNames|contains': ['|process_create|', '|shellexecutea|', '|shellexecutew|', '|winexec|']}
            if item['arguments']:
                detection['selection_arguments'] = {'Arguments|contains|all': item['arguments']}
            if item['any_arguments']:
                detection['selection_argument_variant'] = {'Arguments|contains': item['any_arguments']}
            detection['condition'] = ' and '.join(detection)
            identity = str(uuid.uuid5(uuid.NAMESPACE_URL, 'https://aegisav.local/textbook-runtime/' + sample))
            rule = {'title': 'AegisAV Textbook Runtime - ' + sample, 'id': identity, 'status': 'experimental',
                    'description': 'Reference-derived non-hash behavior constellation in one process API trace. Observed call attempts do not prove success. ' + item['notes'],
                    'author': 'AegisAV course integration',
                    'references': (['course:user_sigma_report#pdf-pages-35-37,60-63'] if sample == '2-hrtg' else
                                   ['course:provided_textbook#pdf-page-' + str(page) for page in item['pages']]),
                    'logsource': {'product': 'aegisav', 'category': 'process_api_summary'}, 'detection': detection,
                    'falsepositives': ['Authorized teaching, debugging, administration and benign software exhibiting the same behavior; corroboration required'],
                    'level': 'informational' if item['informational'] else 'medium',
                    'x_aegisav': {'samples': [sample], 'required_sensor': item['required_sensor'],
                                 'reference_pages': item['pages'], 'basis': 'reference_described_behavior',
                                 'validation': 'unvalidated_on_real_sample_telemetry', 'automatic_malware_verdict_allowed': False,
                                 'sequence_order_proven': False, 'call_argument_binding_proven': False}}
            filename = re.sub('[^a-z0-9]+', '_', sample.lower()).strip('_') + '.yml'
            raw = yaml.safe_dump(rule, allow_unicode=True, sort_keys=False, width=110).encode()
            (OUT / filename).write_bytes(raw)
            manifest['rules'].append({'file': filename, 'sha256': hashlib.sha256(raw).hexdigest(),
                                      'source': 'course:user_sigma_report' if sample == '2-hrtg' else 'course:provided_textbook', 'kind': 'behavior_candidate',
                                      'samples': [sample], 'reference_pages': item['pages'],
                                      'required_sensor': item['required_sensor'], 'validation': 'unvalidated_on_real_sample_telemetry'})
    if len({row['file'] for row in manifest['rules']}) != len(manifest['rules']):
        raise ValueError('Duplicate sample rule')
    (OUT / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'runtime_sigma_rules': len(manifest['rules']), 'real_sample_execution': False}))


if __name__ == '__main__':
    build()
