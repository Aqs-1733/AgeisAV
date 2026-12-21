"""Read bounded CAPE/Cuckoo or normalized API telemetry; never execute samples.

These Sigma rules use per-process API summaries. They do not turn PE imports,
YARA hits, or reference-book descriptions into purportedly observed calls.
"""
import hashlib
import json
from pathlib import Path
import re

from .behavior import condition, selector

ASSETS = Path(__file__).resolve().parents[2] / 'rules/sigma/textbook_runtime'
MAX_BYTES = 4 * 1024**2
MAX_CALLS = 10000
MAX_PROCESSES = 128
MAX_ARGUMENT_TEXT = 131072
ALIASES = {
    'file_open': ['CreateFileA', 'CreateFileW', 'NtCreateFile', 'NtOpenFile'],
    'file_write': ['WriteFile', 'NtWriteFile'],
    'file_copy': ['CopyFileA', 'CopyFileW', 'CopyFileExA', 'CopyFileExW'],
    'registry_set': ['RegSetValueExA', 'RegSetValueExW', 'NtSetValueKey'],
    'registry_query': ['RegQueryValueExA', 'RegQueryValueExW', 'NtQueryValueKey'],
    'registry_open': ['RegOpenKeyExA', 'RegOpenKeyExW', 'NtOpenKey'],
    'service_create': ['CreateServiceA', 'CreateServiceW'],
    'http_fetch': ['InternetOpenUrlA', 'InternetOpenUrlW', 'URLDownloadToFileA', 'URLDownloadToFileW', 'URLDownloadToCacheFileA', 'URLDownloadToCacheFileW'],
    'http_read': ['InternetReadFile'],
    'http_open': ['InternetOpenA', 'InternetOpenW'],
    'process_create': ['CreateProcessA', 'CreateProcessW', 'CreateProcessInternalW', 'NtCreateUserProcess'],
    'process_open': ['OpenProcess', 'NtOpenProcess'],
    'memory_write': ['WriteProcessMemory', 'NtWriteVirtualMemory'],
    'remote_thread': ['CreateRemoteThread', 'NtCreateThreadEx', 'RtlCreateUserThread'],
    'context_get': ['GetThreadContext', 'NtGetContextThread'],
    'context_set': ['SetThreadContext', 'NtSetContextThread'],
    'thread_resume': ['ResumeThread', 'NtResumeThread'],
    'module_load': ['LoadLibraryA', 'LoadLibraryW', 'LoadLibraryExA', 'LoadLibraryExW', 'LdrLoadDll'],
    'mutex_create': ['CreateMutexA', 'CreateMutexW', 'NtCreateMutant'],
    'dns_query': ['gethostbyname', 'GetAddrInfoW', 'getaddrinfo', 'DnsQuery_A', 'DnsQuery_W', 'DnsQuery_UTF8'],
    'socket_connect': ['connect', 'WSAConnect'],
    'socket_send': ['send', 'WSASend'],
    'socket_recv': ['recv', 'WSARecv'],
    'console_write': ['WriteConsoleA', 'WriteConsoleW', 'printf', 'puts'],
    'window_find': ['FindWindowA', 'FindWindowW'],
    'debug_output': ['OutputDebugStringA', 'OutputDebugStringW'],
    'hook_install': ['SetWindowsHookExA', 'SetWindowsHookExW'],
    'key_state': ['GetAsyncKeyState', 'GetKeyState'],
    'process_list': ['CreateToolhelp32Snapshot', 'Process32First', 'Process32FirstW', 'Process32Next', 'Process32NextW'],
    'screenshot': ['BitBlt'],
    'bitmap_read': ['GetDIBits'],
    'pipe_create': ['CreatePipe', 'CreateNamedPipeA', 'CreateNamedPipeW'],
    'pipe_disconnect': ['DisconnectNamedPipe'],
    'ftp_transfer': ['FtpPutFileA', 'FtpPutFileW', 'InternetWriteFile'],
    'ida_screen_ea': ['ScreenEA', 'idc.ScreenEA', 'idc.here'],
    'ida_patch_byte': ['PatchByte', 'idc.PatchByte', 'ida_bytes.patch_byte'],
    'ida_mnemonic': ['GetMnem', 'idc.GetMnem', 'idc.print_insn_mnem'],
    'ida_set_color': ['SetColor', 'idc.SetColor', 'idc.set_color'],
}
CANONICAL = {name.casefold(): alias for alias, names in ALIASES.items() for name in names}


def load_rules(root=ASSETS):
    import yaml
    manifest = json.loads((root / 'manifest.json').read_bytes())
    if {row['file'] for row in manifest['rules']} != {path.name for path in root.glob('*.yml')}:
        raise ValueError('Unlisted or missing runtime rule')
    rules = []
    for row in manifest['rules']:
        path = root / row['file']
        if path.parent != root or path.suffix != '.yml':
            raise ValueError('Invalid runtime Sigma path')
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != row['sha256']:
            raise ValueError('Runtime Sigma rule integrity failed')
        rule = yaml.safe_load(raw)
        if rule['logsource'] != {'product': 'aegisav', 'category': 'process_api_summary'}:
            raise ValueError('Wrong runtime telemetry schema')
        selections = {name: selector(value, {}) for name, value in rule['detection'].items() if name != 'condition'}
        condition(rule['detection']['condition'], selections)
        rules.append(rule)
    if not rules or len({r['id'] for r in rules}) != len(rules):
        raise ValueError('Empty or duplicate runtime rules')
    return rules


def _values(value, depth=0):
    if depth > 8:
        raise ValueError('API argument nesting limit')
    if isinstance(value, dict):
        for key, item in value.items():
            if key == 'name':
                continue
            yield from _values(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from _values(item, depth + 1)
    elif isinstance(value, (str, int, float, bool)):
        yield str(value)
    elif value is not None:
        raise ValueError('Unsupported API argument value')


def parse(data):
    if not isinstance(data, bytes) or len(data) > MAX_BYTES:
        raise ValueError('API log exceeds 4 MiB')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate API JSON field')
            result[key] = value
        return result
    try:
        def reject_constant(value):
            raise ValueError('Non-finite API JSON value')
        body = json.loads(data.decode('utf-8-sig'), object_pairs_hook=unique, parse_constant=reject_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError('Invalid UTF-8 API JSON') from error
    if not isinstance(body, dict):
        raise ValueError('Expected API report object')
    if body.get('schema') == 'aegisav-runtime-v1':
        processes, source = body.get('processes'), 'normalized_api_trace'
    elif isinstance(body.get('behavior'), dict):
        processes, source = body['behavior'].get('processes'), 'cape_cuckoo_api_trace'
    else:
        raise ValueError('No supported runtime calls; static imports are not API telemetry')
    if not isinstance(processes, list) or len(processes) > MAX_PROCESSES:
        raise ValueError('API process limit')
    events, total = [], 0
    for index, process in enumerate(processes):
        if not isinstance(process, dict) or not isinstance(process.get('calls'), list):
            raise ValueError('Missing per-process call records')
        calls = process['calls']
        total += len(calls)
        if total > MAX_CALLS:
            raise ValueError('API call limit')
        apis, arguments, characters = set(), [], 0
        arguments_complete = all('arguments' in call for call in calls if isinstance(call, dict))
        for call in calls:
            if not isinstance(call, dict) or not isinstance(call.get('api'), str):
                raise ValueError('Malformed call')
            api = call['api']
            if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.]{0,127}', api):
                raise ValueError('Invalid API name')
            apis.add(api.casefold())
            if api.casefold() in CANONICAL:
                apis.add(CANONICAL[api.casefold()])
            for value in _values(call.get('arguments', {})):
                characters += len(value) + 1
                if characters > MAX_ARGUMENT_TEXT:
                    raise ValueError('Per-process argument text limit')
                arguments.append(value)
        fields = {'ApiNames': '\n'.join('|' + name + '|' for name in sorted(apis)), 'TraceSource': source}
        if arguments_complete:
            fields['Arguments'] = '\n'.join(arguments)
        events.append({'process_index': index, 'call_count': len(calls), 'arguments_complete': arguments_complete, 'fields': fields})
    return events, source


def analyze(data, rules=None):
    events, source = parse(data)
    rules = load_rules() if rules is None else rules
    matches = []
    incompatible = 0
    for event in events:
        for rule in rules:
            detection = rule['detection']
            values = {name: selector(value, event['fields']) for name, value in detection.items() if name != 'condition'}
            value = condition(detection['condition'], values)
            if value is None:
                incompatible += 1
            if value is True:
                matches.append({'rule_id': rule['id'], 'process_index': event['process_index'],
                                'samples': rule['x_aegisav']['samples'], 'level': rule['level'],
                                'evidence_kind': 'observed_calls_in_supplied_log',
                                'informational': rule['level'] == 'informational'})
    status = ('not_observed' if not any(event['call_count'] for event in events) else
              'matched' if matches else 'incomplete' if incompatible else 'no_match')
    return {'schema': 1, 'engine_id': 'sigma_runtime', 'status': status,
            'matches': matches, 'processes': events, 'input_source': source,
            'sample_execution': False, 'input_authenticity_verified': False,
            'sequence_order_verified': False, 'cross_call_argument_binding_verified': False,
            'field_incompatible_rule_process_pairs': incompatible,
            'automatic_malware_verdict_allowed': False,
            'completeness_proven': False, 'independent_accuracy_evaluation': False}
