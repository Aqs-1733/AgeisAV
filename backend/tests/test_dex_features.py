import struct

import pytest

from vm.dex_features import summarize,strings


def dex_control(values):
    data=bytearray(112+4*len(values));data[:8]=b'dex\n035\0'
    struct.pack_into('<II',data,36,112,0x12345678)
    struct.pack_into('<II',data,56,len(values),112)
    for i,value in enumerate(values):
        struct.pack_into('<I',data,112+4*i,len(data));raw=value.encode()
        assert len(raw)<128;data+=bytes([len(value)])+raw+b'\0'
    struct.pack_into('<I',data,32,len(data))
    return bytes(data)


def test_string_table_is_bounded_and_labels_stay_unknown():
    report=summarize(dex_control(['Lcom/inert/training/Client;','https://example.invalid/reference','sendSms password=INERTSECRET']))
    assert report['strings_inspected']==3 and report['hostnames']==['example.invalid']
    assert report['application_package_hints']==['com/inert/training']
    assert 'INERTSECRET' not in str(report) and report['malware_label']=='unknown'


def test_bad_table_and_offsets_fail_closed():
    raw=bytearray(dex_control(['inert']))
    struct.pack_into('<I',raw,60,len(raw))
    with pytest.raises(ValueError):strings(bytes(raw))
    with pytest.raises(ValueError):strings(b'not dex')
