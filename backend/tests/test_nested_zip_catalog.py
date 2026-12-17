import io
import zipfile

import pytest

from vm.nested_zip_catalog import catalog


def inert_zip():
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,'w') as output:
        output.writestr('notes.txt',b'harmless')
        output.writestr('../not-extracted.txt',b'also harmless')
    return stream.getvalue()


def test_catalog_does_not_extract_or_claim_children_scanned():
    report=catalog(inert_zip())
    assert report['regular_files']==2 and report['total_declared_bytes']==21
    assert report['children_scanned'] is False and report['parent_complete_scan'] is False
    assert all('name' not in child and child['suffix']=='.txt' for child in report['children'])


@pytest.mark.parametrize('kwargs',[{'max_entries':1},{'max_total':2}])
def test_directory_budgets_reject(kwargs):
    with pytest.raises(ValueError):catalog(inert_zip(),**kwargs)


def test_non_zip_and_trailing_data_fail_closed():
    for raw in (b'not a zip',inert_zip()+b'UNVERIFIED_TRAILER'):
        with pytest.raises(ValueError):catalog(raw)


def test_apk_count_profile_is_explicit_and_does_not_widen_generic_zip():
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,'w') as output:
        output.writestr('AndroidManifest.xml',b'INERT MANIFEST')
        output.writestr('classes.dex',b'INERT DEX')
        for i in range(520):output.writestr(f'assets/{i}.txt',b'inert')
    raw=stream.getvalue()
    with pytest.raises(ValueError):catalog(raw)
    result=catalog(raw,profile='apk')
    assert result['regular_files']==522 and result['children_scanned'] is False
    with pytest.raises(ValueError):catalog(inert_zip(),profile='apk')
    with pytest.raises(ValueError):catalog(raw,profile='apk',max_entries=4097)


def test_large_apk_directory_metadata_still_has_a_hard_bound():
    def fixture(count):
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,'w') as output:
            output.writestr('AndroidManifest.xml',b'INERT MANIFEST')
            output.writestr('classes.dex',b'INERT DEX')
            for i in range(count-2):output.writestr(f'assets/{i}',b'')
        return stream.getvalue()
    assert catalog(fixture(4096),profile='apk')['entries']==4096
    with pytest.raises(ValueError):catalog(fixture(4097),profile='apk')
