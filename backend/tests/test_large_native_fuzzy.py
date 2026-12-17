"""Large inputs require both an explicit profile and the reviewed native backend."""
import pytest
from aegisav import hashes
from aegisav.native_ssdeep import NativeSSDeep, NativeBackendError


def test_large_fuzzy_profile_does_not_unlock_python(monkeypatch):
    monkeypatch.setenv('AEGISAV_LARGE_FILES','1')
    monkeypatch.setattr(hashes,'compute_fuzzy',lambda *_:pytest.fail('Python large hashing must stay blocked'))
    assert hashes.hash_scan(b'x'*(17*1024**2),hashes.HashDatabase.from_records([]))['fuzzy']['status']=='unavailable'


def test_native_large_is_opt_in_and_still_bounded(monkeypatch):
    native=NativeSSDeep.__new__(NativeSSDeep)
    raw=b'x'*(17*1024**2)
    monkeypatch.setenv('AEGISAV_LARGE_FILES','0')
    assert hashes.hash_scan(raw,hashes.HashDatabase.from_records([]),ssdeep_hash=native.hash)['fuzzy']['status']=='unavailable'
    monkeypatch.setenv('AEGISAV_LARGE_FILES','1')
    monkeypatch.setattr(hashes,'compute_fuzzy',lambda *_:{'tlsh':None,'ssdeep':None})
    assert hashes.hash_scan(raw,hashes.HashDatabase.from_records([]),ssdeep_hash=native.hash)['fuzzy']['status']=='no_match'
    with pytest.raises(NativeBackendError):native.hash(b'x'*(49*1024**2))
