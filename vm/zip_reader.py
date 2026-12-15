"""Optional Linux offline reader for the pinned CPython 3.12 zipfile runtime."""
import ctypes
import hashlib
import inspect
import os
from pathlib import Path
import sys
import zipfile


def load_reader(digest):
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        raise RuntimeError("Native ZIP reading requires CPython 3.12")
    # Load the exact bytes verified, independent of subsequent path changes.
    with Path(__file__).with_name("libaegis_zip.so").open("rb") as source:
        binary = source.read(1024 * 1024 + 1)
    if len(binary) > 1024 * 1024 or hashlib.sha256(binary).hexdigest() != digest:
        raise ValueError("Native ZIP reader digest mismatch")
    with os.fdopen(os.memfd_create("zip_reader"), "wb", buffering=0) as image:
        if image.write(binary) != len(binary):
            raise OSError("Short write to native ZIP image")
        read = ctypes.CDLL(f"/proc/self/fd/{image.fileno()}").aegis_zip_read_v1
    words = ctypes.POINTER(ctypes.c_uint32)
    read.argtypes = [words, words, ctypes.c_char_p, ctypes.POINTER(ctypes.c_char), ctypes.c_size_t]
    read.restype = None
    table = (ctypes.c_uint32 * 256)(*map(zipfile._gen_crc, range(256)))

    def attach(stream):
        # Keep ZipExtFile's original header, length, decompression and CRC checks.
        if stream._decrypter is None:
            return
        update = inspect.getclosurevars(stream._decrypter).nonlocals["update_keys"]
        keys = inspect.getclosurevars(update).nonlocals
        state = (ctypes.c_uint32 * 3)(keys["key0"], keys["key1"], keys["key2"])

        def decrypt(data):
            output = ctypes.create_string_buffer(len(data))
            read(state, table, data, output, len(data))
            return output.raw

        stream._decrypter = decrypt

    return attach
