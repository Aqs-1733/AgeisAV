"""Harmless Linux CPython 3.12 smoke check. Pass the trusted build SHA-256."""
import base64
import io
import sys
import zipfile

from vm.zip_reader import load_reader


# Info-ZIP -X -P fixture, test.bin contains only b"hello" * 1000.
ARCHIVE = base64.b64decode(
    "UEsDBBQACQAIAKYuj13WqsWSKwAAAIgTAAAIAAAAdGVzdC5iaW41ZxsqEUNqHRrQ0Z9rajVbSyzvaxXR"
    "ngjPmcb+YTiB577jvUm3jH4tWTgdUEsHCNaqxZIrAAAAiBMAAFBLAQIeABQACQAIAKYuj13WqsWSKwAA"
    "AIgTAAAIAAAAAAAAAAEAIAAAAAAAAAB0ZXN0LmJpblBLBQYAAAAAAQABADYAAABhAAAAAAA="
)


if __name__ == "__main__":
    attach = load_reader(sys.argv[1])
    with zipfile.ZipFile(io.BytesIO(ARCHIVE)) as package:
        with package.open("test.bin", pwd=b"fixture") as stream:
            attach(stream)
            if stream.peek(5)[:5] != b"hello" or stream.read() != b"hello" * 1000:
                raise ValueError("Native ZIP output mismatch")
    print("PASS")
