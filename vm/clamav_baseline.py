"""Isolated clamd-only measurement for zip64_pilot. Never used by the service."""
import hashlib
import json
import sys

from aegisav.scan_process import contain_worker


def main():
    contain_worker()
    from aegisav.clamav_engine import ClamAVEngine

    data = sys.stdin.buffer.read(16 * 1024**2 + 1)
    if not 0 < len(data) <= 16 * 1024**2:
        raise ValueError("Outside archive file budget")
    engine = ClamAVEngine()
    if not engine.probe():
        raise RuntimeError("Cannot measure a missing clamd baseline")
    result = engine.scan(data)
    report = {
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "engines": {"clamav": result},
        "verdict": "suspicious" if result["status"] == "matched" else "undetermined",
    }
    print(json.dumps({"report": report}))


if __name__ == "__main__":
    main()
