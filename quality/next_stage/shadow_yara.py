"""Prepare screened sources for offline comparisons. Never modifies a rule profile."""
import argparse
import hashlib
import json
import time
from pathlib import Path


def screened_sources(root):
    from admission_audit import audit, candidate_path
    from audit_support import MAX_RULE, bounded, read_json

    inventory = read_json(root / "quality/public_candidates/INVENTORY.json")
    screening = read_json(root / "quality/evidence/next_stage/public_screening.json")
    audit(root, inventory, screening)
    screened = {r["sha256"] for r in screening["records"]
                if r["kind"] == "yara" and r["status"] == "screened_only"}
    sources = {}
    for row in inventory["candidates"]:
        digest = row["sha256"]
        if row["kind"] != "yara" or row["stage"] != "compiled" or digest not in screened:
            continue
        raw = bounded(candidate_path(root, row["path"], "yara"), MAX_RULE)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("Candidate changed after audit")
        sources[digest] = raw.decode("utf-8")
    if not sources:
        raise ValueError("No screened sources")
    return sources


def compile_sources(sources):
    import yara_x

    compiler = yara_x.Compiler()
    compiler.enable_includes(False)
    for digest, text in sources.items():
        if hashlib.sha256(text.encode("utf-8")).hexdigest() != digest:
            raise ValueError("Source digest mismatch")
        # Private helpers and global conditions must stay local to their own file.
        compiler.new_namespace("file_" + digest)
        compiler.add_source(text.removeprefix("\ufeff"))
    return compiler.build()


def scan_evidence(rules, data):
    """Call inside a restricted worker. Never return matched content or offsets."""
    import yara_x

    if not 0 < len(data) <= 16 * 1024**2:
        raise ValueError("Input outside shadow scan limits")
    scanner = yara_x.Scanner(rules)
    scanner.set_timeout(2)
    start = time.perf_counter()
    try:
        hits = {f"{r.namespace}.{r.identifier}":
                [p.identifier for p in r.patterns if p.matches]
                for r in scanner.scan(data).matching_rules}
    except (yara_x.TimeoutError, yara_x.ScanError) as exc:
        return {"status": type(exc).__name__, "hits": None,
                "ms": (time.perf_counter() - start) * 1000}
    return {"status": "ok", "hits": hits, "ms": (time.perf_counter() - start) * 1000}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sources = screened_sources(Path(__file__).resolve().parents[2])
    rules = compile_sources(sources)
    raw = json.dumps(sources, sort_keys=True, ensure_ascii=False).encode()
    with args.output.open("xb") as out:
        out.write(raw)
    print(json.dumps({"files": len(sources), "including_helpers": len(list(rules)),
                      "source_pack_sha256": hashlib.sha256(raw).hexdigest()}))
