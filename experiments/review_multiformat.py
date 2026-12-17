"""Local screening only. No archive, network, subprocess or sample execution."""
import argparse
from collections import Counter
from hashlib import sha256
from importlib.metadata import version
import json
import math
from pathlib import Path
import re
import sys
from time import perf_counter

import yara_x


ROOT = Path(__file__).resolve().parents[1]
BENIGN_MANIFEST = "5c28318d8e56ce013e44bc0960115951b599aa276d1d51be8db7da3027afcdff"


def read_controls(root):
    """Only use the original 21 local official-release controls when explicitly requested."""
    from audit_support import bounded, within
    raw = bounded(within(root, "dataset/manifest.json"), 1024**2)
    if sha256(raw).hexdigest() != BENIGN_MANIFEST:
        raise ValueError("Different control set. Omit --official to run synthetic-only checks.")
    files = {}
    for row in json.loads(raw)["samples"]:
        path = within(root / "dataset", row["path"])
        data = bounded(path, 16 * 1024**2)
        digest = sha256(data).hexdigest()
        if digest != row["sha256"] or digest in files:
            raise ValueError("Control identity mismatch")
        files[digest] = data
    return list(files.values())


def timing(values):
    ordered = sorted(values)
    if not ordered:
        return {}
    return {f"p{p}_ms": round(ordered[math.ceil(p * len(ordered) / 100) - 1], 4)
            for p in (50, 95, 100)}


def scan(rules, data):
    scanner = yara_x.Scanner(rules)
    scanner.set_timeout(2)
    return {r.identifier for r in scanner.scan(data).matching_rules}


def screen(root, controls):
    from admission_audit import audit, candidate_path
    from audit_support import MAX_RULE, bounded, read_json
    from screen_candidates import witness

    inventory = read_json(root / "quality/public_candidates/INVENTORY.json")
    prior = read_json(root / "quality/evidence/next_stage/public_screening.json")
    audit(root, inventory, prior)
    results = []
    for row in inventory["candidates"]:
        if row["kind"] != "yara":
            continue
        data = bounded(candidate_path(root, row["path"], "yara"), MAX_RULE)
        if sha256(data).hexdigest() != row["sha256"]:
            raise ValueError("Source changed after audit")
        source = data.decode("utf-8-sig")
        ids = set(row["rule_ids"])
        item = {"path": row["path"], "sha256": row["sha256"], "helper_count": len(row["helper_ids"]),
                "declared": sorted(ids), "old_stage": row["stage"]}
        results.append(item)
        compiler = yara_x.Compiler()
        compiler.enable_includes(False)
        start = perf_counter()
        try:
            compiler.add_source(source)
            rules = compiler.build()
        except yara_x.CompileError as error:
            item.update(status="compile_error", reason=str(error).splitlines()[0][:160])
            continue
        item["compile_ms"] = round(1000 * (perf_counter() - start), 3)
        negatives = Counter()
        times = []
        try:
            positive = scan(rules, witness(source)) & ids
            for control in controls:
                start = perf_counter()
                negatives.update(scan(rules, control) & ids)
                times.append(1000 * (perf_counter() - start))
        except (yara_x.ScanError, yara_x.TimeoutError) as error:
            item.update(status="scan_error", reason=type(error).__name__)
            continue
        item.update(status="screened", literal_hits=sorted(positive),
                    control_hits=dict(negatives), **timing(times))
    return results


def decide(files, reserved):
    counts = Counter()
    for item in files:
        groups = {}
        for rid in item["declared"]:
            if rid in reserved:
                decision = "name_conflict"
            elif item["status"] != "screened":
                decision = item["status"]
            elif rid in item["control_hits"]:
                decision = "negative_hit"
            elif rid not in item["literal_hits"]:
                decision = "no_literal_witness"
            elif item["old_stage"] != "compiled":
                decision = "review_prior_failure"
            else:
                decision = "shortlist_only"
            counts[decision] += 1
            groups.setdefault(decision, []).append(rid)
        del item["declared"]
        item["by_decision"] = groups
        item["whole_file_for_review"] = set(groups) == {"shortlist_only"}
    return counts


def inventory_rows(yara, engine):
    """Check metadata binding, duplicate source files and identical detection bodies."""
    from aegisav.course_profiles import yara_dirs
    from aegisav.yara_engine import DECLARATION
    rows, bodies, files = {}, {}, {}
    for folder in (yara, *yara_dirs(yara, "multiformat")):
        for path in sorted(folder.glob("*.yar")):
            raw = path.read_bytes()
            digest = sha256(raw).hexdigest()
            if digest in files:
                raise ValueError("Identical rule files")
            files[digest] = path
            source = raw.decode("utf-8")
            declarations = list(DECLARATION.finditer(source))
            for i, decl in enumerate(declarations):
                rid = decl[1]
                meta = engine.metadata[rid]
                end = declarations[i+1].start() if i+1 < len(declarations) else len(source)
                body = source[decl.end():end]
                start = re.search(r"(?m)^[ \t]*(strings|condition)\s*:", body)
                if not start:
                    raise ValueError("Missing rule sections: " + rid)
                # Exact section text, independent of rule name and metadata.
                key = sha256(body[start.start():].strip().encode()).hexdigest()
                bodies.setdefault(key, []).append(rid)
                rows[rid] = {"file": path.relative_to(yara).as_posix(),
                             "profile": "public" if folder == yara else folder.name,
                             "family": meta["family"], "scope": meta["scope"],
                             "author": meta["author"], "feature": meta["feature_type"],
                             "kind": meta.get("rule_kind", "upstream_feature")}
    if rows.keys() != engine.metadata.keys():
        raise ValueError("Incomplete audit")
    return rows, [group for group in bodies.values() if len(group) > 1]


def benchmark(root, controls):
    from aegisav.course_profiles import YARA_PROFILES, yara_dirs
    from aegisav.yara_engine import load_yara_engine
    from screen_candidates import witness

    yara = root / "rules/yara"
    engines, runs = {}, {}
    for name in YARA_PROFILES:
        start = perf_counter()
        engine = load_yara_engine(yara, yara / "metadata.json", extra_dirs=yara_dirs(yara, name))
        runs[name] = {"rules": len(engine.metadata), "source_sha256": engine.source_sha256,
                      "load_ms": round((perf_counter() - start) * 1000, 3)}
        engines[name] = engine
    active = engines["multiformat"]
    rows, duplicates = inventory_rows(yara, active)
    # Separate synthetic literals by source file. Keep code/strings out of exported results.
    per_file = {}
    for rid, row in rows.items():
        file = row["file"]
        if file not in per_file:
            per_file[file] = scan(active.rules, witness((yara / file).read_text(encoding="utf-8")))
        row["file_witness_hit"] = rid in per_file[file]
    times = {key: [] for key in engines}
    hits = {key: Counter() for key in engines}
    for i, control in enumerate(controls):
        for repeat in range(4):
            order = list(engines) if (repeat + i) % 2 == 0 else list(reversed(engines))
            expected = None
            for name in order:
                outcome = engines[name].scan(control)
                if outcome["status"] not in ("matched", "no_match"):
                    raise ValueError(f"Indeterminate benchmark result {name}: {outcome['status']}")
                current = sorted(e["rule_id"] for e in outcome["evidence"])
                if repeat == 0:
                    hits[name].update(current)
                times[name].append(outcome["elapsed_ms"])
                if name in ("multiformat", "report_candidates"):
                    legacy = [rid for rid in current if rid in engines["report_candidates"].metadata]
                    if expected is not None and expected != legacy:
                        raise ValueError("Changed existing detections")
                    expected = legacy
    for name, run in runs.items():
        run.update(timing(times[name]), measurements=len(times[name]), control_hits=dict(hits[name]))
    return {"profiles": runs, "rules": rows, "same_section_text": duplicates,
            "file_witness_hits": sum(x["file_witness_hit"] for x in rows.values())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--official", action="store_true")
    parser.add_argument("--candidates-only", action="store_true")
    args = parser.parse_args()
    sys.path[:0] = [str(ROOT / "quality/next_stage"), str(ROOT / "backend"), str(ROOT)]
    controls = read_controls(ROOT) if args.official else []
    controls.extend([b"ordinary document", bytes(4096), b"@echo off\r\necho hello",
                     b"<!doctype html><html>hello</html>", b"%PDF-1.4\n%%EOF"])
    result = {"schema": 1, "yara_x": version("yara-x"), "activated": False,
              "real_malware": 0, "controls": len(controls),
              "official_manifest_sha256": BENIGN_MANIFEST if args.official else None}
    files = screen(ROOT, controls)
    from aegisav.course_profiles import yara_dirs
    yara = ROOT / "rules/yara"
    reserved = {item["rule_id"] for folder in (yara, *yara_dirs(yara, "multiformat"))
                for item in json.loads((folder / "metadata.json").read_text(encoding="utf-8"))}
    result["decisions"] = decide(files, reserved)
    result["file_statuses"] = Counter(f["status"] for f in files)
    result["candidates"] = files
    result["whole_files_for_review"] = sum(f["whole_file_for_review"] for f in files)
    result["whole_file_rules"] = sum(len(f["by_decision"]["shortlist_only"])
                                     for f in files if f["whole_file_for_review"])
    print(result["file_statuses"], result["decisions"])
    if not args.candidates_only:
        result["active_audit"] = benchmark(ROOT, controls)
    with args.output.open("x", encoding="utf-8") as out:
        json.dump(result, out, ensure_ascii=False, indent=2, allow_nan=False)
        out.write("\n")


if __name__ == "__main__":
    main()
