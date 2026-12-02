"""Import-side verification of delta exports (standard library only, safe to run in the air gap).

Usage: python -m fetch_nvd.verify <delta_dir> [--since <last imported end_time>]
"""

import argparse
import datetime
import glob
import hashlib
import json
import logging
import os
import sys

MANIFEST_NAME = "SHA256SUMS"
DELTA_PREFIX = "cve_delta_"
DELTA_SUFFIX = ".json"

logger = logging.getLogger("fetch_nvd.verify")


def parse_nvd_timestamp(value):
    """Parses an NVD timestamp and returns a naive UTC datetime."""
    parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    return parsed


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_manifest(manifest_path):
    """Reads a sha256sum-style manifest into {filename: lowercase sha256}."""
    entries = {}
    with open(manifest_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            digest, name = line.split(None, 1)
            entries[name.lstrip("*")] = digest.lower()
    return entries


def write_manifest_entry(directory, filename, digest):
    """Adds or replaces one entry in <directory>/SHA256SUMS (atomic rewrite)."""
    manifest_path = os.path.join(directory, MANIFEST_NAME)
    entries = read_manifest(manifest_path) if os.path.exists(manifest_path) else {}
    entries[filename] = digest
    temporary_file = manifest_path + ".tmp"
    try:
        with open(temporary_file, "w", encoding="utf-8", newline="\n") as f:
            for name in sorted(entries):
                f.write(f"{entries[name]}  {name}\n")
        os.replace(temporary_file, manifest_path)
    finally:
        if os.path.exists(temporary_file):
            os.remove(temporary_file)


def delta_end_from_filename(filename):
    """Returns the end time encoded in cve_delta_<YYYY-MM-DDTHH-MM-SS.mmm>.json."""
    stamp = filename[len(DELTA_PREFIX):-len(DELTA_SUFFIX)]
    date_part, time_part = stamp.split("T", 1)
    return parse_nvd_timestamp(f"{date_part}T{time_part.replace('-', ':')}")


def verify_deltas(delta_dir, since=None):
    """Verifies checksums, record counts and time-window continuity of the delta files in delta_dir.

    since: end_time of the last delta already imported. Files ending at or before it are ignored and the
    first remaining file must start at or before it.
    Returns True if the files can be imported without missing any CVE change, False otherwise.
    """
    since_datetime = parse_nvd_timestamp(since) if since else None
    manifest_path = os.path.join(delta_dir, MANIFEST_NAME)
    if not os.path.exists(manifest_path):
        logger.error("Checksum manifest not found: %s", manifest_path)
        return False
    manifest = read_manifest(manifest_path)

    def is_new(filename):
        return since_datetime is None or delta_end_from_filename(filename) > since_datetime

    present = {
        os.path.basename(p) for p in glob.glob(os.path.join(delta_dir, f"{DELTA_PREFIX}*{DELTA_SUFFIX}"))
    }
    errors = []
    for name in sorted(set(manifest) - present):
        if is_new(name):
            errors.append(f"{name}: listed in {MANIFEST_NAME} but missing")

    windows = []
    for name in sorted(present):
        if not is_new(name):
            continue
        if name not in manifest:
            errors.append(f"{name}: not listed in {MANIFEST_NAME}")
            continue
        if sha256_file(os.path.join(delta_dir, name)) != manifest[name]:
            errors.append(f"{name}: SHA-256 mismatch (corrupted or modified)")
            continue
        with open(os.path.join(delta_dir, name), "r", encoding="utf-8") as f:
            data = json.load(f)
        meta = data.get("export_metadata", {})
        records = len(data.get("vulnerabilities", []))
        if meta.get("total_records") != records:
            errors.append(f"{name}: total_records={meta.get('total_records')} but contains {records} records")
            continue
        start, end = parse_nvd_timestamp(meta["start_time"]), parse_nvd_timestamp(meta["end_time"])
        if end != delta_end_from_filename(name):
            errors.append(f"{name}: end_time {meta['end_time']} does not match the file name")
            continue
        windows.append((end, start, name, records))

    windows.sort()
    covered_end = since_datetime
    for end, start, name, _ in windows:
        if covered_end is not None and start > covered_end:
            errors.append(f"Gap: nothing covers {covered_end.isoformat()} to {start.isoformat()} (before {name})")
        covered_end = end if covered_end is None else max(covered_end, end)

    for error in errors:
        logger.error(error)
    if errors:
        logger.error("Verification FAILED with %d error(s); do not import until resolved.", len(errors))
        return False

    if not windows:
        logger.info("No delta files newer than %s; nothing to import.", since or "the start")
        return True
    logger.info(
        "Verified %d delta file(s), %d records, continuous coverage from %s to %s.",
        len(windows), sum(w[3] for w in windows), windows[0][1].isoformat(), covered_end.isoformat(),
    )
    logger.info("Import in this order (upsert by CVE ID, keep the newest lastModified):")
    for _, _, name, records in windows:
        logger.info("  %s (%d records)", name, records)
    logger.info("Next --since value: %s", covered_end.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3])
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m fetch_nvd.verify",
        description="Verify delta export checksums and time-window continuity before importing them.",
    )
    parser.add_argument("delta_dir", help="Directory with cve_delta_*.json files and SHA256SUMS")
    parser.add_argument("--since", help="end_time of the last delta already imported (e.g. 2026-11-16T14:13:52.000)")
    args = parser.parse_args(argv)

    root = logging.getLogger("fetch_nvd")
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    try:
        return 0 if verify_deltas(args.delta_dir, args.since) else 1
    finally:
        root.removeHandler(handler)


if __name__ == "__main__":
    sys.exit(main())
