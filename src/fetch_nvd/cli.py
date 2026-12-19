"""Fetch delta CVE updates from the NVD API and export them as JSON files."""

import argparse
import csv
import datetime
import glob
import hashlib
import json
import logging
import os
import sys
import time
import zlib

import requests

from .verify import (
    atomic_open,
    manifest_name_for_run,
    parse_nvd_timestamp,
    sha256_file,
    verify_deltas,
    write_manifest_entry,
)

DEFAULT_NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_TIMESTAMP_FILE = "last_run_timestamp.txt"
DEFAULT_OUTPUT_DIR = "delta_exports"
DEFAULT_API_KEY_FILE = "api_key.txt"
DEFAULT_LOG_FILE = "fetch_nvd.log"
DEFAULT_FEEDS_URL = "https://nvd.nist.gov/feeds/json/cve/2.0"
DEFAULT_FEEDS_DIR = "nvd_feeds"
DEFAULT_MANIFEST_FILE = "cve_manifest.csv"
DEFAULT_OVERLAP_HOURS = 6
FIRST_FEED_YEAR = 2002  # The 2002 feed also contains all older CVEs
FEED_RETRIES = 3
CHUNK_RETRIES = 3
PAGE_RETRIES = 3
RETRYABLE_STATUS_CODES = {429, 500, 502, 503, 504}
PLACEHOLDER_API_KEY = "YOUR_NVD_API_KEY_HERE"
RESULTS_PER_PAGE = 2000  # Max allowed by NVD API v2.0 per page
DELTA_CHUNK_DAYS = 30
TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.000"

logger = logging.getLogger("fetch_nvd")


def setup_logging(log_file):
    """Configures logging to both the console and the given log file (appended)."""
    close_logging()
    logger.setLevel(logging.INFO)
    logger.propagate = False

    parent = os.path.dirname(log_file)
    if parent:
        os.makedirs(parent, exist_ok=True)
    file_handler = logging.FileHandler(log_file, mode="a", encoding="utf-8")
    file_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    logger.addHandler(file_handler)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    logger.addHandler(console_handler)


def close_logging():
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


def _normalize_api_key(raw):
    if not raw:
        return None
    key = raw.strip()
    if not key or key == PLACEHOLDER_API_KEY:
        return None
    return key


def read_api_key(api_key_file):
    """Returns the API key from the given file, or None if missing/placeholder."""
    if not api_key_file or not os.path.exists(api_key_file):
        return None
    with open(api_key_file, "r", encoding="utf-8") as f:
        return _normalize_api_key(f.read())


def _timestamp_key(value):
    """Returns a comparable sort key for an NVD timestamp string."""
    if not value:
        return (0, datetime.datetime.min, "")
    try:
        return (1, parse_nvd_timestamp(value), value)
    except ValueError:
        return (0, datetime.datetime.min, value)


def get_last_timestamp(timestamp_file):
    """Reads the last execution timestamp. If not found, defaults to 24 hours ago."""
    if os.path.exists(timestamp_file):
        with open(timestamp_file, "r", encoding="utf-8") as f:
            value = f.read().strip()
        if value:
            return value
    default_time = utc_now() - datetime.timedelta(days=1)
    return default_time.strftime(TIME_FORMAT)


def save_current_timestamp(timestamp_file, timestamp_str):
    """Saves the current execution timestamp for the next run."""
    with atomic_open(timestamp_file, "w", encoding="utf-8") as f:
        f.write(timestamp_str)


def format_nvd_timestamp(value):
    """Formats a UTC datetime to the millisecond precision accepted by the NVD API."""
    return value.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]


def _fetch_window(api_url, chunk_start, chunk_end, session, api_key, timeout):
    """Pages through one lastMod window.

    Returns (vulnerabilities, reported_total, raw_count) or None on error. Vulnerabilities are de-duplicated by
    CVE ID (keeping the newest lastModified).
    """
    params = {
        "lastModStartDate": chunk_start,
        "lastModEndDate": chunk_end,
        "resultsPerPage": RESULTS_PER_PAGE,
    }
    by_id = {}
    raw_count = 0
    total_results = 0
    start_index = 0

    while True:
        params["startIndex"] = start_index
        data = None
        attempt = 0
        while attempt < PAGE_RETRIES:
            attempt += 1
            headers = session["headers"]
            try:
                response = requests.get(api_url, params=params, headers=headers, timeout=timeout)
                # NVD rejects revoked/unknown keys with 404 and "message: Invalid apiKey."
                if "apiKey" in headers and response.status_code == 404 \
                        and "apikey" in response.headers.get("message", "").lower():
                    logger.warning(
                        "NVD rejected the API key (%s). Continuing without it (slower, rate limited). "
                        "Request a new key at https://nvd.nist.gov/developers/request-an-api-key",
                        response.headers.get("message", "").replace(api_key, "[redacted]"),
                    )
                    session["headers"] = {}
                    session["page_delay"] = 6.0
                    attempt -= 1  # Fallback to unauthenticated mode does not consume a retry.
                    time.sleep(session["page_delay"])
                    continue
                response.raise_for_status()
                data = response.json()
                break
            except (requests.exceptions.RequestException, ValueError) as e:
                status_code = (
                    e.response.status_code
                    if isinstance(e, requests.exceptions.RequestException) and e.response is not None
                    else None
                )
                retryable = isinstance(
                    e, (requests.exceptions.ConnectionError, requests.exceptions.Timeout)
                ) or status_code in RETRYABLE_STATUS_CODES
                error_message = str(e)
                if isinstance(e, requests.exceptions.RequestException) and e.response is not None:
                    detail = e.response.headers.get("message")
                    if detail:
                        error_message += f" (NVD message: {detail})"
                if api_key:
                    error_message = error_message.replace(api_key, "[redacted]")
                if retryable and attempt < PAGE_RETRIES:
                    delay = session["page_delay"] * attempt
                    logger.warning(
                        "Transient error fetching NVD API (attempt %d/%d): %s; retrying in %.1fs",
                        attempt, PAGE_RETRIES, error_message, delay,
                    )
                    time.sleep(delay)
                    continue
                logger.error("Error fetching data from NVD API: %s", error_message)
                return None

        if data is None:
            logger.error("Failed to fetch page starting at %d after %d attempts.", start_index, PAGE_RETRIES)
            return None

        vulnerabilities = data.get("vulnerabilities", [])
        raw_count += len(vulnerabilities)
        for vulnerability in vulnerabilities:
            cve = vulnerability["cve"]
            existing = by_id.get(cve["id"])
            if existing is None or _timestamp_key(cve.get("lastModified", "")) >= _timestamp_key(
                existing["cve"].get("lastModified", "")
            ):
                by_id[cve["id"]] = vulnerability

        total_results = data.get("totalResults", 0)
        logger.info(
            "Retrieved %d vulnerabilities (Progress: %d/%d)",
            len(vulnerabilities), raw_count, total_results,
        )

        if raw_count >= total_results or not vulnerabilities:
            break

        start_index += len(vulnerabilities)
        time.sleep(session["page_delay"])

    return list(by_id.values()), total_results, raw_count


def _write_delta_file(output_dir, chunk_start, chunk_end, vulnerabilities, manifest_name=None):
    """Writes the delta JSON atomically and optionally records its SHA-256 in <output_dir>/<manifest_name>."""
    os.makedirs(output_dir, exist_ok=True)
    filename = f"cve_delta_{chunk_end.replace(':', '-')}.json"
    output_path = os.path.join(output_dir, filename)
    payload = {
        "export_metadata": {
            "start_time": chunk_start,
            "end_time": chunk_end,
            "total_records": len(vulnerabilities),
        },
        "vulnerabilities": vulnerabilities,
    }
    with atomic_open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    if manifest_name:
        write_manifest_entry(output_dir, manifest_name, filename, sha256_file(output_path))
    return output_path


def fetch_nvd_delta(
    api_url=DEFAULT_NVD_API_URL,
    timestamp_file=DEFAULT_TIMESTAMP_FILE,
    output_dir=DEFAULT_OUTPUT_DIR,
    api_key=None,
    timeout=30,
    overlap_hours=DEFAULT_OVERLAP_HOURS,
    write_checksum=True,
):
    """Fetches CVEs modified since the last run and writes them to JSON delta files.

    The first window starts overlap_hours before the checkpoint so late-indexed changes are not missed.
    Every window produces a delta file (possibly empty). When write_checksum is True, each file is listed
    in this run's SHA256SUMS_<run time>.txt so the import side can verify integrity and gaps.
    Returns True on success, False on failure.
    """
    checkpoint_datetime = parse_nvd_timestamp(get_last_timestamp(timestamp_file))
    run_end_datetime = utc_now().replace(microsecond=0)
    manifest_name = manifest_name_for_run(format_nvd_timestamp(run_end_datetime)) if write_checksum else None

    # NVD rate limits: 5 requests / 30s without a key, 50 / 30s with a key.
    session = {
        "headers": {"apiKey": api_key} if api_key else {},
        "page_delay": 0.6 if api_key else 6.0,
    }

    if checkpoint_datetime >= run_end_datetime:
        logger.info("Timestamp is current; no updates to fetch.")
        return True

    start_datetime = checkpoint_datetime - datetime.timedelta(hours=overlap_hours)
    while start_datetime < run_end_datetime:
        chunk_end_datetime = min(
            start_datetime + datetime.timedelta(days=DELTA_CHUNK_DAYS),
            run_end_datetime,
        )
        chunk_start = format_nvd_timestamp(start_datetime)
        chunk_end = format_nvd_timestamp(chunk_end_datetime)

        for attempt in range(1, CHUNK_RETRIES + 1):
            logger.info("Fetching updates from %s to %s from %s", chunk_start, chunk_end, api_url)
            result = _fetch_window(api_url, chunk_start, chunk_end, session, api_key, timeout)
            if result is None:
                return False
            vulnerabilities, total_results, raw_count = result
            # Records that move between pages during paging show up as duplicates (and others are skipped).
            if len(vulnerabilities) == total_results:
                break
            logger.warning(
                "Window %s to %s: %d unique CVEs (%d received) but NVD reported %d (attempt %d/%d)",
                chunk_start, chunk_end, len(vulnerabilities), raw_count, total_results, attempt, CHUNK_RETRIES,
            )
            if attempt < CHUNK_RETRIES:
                time.sleep(session["page_delay"])
        else:
            logger.error("Window %s to %s is inconsistent after %d attempts; not checkpointing.",
                         chunk_start, chunk_end, CHUNK_RETRIES)
            return False

        output_path = _write_delta_file(output_dir, chunk_start, chunk_end, vulnerabilities, manifest_name)
        if vulnerabilities:
            logger.info("Successfully generated delta file: %s (%d records)", output_path, len(vulnerabilities))
        else:
            logger.info("No new or updated CVEs in this window; wrote empty delta file %s", output_path)

        # Checkpoint after each complete, saved chunk so a later failure can resume here.
        save_current_timestamp(timestamp_file, chunk_end)
        start_datetime = chunk_end_datetime
        if start_datetime < run_end_datetime:
            time.sleep(session["page_delay"])

    return True


def build_manifest(feeds_dir=DEFAULT_FEEDS_DIR, manifest_file=DEFAULT_MANIFEST_FILE, write_checksum=True):
    """Writes a CSV (cveId,lastModified,vulnStatus) of every CVE in the yearly feeds, plus an optional .sha256 file.

    Returns True on success, False on failure.
    """
    feed_files = sorted(glob.glob(os.path.join(feeds_dir, "nvdcve-2.0-[0-9][0-9][0-9][0-9].json")))
    if not feed_files:
        logger.error("No yearly feed files (nvdcve-2.0-<year>.json) found in %s", feeds_dir)
        return False

    records = {}
    feed_timestamps = []
    for path in feed_files:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if data.get("timestamp"):
            feed_timestamps.append(data["timestamp"])
        vulnerabilities = data.get("vulnerabilities", [])
        for vulnerability in vulnerabilities:
            cve = vulnerability["cve"]
            row = (cve.get("lastModified", ""), cve.get("vulnStatus", ""))
            existing = records.get(cve["id"])
            if existing is not None:
                logger.warning("%s appears in more than one feed; keeping the newest", cve["id"])
                row = max(existing, row, key=lambda r: (_timestamp_key(r[0]), r[1]))
            records[cve["id"]] = row
        logger.info("%s: %d CVEs", os.path.basename(path), len(vulnerabilities))

    def sort_key(cve_id):
        parts = cve_id.split("-", 2)
        if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
            return (0, int(parts[1]), int(parts[2]), cve_id)
        return (1, 0, 0, cve_id)

    with atomic_open(manifest_file, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["cveId", "lastModified", "vulnStatus"])
        for cve_id in sorted(records, key=sort_key):
            writer.writerow([cve_id, *records[cve_id]])

    if write_checksum:
        with atomic_open(manifest_file + ".sha256", "w", encoding="utf-8", newline="\n") as f:
            f.write(f"{sha256_file(manifest_file)}  {os.path.basename(manifest_file)}\n")
    logger.info(
        "Wrote manifest %s with %d CVEs from %d feed file(s) (feeds generated up to %s)",
        manifest_file, len(records), len(feed_files), max(feed_timestamps) if feed_timestamps else "unknown",
    )
    return True


def get_feed_meta_sha256(feeds_url, name, timeout=30):
    """Returns the lowercase SHA-256 of the uncompressed feed from its .meta file."""
    response = requests.get(f"{feeds_url}/{name}.meta", timeout=timeout)
    response.raise_for_status()
    for line in response.text.splitlines():
        if line.startswith("sha256:"):
            return line.split(":", 1)[1].strip().lower()
    raise ValueError(f"No sha256 found in {name}.meta")


def download_feed(feeds_url, name, json_path, expected_sha256, timeout=30):
    """Streams <name>.json.gz, decompresses it to json_path and verifies its SHA-256."""
    part_path = json_path + ".part"
    digest = hashlib.sha256()
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)  # gzip format
    try:
        with requests.get(f"{feeds_url}/{name}.json.gz", stream=True, timeout=timeout) as response:
            response.raise_for_status()
            with open(part_path, "wb") as out:
                for chunk in response.iter_content(chunk_size=1024 * 1024):
                    data = decompressor.decompress(chunk)
                    digest.update(data)
                    out.write(data)
                data = decompressor.flush()
                digest.update(data)
                out.write(data)
        actual = digest.hexdigest()
        if actual != expected_sha256:
            raise ValueError(f"SHA-256 mismatch (expected {expected_sha256}, got {actual})")
        os.replace(part_path, json_path)
    finally:
        if os.path.exists(part_path):
            os.remove(part_path)


def download_all_feeds(
    feeds_dir=DEFAULT_FEEDS_DIR,
    start_year=FIRST_FEED_YEAR,
    end_year=None,
    feeds_url=DEFAULT_FEEDS_URL,
    force=False,
    timeout=30,
):
    """Downloads the NVD JSON 2.0 yearly feeds, skipping years that are already up to date.

    Returns True if every year succeeded, False otherwise.
    """
    end_year = end_year or utc_now().year
    os.makedirs(feeds_dir, exist_ok=True)
    logger.info("Downloading yearly feeds %d-%d from %s into %s", start_year, end_year, feeds_url, feeds_dir)

    failed = []
    for year in range(start_year, end_year + 1):
        name = f"nvdcve-2.0-{year}"
        json_path = os.path.join(feeds_dir, f"{name}.json")
        for attempt in range(1, FEED_RETRIES + 1):
            try:
                expected = get_feed_meta_sha256(feeds_url, name, timeout)
                if not force and os.path.exists(json_path) and sha256_file(json_path) == expected:
                    logger.info("[%d] up to date, skipping", year)
                    break
                logger.info("[%d] downloading %s.json.gz", year, name)
                download_feed(feeds_url, name, json_path, expected, timeout)
                logger.info("[%d] OK", year)
                break
            except (requests.exceptions.RequestException, ValueError, zlib.error, OSError) as e:
                logger.warning("[%d] attempt %d/%d failed: %s", year, attempt, FEED_RETRIES, e)
                if attempt == FEED_RETRIES:
                    failed.append(year)
                else:
                    time.sleep(5 * attempt)

    if failed:
        logger.error("Failed years: %s", ", ".join(map(str, failed)))
        return False
    logger.info("All feeds from %d to %d are in %s", start_year, end_year, feeds_dir)
    return True


def build_parser():
    parser = argparse.ArgumentParser(
        prog="fetch-nvd",
        description="Fetch CVEs modified since the last run from the NVD API and save them as JSON.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--api-key-file",
        default=DEFAULT_API_KEY_FILE,
        help="File containing the NVD API key (optional; the NVD_API_KEY env var is used if the file is missing)",
    )
    parser.add_argument(
        "--output-dir",
        default=DEFAULT_OUTPUT_DIR,
        help="Directory where delta JSON files are written",
    )
    parser.add_argument(
        "--timestamp-file",
        default=DEFAULT_TIMESTAMP_FILE,
        help="File storing the timestamp of the last successful run",
    )
    parser.add_argument(
        "--nvd-api-url",
        default=DEFAULT_NVD_API_URL,
        help="NVD CVE API endpoint URL",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30,
        help="HTTP request timeout in seconds",
    )
    parser.add_argument(
        "--overlap-hours",
        type=float,
        default=DEFAULT_OVERLAP_HOURS,
        help="Start each delta run this many hours before the checkpoint to catch late-indexed changes",
    )
    parser.add_argument(
        "--log",
        default=DEFAULT_LOG_FILE,
        help="Log file name (appended on each run)",
    )
    parser.add_argument(
        "--no-checksum",
        action="store_true",
        help="Do not write SHA-256 checksum files (SHA256SUMS_*.txt for deltas, <file>.sha256 for manifests)",
    )

    feeds = parser.add_argument_group("yearly data feeds (full CVE history)")
    feeds.add_argument(
        "--all-feeds",
        action="store_true",
        help="Download all yearly NVD JSON 2.0 data feeds instead of fetching an API delta",
    )
    feeds.add_argument(
        "--feeds-dir",
        default=DEFAULT_FEEDS_DIR,
        help="Directory where yearly feed JSON files are written",
    )
    feeds.add_argument(
        "--start-year",
        type=int,
        default=FIRST_FEED_YEAR,
        help="First feed year to download",
    )
    feeds.add_argument(
        "--end-year",
        type=int,
        default=None,
        help="Last feed year to download (default: current year)",
    )
    feeds.add_argument(
        "--feeds-url",
        default=DEFAULT_FEEDS_URL,
        help="Base URL of the NVD JSON 2.0 data feeds",
    )
    feeds.add_argument(
        "--force",
        action="store_true",
        help="Re-download feeds even if the local file is up to date",
    )
    feeds.add_argument(
        "--build-manifest",
        action="store_true",
        help="Write a CSV (cveId,lastModified,vulnStatus) of all CVEs in --feeds-dir for comparison with the "
             "air-gapped DB; combine with --all-feeds to download the feeds first",
    )
    feeds.add_argument(
        "--manifest-file",
        default=DEFAULT_MANIFEST_FILE,
        help="Output path of the --build-manifest CSV (a <file>.sha256 is written next to it)",
    )

    verify = parser.add_argument_group("import-side verification (no network needed)")
    verify.add_argument(
        "--verify-deltas",
        metavar="DIR",
        help="Verify the SHA256SUMS checksums and gap-free time coverage of the delta files in DIR",
    )
    verify.add_argument(
        "--since",
        help="With --verify-deltas: end_time of the last delta already imported; older files are ignored",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.verify_deltas and (args.all_feeds or args.build_manifest):
        parser.error("--verify-deltas cannot be combined with --all-feeds or --build-manifest")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.overlap_hours < 0:
        parser.error("--overlap-hours cannot be negative")
    if args.end_year is not None and args.start_year > args.end_year:
        parser.error("--start-year must be less than or equal to --end-year")
    setup_logging(args.log)
    try:
        logger.info("Starting fetch-nvd run")
        if args.verify_deltas:
            ok = verify_deltas(args.verify_deltas, args.since)
        elif args.all_feeds or args.build_manifest:
            ok = True
            if args.all_feeds:
                ok = download_all_feeds(
                    feeds_dir=args.feeds_dir,
                    start_year=args.start_year,
                    end_year=args.end_year,
                    feeds_url=args.feeds_url,
                    force=args.force,
                    timeout=args.timeout,
                )
            if ok and args.build_manifest:
                ok = build_manifest(
                    feeds_dir=args.feeds_dir,
                    manifest_file=args.manifest_file,
                    write_checksum=not args.no_checksum,
                )
        else:
            api_key = read_api_key(args.api_key_file) or _normalize_api_key(os.environ.get("NVD_API_KEY"))
            if not api_key:
                logger.warning("No NVD API key provided; requests will be heavily rate limited.")
            ok = fetch_nvd_delta(
                api_url=args.nvd_api_url,
                timestamp_file=args.timestamp_file,
                output_dir=args.output_dir,
                api_key=api_key,
                timeout=args.timeout,
                overlap_hours=args.overlap_hours,
                write_checksum=not args.no_checksum,
            )
    except Exception:
        logger.exception("Unexpected error")
        ok = False
    logger.info("Run finished: %s", "success" if ok else "FAILED")
    close_logging()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
