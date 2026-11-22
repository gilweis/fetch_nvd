"""Fetch delta CVE updates from the NVD API and export them as JSON files."""

import argparse
import datetime
import hashlib
import json
import logging
import os
import sys
import time
import zlib

import requests

DEFAULT_NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_TIMESTAMP_FILE = "last_run_timestamp.txt"
DEFAULT_OUTPUT_DIR = "delta_exports"
DEFAULT_API_KEY_FILE = "api_key.txt"
DEFAULT_LOG_FILE = "fetch_nvd.log"
DEFAULT_FEEDS_URL = "https://nvd.nist.gov/feeds/json/cve/2.0"
DEFAULT_FEEDS_DIR = "nvd_feeds"
FIRST_FEED_YEAR = 2002  # The 2002 feed also contains all older CVEs
FEED_RETRIES = 3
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


def read_api_key(api_key_file):
    """Returns the API key from the given file, or None if missing/placeholder."""
    if not api_key_file or not os.path.exists(api_key_file):
        return None
    with open(api_key_file, "r", encoding="utf-8") as f:
        key = f.read().strip()
    if not key or key == PLACEHOLDER_API_KEY:
        return None
    return key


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
    parent = os.path.dirname(timestamp_file)
    if parent:
        os.makedirs(parent, exist_ok=True)
    temporary_file = timestamp_file + ".tmp"
    try:
        with open(temporary_file, "w", encoding="utf-8") as f:
            f.write(timestamp_str)
        os.replace(temporary_file, timestamp_file)
    finally:
        if os.path.exists(temporary_file):
            os.remove(temporary_file)


def parse_nvd_timestamp(value):
    """Parses an NVD timestamp and returns a naive UTC datetime."""
    parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    return parsed


def format_nvd_timestamp(value):
    """Formats a UTC datetime to the millisecond precision accepted by the NVD API."""
    return value.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]


def fetch_nvd_delta(
    api_url=DEFAULT_NVD_API_URL,
    timestamp_file=DEFAULT_TIMESTAMP_FILE,
    output_dir=DEFAULT_OUTPUT_DIR,
    api_key=None,
    timeout=30,
):
    """Fetches CVEs modified since the last run and writes them to a JSON delta file.

    Returns True on success, False on failure.
    """
    start_time = get_last_timestamp(timestamp_file)
    start_datetime = parse_nvd_timestamp(start_time)
    run_end_datetime = utc_now().replace(microsecond=0)

    headers = {}
    if api_key:
        headers["apiKey"] = api_key
    # NVD rate limits: 5 requests / 30s without a key, 50 / 30s with a key.
    page_delay = 0.6 if api_key else 6.0

    if start_datetime >= run_end_datetime:
        logger.info("Timestamp is current; no updates to fetch.")
        return True

    while start_datetime < run_end_datetime:
        chunk_end_datetime = min(
            start_datetime + datetime.timedelta(days=DELTA_CHUNK_DAYS),
            run_end_datetime,
        )
        chunk_start = format_nvd_timestamp(start_datetime)
        chunk_end = format_nvd_timestamp(chunk_end_datetime)
        logger.info("Fetching updates from %s to %s from %s", chunk_start, chunk_end, api_url)

        params = {
            "lastModStartDate": chunk_start,
            "lastModEndDate": chunk_end,
            "resultsPerPage": RESULTS_PER_PAGE,
        }
        all_vulnerabilities = []
        start_index = 0

        while True:
            params["startIndex"] = start_index
            try:
                response = requests.get(api_url, params=params, headers=headers, timeout=timeout)
                response.raise_for_status()
                data = response.json()
            except (requests.exceptions.RequestException, ValueError) as e:
                logger.error("Error fetching data from NVD API: %s", e)
                return False

            vulnerabilities = data.get("vulnerabilities", [])
            all_vulnerabilities.extend(vulnerabilities)

            total_results = data.get("totalResults", 0)
            logger.info(
                "Retrieved %d vulnerabilities (Progress: %d/%d)",
                len(vulnerabilities), len(all_vulnerabilities), total_results,
            )

            if len(all_vulnerabilities) >= total_results or not vulnerabilities:
                break

            start_index += len(vulnerabilities)
            time.sleep(page_delay)

        if all_vulnerabilities:
            os.makedirs(output_dir, exist_ok=True)
            filename = f"cve_delta_{chunk_end.replace(':', '-')}.json"
            output_path = os.path.join(output_dir, filename)
            payload = {
                "export_metadata": {
                    "start_time": chunk_start,
                    "end_time": chunk_end,
                    "total_records": len(all_vulnerabilities),
                },
                "vulnerabilities": all_vulnerabilities,
            }
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)
            logger.info(
                "Successfully generated delta file: %s (%d records)",
                output_path, len(all_vulnerabilities),
            )
        else:
            logger.info("No new or updated CVEs found in this time window.")

        # Checkpoint after each complete, saved chunk so a later failure can resume here.
        save_current_timestamp(timestamp_file, chunk_end)
        start_datetime = chunk_end_datetime

    return True


def _sha256_of_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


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
                if not force and os.path.exists(json_path) and _sha256_of_file(json_path) == expected:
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
        "--log",
        default=DEFAULT_LOG_FILE,
        help="Log file name (appended on each run)",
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
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    setup_logging(args.log)
    try:
        logger.info("Starting fetch-nvd run")
        if args.all_feeds:
            ok = download_all_feeds(
                feeds_dir=args.feeds_dir,
                start_year=args.start_year,
                end_year=args.end_year,
                feeds_url=args.feeds_url,
                force=args.force,
                timeout=args.timeout,
            )
        else:
            api_key = read_api_key(args.api_key_file) or os.environ.get("NVD_API_KEY") or None
            if not api_key:
                logger.warning("No NVD API key provided; requests will be heavily rate limited.")
            ok = fetch_nvd_delta(
                api_url=args.nvd_api_url,
                timestamp_file=args.timestamp_file,
                output_dir=args.output_dir,
                api_key=api_key,
                timeout=args.timeout,
            )
    except Exception:
        logger.exception("Unexpected error")
        ok = False
    logger.info("Run finished: %s", "success" if ok else "FAILED")
    close_logging()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
