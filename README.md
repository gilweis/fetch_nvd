# fetch-nvd

Fetch CVE data from the [NIST National Vulnerability Database (NVD)](https://nvd.nist.gov/) and save it as JSON files.

- **Delta mode** (default): fetches all CVEs modified since the previous successful run (or the last 24 hours on
  the first run) from the [NVD API v2.0](https://nvd.nist.gov/developers/vulnerabilities), writes them to
  `cve_delta_<end-time>.json` in the output directory, and records the end time in a timestamp file. Long
  ranges are fetched and saved in 30-day chunks; the checkpoint is updated after each completed chunk.
  Each run overlaps the previous one, every chunk is checked for missing/duplicate records, and every file is
  listed with its SHA-256 in a per-run `SHA256SUMS_<run-time>.txt` (see [Keeping an air-gapped copy in sync](#keeping-an-air-gapped-copy-in-sync)).
- **Feeds mode** (`--all-feeds`): downloads the full CVE history from the
  [NVD JSON 2.0 yearly data feeds](https://nvd.nist.gov/vuln/data-feeds), one `nvdcve-2.0-<year>.json` file per year.
- **Manifest** (`--build-manifest`): writes a CSV of every CVE ID with its `lastModified` and `vulnStatus` from the
  yearly feeds, to compare against an air-gapped database.
- **Verify** (`--verify-deltas DIR`, or `python -m fetch_nvd.verify DIR`): import-side check of delta file
  checksums and gap-free time coverage.

## Installation

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install .
```

Or just install the dependencies: `pip install -r requirements.txt`.

## API key

An NVD API key is optional but highly recommended to avoid severe rate limiting.
Request one at <https://nvd.nist.gov/developers/request-an-api-key>, then either:

- put it in `api_key.txt` (or another file passed with `--api-key-file`), or
- set the `NVD_API_KEY` environment variable.

`api_key.txt` is listed in `.gitignore` so it is not committed.

## Usage

```bash
fetch-nvd [options]
# or
python -m fetch_nvd [options]
```

The program has four modes:

- **Delta mode** (default): fetches CVEs changed since the last run from the NVD API.
- **Feeds mode** (`--all-feeds`): downloads the full CVE history from the NVD yearly data feeds
  (see [Downloading all CVEs](#downloading-all-cves-yearly-data-feeds)).
- **Manifest mode** (`--build-manifest`): writes a CSV of all CVEs in `--feeds-dir` for air-gapped comparison.
- **Verify mode** (`--verify-deltas DIR`): verifies delta checksums and gap-free coverage offline.

| Option | Default | Mode | Description |
| --- | --- | --- | --- |
| `--api-key-file` | `api_key.txt` | delta | File containing the NVD API key |
| `--output-dir` | `delta_exports` | delta | Directory where delta JSON files are written |
| `--timestamp-file` | `last_run_timestamp.txt` | delta | File storing the timestamp of the last completed chunk |
| `--nvd-api-url` | `https://services.nvd.nist.gov/rest/json/cves/2.0` | delta | NVD CVE API endpoint |
| `--overlap-hours` | `6` | delta | Start each run this many hours before the checkpoint to catch late-indexed changes |
| `--all-feeds` | off | feeds | Download all yearly data feeds instead of fetching an API delta |
| `--feeds-dir` | `nvd_feeds` | feeds | Directory where the yearly JSON files are written |
| `--start-year` | `2002` | feeds | First year to download |
| `--end-year` | current year | feeds | Last year to download |
| `--feeds-url` | `https://nvd.nist.gov/feeds/json/cve/2.0` | feeds | Base URL of the data feeds |
| `--force` | off | feeds | Re-download even if the local file is up to date |
| `--build-manifest` | off | manifest | Write a CSV of all CVEs in `--feeds-dir` (combine with `--all-feeds` to download first) |
| `--manifest-file` | `cve_manifest.csv` | manifest | Output CSV path; a `<file>.sha256` is written next to it unless `--no-checksum` is set |
| `--no-checksum` | off | delta, manifest | Do not write SHA-256 checksum files (`SHA256SUMS_*.txt` or `<file>.sha256`) |
| `--verify-deltas DIR` | - | verify | Verify the `SHA256SUMS_*.txt` checksums and gap-free coverage of the delta files in `DIR` |
| `--since` | - | verify | `end_time` of the last delta already imported; older files are ignored |
| `--timeout` | `30` | both | HTTP request timeout in seconds |
| `--log` | `fetch_nvd.log` | both | Log file name (appended on each run) |

Examples:

```bash
# Delta mode: fetch CVEs changed since the last run
fetch-nvd --api-key-file C:\secrets\nvd.txt --output-dir exports --timestamp-file state\last_run.txt

# Feeds mode: download all CVEs from all years
fetch-nvd --all-feeds --feeds-dir D:\nvd_feeds

# Feeds mode: download only 2020 to 2024
fetch-nvd --all-feeds --start-year 2020 --end-year 2024
```

The exit code is `0` on success and `1` on failure. In delta mode, each completed 30-day chunk is saved as its
own JSON file and the timestamp checkpoint advances immediately after that file is saved. If a later chunk
fails, its data is retried on the next run while previously completed chunks remain saved and checkpointed.

Progress and errors are printed to the console and appended, with timestamps, to the log file
(`fetch_nvd.log` by default; change it with `--log`).
For HTTP errors, the log includes NVD's `message` response header when available. Check this detail for the
server's reason (for example, a date-range error); the HTTP status alone may not explain it.
API keys are redacted from delta-request error messages.

If NVD rejects the API key (it answers `404` with `message: Invalid apiKey.`), the program logs a warning and
continues without the key at the slower no-key rate. Request a new key at
<https://nvd.nist.gov/developers/request-an-api-key> and put it in the API key file.

> Note: the NVD API limits a single `lastModStartDate`/`lastModEndDate` range to 120 days.

## Downloading all CVEs (yearly data feeds)

The API delta fetcher only gets recent changes. To get the full CVE history, download the
[NVD JSON 2.0 yearly data feeds](https://nvd.nist.gov/vuln/data-feeds) (no API key needed), either with the
Python CLI or with the scripts in [`scripts/`](scripts). Each year is saved as `nvdcve-2.0-<year>.json`;
the 2002 file also contains all older CVEs.

Python (any OS):

```bash
fetch-nvd --all-feeds [--feeds-dir nvd_feeds] [--start-year 2002] [--end-year <current year>] [--force]
```

See the [Usage](#usage) options table for all feed options. Each year is retried up to 3 times; a file is only
replaced after its SHA-256 has been verified.

Windows (PowerShell):

```powershell
.\scripts\download_all_feeds.ps1 [-OutputDir nvd_feeds] [-StartYear 2002] [-EndYear <current year>] [-Force]
```

If script execution is blocked, run it with
`powershell -ExecutionPolicy Bypass -File .\scripts\download_all_feeds.ps1`.

Linux / macOS (requires `curl`, `gunzip`, `sha256sum`):

```bash
chmod +x scripts/download_all_feeds.sh
./scripts/download_all_feeds.sh [-o nvd_feeds] [-s 2002] [-e <current year>] [-f]
```

Both the CLI and the scripts check each year's `.meta` file and skip years whose local file already matches its SHA-256, so
re-running them only downloads years that changed. Every download is verified against the `.meta` SHA-256.
The exit code is `1` if any year failed. The full set is several GB uncompressed.

A typical setup: run `fetch-nvd --all-feeds` (or a feed script) once to get everything, then schedule `fetch-nvd` to get daily changes.

## Keeping an air-gapped copy in sync

**Online side (every delta run):**

- Each run starts `--overlap-hours` (default 6) before the checkpoint, so changes NVD indexes late are not missed.
  Overlapping windows return some CVEs twice; that is expected.
- Records are de-duplicated by CVE ID. If the number of unique CVEs differs from NVD's `totalResults` (records
  moved between pages while paging), the window is fetched again, up to 3 times; then the run fails without
  advancing the checkpoint.
- Every window writes a delta file, even an empty one, so the time chain never has holes. Each run writes its own
  checksum file, `SHA256SUMS_<run-time>.txt` (e.g. `SHA256SUMS_2026-12-02T05-24-22.000.txt`), listing the delta
  files from that run, so earlier runs' checksum files are never overwritten. They are compatible with
  `sha256sum -c`.

Transfer the new `cve_delta_*.json` files together with the new `SHA256SUMS_*.txt` files.

**Air-gap side (before each import):** only the Python standard library is needed.

```bash
python -m fetch_nvd.verify <delta_dir> --since <end_time of the last imported file>
# or: fetch-nvd --verify-deltas <delta_dir> --since <...>
```

The verifier reads every `SHA256SUMS_*.txt` in the directory (and a legacy `SHA256SUMS`, if present). It fails
(exit code `1`) if a file is corrupted, not listed in any checksum file, listed but missing, has conflicting
checksums, has a wrong
`total_records`, or if there is a time gap between the windows (or between `--since` and the first file). On
success it prints the import order and the next `--since` value. Import with an upsert keyed on the CVE ID,
replacing a stored record only if the incoming `lastModified` is the same or newer. Keep rejected CVEs
(`vulnStatus = "Rejected"`) as updates. Do not delete them.

Delta files created before this feature have no checksum entry; pass a `--since` at or after their end time.

**Periodic full comparison (weekly/monthly):**

```bash
fetch-nvd --all-feeds --build-manifest --manifest-file cve_manifest.csv
```

This writes `cve_manifest.csv` (`cveId,lastModified,vulnStatus`, one row per CVE, sorted) and
`cve_manifest.csv.sha256`. Transfer both and compare them with the air-gapped DB:

- a CVE ID in the manifest but not in the DB is **missing**,
- a DB `lastModified` older than the manifest's is **stale**.

Fetch those CVEs again, or transfer the affected yearly feed. A DB record newer than the manifest is fine; the feeds
are generated once a day.

## Output format

```json
{
  "export_metadata": {
    "start_time": "2026-11-15T13:00:00.000",
    "end_time": "2026-11-16T13:00:00.000",
    "total_records": 123
  },
  "vulnerabilities": [ ... ]
}
```

## Development

```bash
pip install -e .[dev]
pytest
```

## License

[MIT](LICENSE)
