# fetch-nvd

Fetch CVE data from the [NIST National Vulnerability Database (NVD)](https://nvd.nist.gov/) and save it as JSON files.

- **Delta mode** (default): fetches all CVEs modified since the previous successful run (or the last 24 hours on
  the first run) from the [NVD API v2.0](https://nvd.nist.gov/developers/vulnerabilities), writes them to
  `cve_delta_<end-time>.json` in the output directory, and records the end time in a timestamp file. Long
  ranges are fetched and saved in 30-day chunks; the checkpoint is updated after each completed chunk.
- **Feeds mode** (`--all-feeds`): downloads the full CVE history from the
  [NVD JSON 2.0 yearly data feeds](https://nvd.nist.gov/vuln/data-feeds), one `nvdcve-2.0-<year>.json` file per year.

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

The program has two modes:

- **Delta mode** (default): fetches CVEs changed since the last run from the NVD API.
- **Feeds mode** (`--all-feeds`): downloads the full CVE history from the NVD yearly data feeds
  (see [Downloading all CVEs](#downloading-all-cves-yearly-data-feeds)).

| Option | Default | Mode | Description |
| --- | --- | --- | --- |
| `--api-key-file` | `api_key.txt` | delta | File containing the NVD API key |
| `--output-dir` | `delta_exports` | delta | Directory where delta JSON files are written |
| `--timestamp-file` | `last_run_timestamp.txt` | delta | File storing the timestamp of the last completed chunk |
| `--nvd-api-url` | `https://services.nvd.nist.gov/rest/json/cves/2.0` | delta | NVD CVE API endpoint |
| `--all-feeds` | off | feeds | Download all yearly data feeds instead of fetching an API delta |
| `--feeds-dir` | `nvd_feeds` | feeds | Directory where the yearly JSON files are written |
| `--start-year` | `2002` | feeds | First year to download |
| `--end-year` | current year | feeds | Last year to download |
| `--feeds-url` | `https://nvd.nist.gov/feeds/json/cve/2.0` | feeds | Base URL of the data feeds |
| `--force` | off | feeds | Re-download even if the local file is up to date |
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
