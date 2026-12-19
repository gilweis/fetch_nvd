#!/usr/bin/env bash
# Downloads the NVD JSON 2.0 yearly CVE feeds (all years) and extracts them.
#
# For each year, the .meta file is checked first. If the extracted JSON already
# exists and its SHA-256 matches the .meta file, the year is skipped. Otherwise the
# .json.gz feed is downloaded, extracted and verified against the .meta SHA-256.
#
# Usage: scripts/download_all_feeds.sh [-o OUTPUT_DIR] [-s START_YEAR] [-e END_YEAR] [-u BASE_URL] [-f]
#   -o  output directory            (default: nvd_feeds)
#   -s  first year                  (default: 2002, which also contains older CVEs)
#   -e  last year                   (default: current year)
#   -u  feed base URL               (default: https://nvd.nist.gov/feeds/json/cve/2.0)
#   -f  force download even if the local file is up to date

set -uo pipefail

OUTPUT_DIR="nvd_feeds"
START_YEAR=2002
END_YEAR="$(date +%Y)"
BASE_URL="https://nvd.nist.gov/feeds/json/cve/2.0"
FORCE=0

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while getopts "o:s:e:u:fh" opt; do
    case "$opt" in
        o) OUTPUT_DIR="$OPTARG" ;;
        s) START_YEAR="$OPTARG" ;;
        e) END_YEAR="$OPTARG" ;;
        u) BASE_URL="$OPTARG" ;;
        f) FORCE=1 ;;
        h) usage 0 ;;
        *) usage 1 ;;
    esac
done

for cmd in curl gunzip sha256sum; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "Error: '$cmd' is required" >&2; exit 1; }
done

mkdir -p "$OUTPUT_DIR" || exit 1
failed=()

for ((year = START_YEAR; year <= END_YEAR; year++)); do
    name="nvdcve-2.0-$year"
    json="$OUTPUT_DIR/$name.json"
    gz="$OUTPUT_DIR/$name.json.gz"

    expected="$(curl -fsSL --retry 3 "$BASE_URL/$name.meta" | tr -d '\r' \
        | sed -n 's/^sha256:\([0-9A-Fa-f]\{64\}\).*/\1/p' | tr 'A-F' 'a-f')"
    if [[ -z "$expected" ]]; then
        echo "[$year] failed: could not read $name.meta" >&2
        failed+=("$year")
        continue
    fi

    if [[ "$FORCE" -eq 0 && -f "$json" ]]; then
        actual="$(sha256sum "$json" | cut -d' ' -f1)"
        if [[ "$actual" == "$expected" ]]; then
            echo "[$year] up to date, skipping"
            continue
        fi
    fi

    tmp_json="$json.part"
    echo "[$year] downloading $name.json.gz"
    if ! curl -fsSL --retry 3 -o "$gz" "$BASE_URL/$name.json.gz" || ! gunzip -c "$gz" > "$tmp_json"; then
        echo "[$year] failed: download or extraction error" >&2
        rm -f "$gz" "$tmp_json"
        failed+=("$year")
        continue
    fi
    rm -f "$gz"

    actual="$(sha256sum "$tmp_json" | cut -d' ' -f1)"
    if [[ "$actual" != "$expected" ]]; then
        echo "[$year] failed: SHA-256 mismatch (expected $expected, got $actual)" >&2
        rm -f "$tmp_json"
        failed+=("$year")
        continue
    fi
    mv -f "$tmp_json" "$json"
    echo "[$year] OK"
done

if (( ${#failed[@]} > 0 )); then
    echo "Failed years: ${failed[*]}" >&2
    exit 1
fi
echo "All feeds from $START_YEAR to $END_YEAR are in $OUTPUT_DIR"
