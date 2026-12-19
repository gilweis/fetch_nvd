import gzip
import hashlib
import json
import subprocess
import sys
from unittest import mock

import pytest

from fetch_nvd import cli, verify


def _response(payload):
    resp = mock.Mock()
    resp.json.return_value = payload
    resp.raise_for_status.return_value = None
    return resp


def _vuln(cve_id, last_modified="2026-01-01T00:00:00.000", status="Analyzed"):
    return {"cve": {"id": cve_id, "lastModified": last_modified, "vulnStatus": status}}


def _fake_feed_server(feeds, gz_calls):
    """Returns a requests.get replacement serving .meta and .json.gz for the given {name: bytes} feeds."""
    def fake_get(url, **kwargs):
        name = url.rsplit("/", 1)[1].replace(".json.gz", "").replace(".meta", "")
        resp = mock.MagicMock()
        if name not in feeds:
            resp.raise_for_status.side_effect = cli.requests.exceptions.HTTPError("404")
        elif url.endswith(".meta"):
            resp.text = f"size:{len(feeds[name])}\nsha256:{hashlib.sha256(feeds[name]).hexdigest().upper()}\n"
        else:
            gz_calls.append(name)
            data = gzip.compress(feeds[name])
            resp.__enter__.return_value = resp
            resp.iter_content.return_value = [data[:10], data[10:]]
        return resp
    return fake_get


def test_main_uses_named_parameters_and_paginates(tmp_path):
    key_file = tmp_path / "key.txt"
    key_file.write_text("secret\n")
    out_dir = tmp_path / "out"
    ts_file = tmp_path / "state" / "ts.txt"
    log_file = tmp_path / "logs" / "run.log"

    pages = [
        _response({"totalResults": 3, "vulnerabilities": [_vuln("CVE-2026-1"), _vuln("CVE-2026-2")]}),
        _response({"totalResults": 3, "vulnerabilities": [_vuln("CVE-2026-3")]}),
    ]
    with mock.patch.object(cli.requests, "get", side_effect=pages) as get, \
            mock.patch.object(cli.time, "sleep"):
        rc = cli.main([
            "--api-key-file", str(key_file),
            "--output-dir", str(out_dir),
            "--timestamp-file", str(ts_file),
            "--nvd-api-url", "https://example.test/api",
            "--log", str(log_file),
        ])

    assert rc == 0
    assert get.call_args.args[0] == "https://example.test/api"
    assert get.call_args.kwargs["headers"] == {"apiKey": "secret"}
    files = list(out_dir.glob("cve_delta_*.json"))
    assert len(files) == 1
    data = json.loads(files[0].read_text(encoding="utf-8"))
    assert data["export_metadata"]["total_records"] == 3
    assert ts_file.read_text() == data["export_metadata"]["end_time"]
    log_text = log_file.read_text(encoding="utf-8")
    assert "Successfully generated delta file" in log_text
    assert "Run finished: success" in log_text
    assert "secret" not in log_text


def test_failure_does_not_update_timestamp(tmp_path):
    ts_file = tmp_path / "ts.txt"
    ts_file.write_text("2026-01-01T00:00:00.000")
    with mock.patch.object(cli.requests, "get", side_effect=cli.requests.exceptions.ConnectionError("boom")) as get, \
            mock.patch.object(cli.time, "sleep"):
        ok = cli.fetch_nvd_delta(timestamp_file=str(ts_file), output_dir=str(tmp_path / "out"))

    assert ok is False
    assert get.call_count == cli.PAGE_RETRIES
    assert ts_file.read_text() == "2026-01-01T00:00:00.000"


def test_invalid_api_key_falls_back_to_no_key_without_exposing_it(tmp_path):
    ts_file = tmp_path / "ts.txt"
    ts_file.write_text("2026-11-23T07:11:06.000")
    key_file = tmp_path / "key.txt"
    key_file.write_text("test-secret")
    log_file = tmp_path / "run.log"
    rejected = cli.requests.Response()
    rejected.status_code = 404
    rejected.url = cli.DEFAULT_NVD_API_URL
    rejected.headers["message"] = "Invalid apiKey: test-secret"
    ok_page = _response({"totalResults": 1, "vulnerabilities": [_vuln("CVE-2026-1")]})
    ok_page.status_code = 200
    ok_page.headers = {}
    seen_headers = []

    def fake_get(url, params=None, headers=None, timeout=None):
        seen_headers.append(dict(headers))
        return rejected if "apiKey" in headers else ok_page

    with mock.patch.object(cli.requests, "get", side_effect=fake_get), \
            mock.patch.object(cli.time, "sleep"), \
            mock.patch.object(cli, "utc_now", return_value=cli.datetime.datetime(2026, 11, 24, 7, 11, 6)):
        result = cli.main([
            "--timestamp-file", str(ts_file),
            "--api-key-file", str(key_file),
            "--output-dir", str(tmp_path / "out"),
            "--log", str(log_file),
        ])

    assert result == 0
    assert seen_headers == [{"apiKey": "test-secret"}, {}]
    assert ts_file.read_text() == "2026-11-24T07:11:06.000"
    assert len(list((tmp_path / "out").glob("cve_delta_*.json"))) == 1
    logged = log_file.read_text(encoding="utf-8")
    assert "NVD rejected the API key (Invalid apiKey: [redacted])" in logged
    assert "test-secret" not in logged


def test_completed_delta_chunk_is_saved_and_checkpointed_before_later_failure(tmp_path):
    ts_file = tmp_path / "ts.txt"
    ts_file.write_text("2026-01-01T00:00:00.000")
    out_dir = tmp_path / "out"
    pages = [
        _response({"totalResults": 1, "vulnerabilities": [_vuln("CVE-2026-1")]}),
        *[cli.requests.exceptions.ConnectionError("temporary failure")] * cli.PAGE_RETRIES,
    ]

    with mock.patch.object(cli, "utc_now", return_value=cli.datetime.datetime(2026, 3, 15)), \
            mock.patch.object(cli.requests, "get", side_effect=pages) as get, \
            mock.patch.object(cli.time, "sleep") as sleep:
        ok = cli.fetch_nvd_delta(timestamp_file=str(ts_file), output_dir=str(out_dir), overlap_hours=0)

    assert ok is False
    assert get.call_args_list[0].kwargs["params"]["lastModStartDate"] == "2026-01-01T00:00:00.000"
    assert get.call_args_list[0].kwargs["params"]["lastModEndDate"] == "2026-01-31T00:00:00.000"
    assert sleep.call_count >= 1  # Rate-limit delay between chunks and retries
    assert ts_file.read_text() == "2026-01-31T00:00:00.000"
    files = list(out_dir.glob("cve_delta_*.json"))
    assert len(files) == 1
    saved = json.loads(files[0].read_text(encoding="utf-8"))
    assert saved["vulnerabilities"] == [_vuln("CVE-2026-1")]


def test_placeholder_api_key_is_ignored(tmp_path):
    key_file = tmp_path / "key.txt"
    key_file.write_text(cli.PLACEHOLDER_API_KEY)
    assert cli.read_api_key(str(key_file)) is None
    assert cli.read_api_key(str(tmp_path / "missing.txt")) is None

def test_all_feeds_downloads_verifies_and_skips_unchanged(tmp_path):
    feeds = {"nvdcve-2.0-2002": b'{"year": 2002}', "nvdcve-2.0-2003": b'{"year": 2003}'}
    gz_calls = []
    feeds_dir = tmp_path / "feeds"
    args = ["--all-feeds", "--feeds-dir", str(feeds_dir), "--start-year", "2002", "--end-year", "2003",
            "--log", str(tmp_path / "run.log")]

    with mock.patch.object(cli.requests, "get", side_effect=_fake_feed_server(feeds, gz_calls)):
        assert cli.main(args) == 0
        assert (feeds_dir / "nvdcve-2.0-2002.json").read_bytes() == feeds["nvdcve-2.0-2002"]
        assert (feeds_dir / "nvdcve-2.0-2003.json").read_bytes() == feeds["nvdcve-2.0-2003"]

        feeds["nvdcve-2.0-2003"] = b'{"year": 2003, "changed": true}'
        assert cli.main(args) == 0

    assert gz_calls == ["nvdcve-2.0-2002", "nvdcve-2.0-2003", "nvdcve-2.0-2003"]
    assert (feeds_dir / "nvdcve-2.0-2003.json").read_bytes() == feeds["nvdcve-2.0-2003"]
    assert not list(feeds_dir.glob("*.part"))


def test_all_feeds_checksum_mismatch_fails_and_keeps_old_file(tmp_path):
    feeds_dir = tmp_path / "feeds"
    feeds_dir.mkdir()
    old = feeds_dir / "nvdcve-2.0-2002.json"
    old.write_bytes(b"old")
    gz_calls = []
    fake_get = _fake_feed_server({"nvdcve-2.0-2002": b"new"}, gz_calls)

    def corrupt_get(url, **kwargs):
        resp = fake_get(url, **kwargs)
        if url.endswith(".gz"):
            resp.iter_content.return_value = [gzip.compress(b"corrupted")]
        return resp

    with mock.patch.object(cli.requests, "get", side_effect=corrupt_get), \
            mock.patch.object(cli.time, "sleep"):
        ok = cli.download_all_feeds(feeds_dir=str(feeds_dir), start_year=2002, end_year=2002)

    assert ok is False
    assert len(gz_calls) == cli.FEED_RETRIES
    assert old.read_bytes() == b"old"
    assert not list(feeds_dir.glob("*.part"))

def test_overlap_and_duplicate_ids_trigger_refetch_and_files_verify(tmp_path):
    ts_file = tmp_path / "ts.txt"
    ts_file.write_text("2026-11-01T00:00:00.000")
    out_dir = tmp_path / "out"
    a, b = _vuln("CVE-2026-1"), _vuln("CVE-2026-2")
    pages = [
        # Records shifted between pages: CVE-2026-1 was returned twice and CVE-2026-2 was skipped.
        _response({"totalResults": 2, "vulnerabilities": [a]}),
        _response({"totalResults": 2, "vulnerabilities": [a]}),
        _response({"totalResults": 2, "vulnerabilities": [a, b]}),
    ]
    with mock.patch.object(cli, "utc_now", return_value=cli.datetime.datetime(2026, 11, 2)), \
            mock.patch.object(cli.requests, "get", side_effect=pages) as get, \
            mock.patch.object(cli.time, "sleep"):
        assert cli.fetch_nvd_delta(timestamp_file=str(ts_file), output_dir=str(out_dir), overlap_hours=6)

    assert get.call_args_list[0].kwargs["params"]["lastModStartDate"] == "2026-10-31T18:00:00.000"
    assert get.call_count == 3
    first = out_dir / "cve_delta_2026-11-02T00-00-00.000.json"
    assert json.loads(first.read_text(encoding="utf-8"))["vulnerabilities"] == [a, b]

    # A window with no changes still produces a (empty) file so the chain has no gap.
    with mock.patch.object(cli, "utc_now", return_value=cli.datetime.datetime(2026, 11, 3)), \
            mock.patch.object(cli.requests, "get", return_value=_response({"totalResults": 0, "vulnerabilities": []})):
        assert cli.fetch_nvd_delta(timestamp_file=str(ts_file), output_dir=str(out_dir), overlap_hours=6)
    second = out_dir / "cve_delta_2026-11-03T00-00-00.000.json"
    assert json.loads(second.read_text(encoding="utf-8"))["export_metadata"]["total_records"] == 0

    # Each run writes its own timestamped manifest instead of overwriting a shared one.
    first_run = out_dir / "SHA256SUMS_2026-11-02T00-00-00.000.txt"
    second_run = out_dir / "SHA256SUMS_2026-11-03T00-00-00.000.txt"
    assert sorted(p.name for p in out_dir.glob("SHA256SUMS*")) == [first_run.name, second_run.name]
    assert set(verify.read_manifest(str(first_run))) == {first.name}
    assert set(verify.read_manifest(str(second_run))) == {second.name}
    assert verify.verify_deltas(str(out_dir))
    assert verify.verify_deltas(str(out_dir), since="2026-11-02T00:00:00.000")

    second.write_text(second.read_text(encoding="utf-8").replace('"total_records": 0', '"total_records": 1'))
    assert not verify.verify_deltas(str(out_dir), since="2026-11-02T00:00:00.000")
    first.unlink()
    assert not verify.verify_deltas(str(out_dir))


def test_persistent_count_mismatch_fails_without_checkpoint(tmp_path):
    ts_file = tmp_path / "ts.txt"
    ts_file.write_text("2026-11-01T00:00:00.000")
    out_dir = tmp_path / "out"
    page = _response({"totalResults": 2, "vulnerabilities": [_vuln("CVE-2026-1"), _vuln("CVE-2026-1")]})
    with mock.patch.object(cli, "utc_now", return_value=cli.datetime.datetime(2026, 11, 2)), \
            mock.patch.object(cli.requests, "get", return_value=page) as get, \
            mock.patch.object(cli.time, "sleep"):
        assert not cli.fetch_nvd_delta(timestamp_file=str(ts_file), output_dir=str(out_dir))

    assert get.call_count == cli.CHUNK_RETRIES
    assert ts_file.read_text() == "2026-11-01T00:00:00.000"
    assert not out_dir.exists()


def test_verify_detects_gap_and_unlisted_file(tmp_path):
    sums = "SHA256SUMS_2026-11-04T00-00-00.000.txt"
    cli._write_delta_file(str(tmp_path), "2026-11-01T00:00:00.000", "2026-11-02T00:00:00.000", [], sums)
    cli._write_delta_file(str(tmp_path), "2026-11-03T00:00:00.000", "2026-11-04T00:00:00.000", [], sums)
    assert not verify.verify_deltas(str(tmp_path))
    # Once everything up to 2026-11-03 is imported, the earlier gap no longer matters.
    assert verify.verify_deltas(str(tmp_path), since="2026-11-03T00:00:00.000")

    (tmp_path / "cve_delta_2026-11-05T00-00-00.000.json").write_text("{}")
    assert not verify.verify_deltas(str(tmp_path), since="2026-11-04T00:00:00.000")


def test_build_manifest_from_yearly_feeds(tmp_path):
    feeds_dir = tmp_path / "feeds"
    feeds_dir.mkdir()
    (feeds_dir / "nvdcve-2.0-2024.json").write_text(json.dumps({
        "timestamp": "2026-12-01T03:00:00.000",
        "vulnerabilities": [_vuln("CVE-2024-10", "2026-02-01T00:00:00.000"), _vuln("CVE-2024-9")],
    }))
    (feeds_dir / "nvdcve-2.0-2025.json").write_text(json.dumps({
        "vulnerabilities": [_vuln("CVE-2025-1", status="Rejected")],
    }))
    (feeds_dir / "nvdcve-2.0-modified.json").write_text(json.dumps({"vulnerabilities": [_vuln("CVE-2099-1")]}))
    manifest = tmp_path / "out" / "manifest.csv"

    assert cli.main(["--build-manifest", "--feeds-dir", str(feeds_dir), "--manifest-file", str(manifest),
                     "--log", str(tmp_path / "run.log")]) == 0

    assert manifest.read_text(encoding="utf-8").splitlines() == [
        "cveId,lastModified,vulnStatus",
        "CVE-2024-9,2026-01-01T00:00:00.000,Analyzed",
        "CVE-2024-10,2026-02-01T00:00:00.000,Analyzed",
        "CVE-2025-1,2026-01-01T00:00:00.000,Rejected",
    ]
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    assert (tmp_path / "out" / "manifest.csv.sha256").read_text() == f"{digest}  manifest.csv\n"


def test_transient_error_retries_and_succeeds(tmp_path):
    ts_file = tmp_path / "ts.txt"
    ts_file.write_text("2026-11-01T00:00:00.000")
    unavailable = cli.requests.Response()
    unavailable.status_code = 503
    unavailable.url = cli.DEFAULT_NVD_API_URL
    pages = [
        cli.requests.exceptions.ConnectionError("reset"),
        unavailable,
        _response({"totalResults": 1, "vulnerabilities": [_vuln("CVE-2026-1")]}),
    ]
    with mock.patch.object(cli, "utc_now", return_value=cli.datetime.datetime(2026, 11, 2)), \
            mock.patch.object(cli.requests, "get", side_effect=pages) as get, \
            mock.patch.object(cli.time, "sleep"):
        assert cli.fetch_nvd_delta(timestamp_file=str(ts_file), output_dir=str(tmp_path / "out"))
    assert get.call_count == 3


@pytest.mark.parametrize("bad_args", [
    ["--overlap-hours", "-1"],
    ["--timeout", "0"],
    ["--start-year", "2025", "--end-year", "2024"],
])
def test_main_rejects_invalid_arguments(bad_args):
    with pytest.raises(SystemExit) as exc:
        cli.main(bad_args)
    assert exc.value.code == 2


def test_env_api_key_is_stripped_and_placeholder_ignored(tmp_path, monkeypatch):
    ts_file = tmp_path / "ts.txt"
    ts_file.write_text("2026-11-01T00:00:00.000")
    log_file = tmp_path / "run.log"
    page = _response({"totalResults": 0, "vulnerabilities": []})
    monkeypatch.setenv("NVD_API_KEY", "  env-secret \n")
    with mock.patch.object(cli, "utc_now", return_value=cli.datetime.datetime(2026, 11, 2)), \
            mock.patch.object(cli.requests, "get", return_value=page) as get:
        assert cli.main([
            "--api-key-file", str(tmp_path / "missing.txt"),
            "--timestamp-file", str(ts_file),
            "--output-dir", str(tmp_path / "out"),
            "--log", str(log_file),
        ]) == 0
    assert get.call_args.kwargs["headers"] == {"apiKey": "env-secret"}

    monkeypatch.setenv("NVD_API_KEY", cli.PLACEHOLDER_API_KEY)
    with mock.patch.object(cli, "utc_now", return_value=cli.datetime.datetime(2026, 11, 3)), \
            mock.patch.object(cli.requests, "get", return_value=page) as get:
        assert cli.main([
            "--api-key-file", str(tmp_path / "missing.txt"),
            "--timestamp-file", str(ts_file),
            "--output-dir", str(tmp_path / "out"),
            "--log", str(log_file),
        ]) == 0
    assert get.call_args.kwargs["headers"] == {}


def test_fetch_nvd_delta_skips_when_checkpoint_is_current(tmp_path):
    ts_file = tmp_path / "ts.txt"
    ts_file.write_text("2026-11-05T00:00:00.000")
    with mock.patch.object(cli, "utc_now", return_value=cli.datetime.datetime(2026, 11, 5)), \
            mock.patch.object(cli.requests, "get") as get:
        assert cli.fetch_nvd_delta(timestamp_file=str(ts_file), output_dir=str(tmp_path / "out"))
    get.assert_not_called()


def test_all_feeds_force_redownloads_unchanged(tmp_path):
    feeds = {"nvdcve-2.0-2002": b'{"year": 2002}'}
    gz_calls = []
    feeds_dir = tmp_path / "feeds"
    with mock.patch.object(cli.requests, "get", side_effect=_fake_feed_server(feeds, gz_calls)):
        assert cli.download_all_feeds(feeds_dir=str(feeds_dir), start_year=2002, end_year=2002)
        assert cli.download_all_feeds(feeds_dir=str(feeds_dir), start_year=2002, end_year=2002, force=True)
    assert gz_calls == ["nvdcve-2.0-2002", "nvdcve-2.0-2002"]


def test_verify_handles_malformed_inputs_conflicts_and_legacy_manifest(tmp_path):
    # Invalid --since returns False instead of crashing
    assert not verify.verify_deltas(str(tmp_path), since="not-a-timestamp")

    sums = "SHA256SUMS_2026-11-03T00-00-00.000.txt"
    name = "cve_delta_2026-11-03T00-00-00.000.json"
    path = cli._write_delta_file(str(tmp_path), "2026-11-01T00:00:00.000", "2026-11-03T00:00:00.000", [], sums)
    assert verify.main([str(tmp_path)]) == 0
    assert cli.main(["--verify-deltas", str(tmp_path), "--log", str(tmp_path / "verify.log")]) == 0

    # Conflicting digest across legacy SHA256SUMS and per-run manifest
    legacy = tmp_path / "SHA256SUMS"
    legacy.write_text(f"{'0' * 64}  {name}\n", encoding="utf-8")
    assert not verify.verify_deltas(str(tmp_path))
    legacy.unlink()

    # Malformed manifest line and non-delta filename with --since
    bad_manifest = tmp_path / "SHA256SUMS_2026-11-04T00-00-00.000.txt"
    bad_manifest.write_text("bad-line-without-filename\n", encoding="utf-8")
    assert not verify.verify_deltas(str(tmp_path), since="2026-11-02T00:00:00.000")
    bad_manifest.write_text(f"{'a' * 64}  cve_manifest.csv\n", encoding="utf-8")
    assert not verify.verify_deltas(str(tmp_path), since="2026-11-02T00:00:00.000")
    bad_manifest.unlink()

    # Corrupt JSON listed with valid hash
    (tmp_path / name).write_text("{not-json", encoding="utf-8")
    verify.write_manifest_entry(str(tmp_path), sums, name, verify.sha256_file(path))
    assert not verify.verify_deltas(str(tmp_path))

    # Inverted window (start_time > end_time)
    inverted = json.dumps({
        "export_metadata": {
            "start_time": "2026-11-04T00:00:00.000",
            "end_time": "2026-11-03T00:00:00.000",
            "total_records": 0,
        },
        "vulnerabilities": [],
    })
    (tmp_path / name).write_text(inverted, encoding="utf-8")
    verify.write_manifest_entry(str(tmp_path), sums, name, verify.sha256_file(path))
    assert not verify.verify_deltas(str(tmp_path))


def test_verify_reports_earliest_start_for_nested_windows(tmp_path, caplog):
    sums = "SHA256SUMS_2026-11-05T00-00-00.000.txt"
    cli._write_delta_file(str(tmp_path), "2026-11-02T00:00:00.000", "2026-11-03T00:00:00.000", [], sums)
    cli._write_delta_file(str(tmp_path), "2026-11-01T00:00:00.000", "2026-11-04T00:00:00.000", [], sums)
    with caplog.at_level("INFO", logger="fetch_nvd.verify"):
        assert verify.verify_deltas(str(tmp_path))
    assert "continuous coverage from 2026-11-01T00:00:00 to 2026-11-04T00:00:00" in caplog.text


def test_build_manifest_deduplicates_with_parsed_timestamps_and_safe_sort(tmp_path):
    feeds_dir = tmp_path / "feeds"
    feeds_dir.mkdir()
    (feeds_dir / "nvdcve-2.0-2024.json").write_text(json.dumps({
        "vulnerabilities": [
            _vuln("CVE-2024-1", "2026-01-01T00:00:00Z", "Received"),
            _vuln("CUSTOM-ID", "2026-01-01T00:00:00.000", "Analyzed"),
        ],
    }))
    (feeds_dir / "nvdcve-2.0-2025.json").write_text(json.dumps({
        "vulnerabilities": [_vuln("CVE-2024-1", "2026-01-01T00:00:00.500", "Analyzed")],
    }))
    manifest = tmp_path / "manifest.csv"
    assert cli.build_manifest(feeds_dir=str(feeds_dir), manifest_file=str(manifest))
    assert manifest.read_text(encoding="utf-8").splitlines() == [
        "cveId,lastModified,vulnStatus",
        "CVE-2024-1,2026-01-01T00:00:00.500,Analyzed",
        "CUSTOM-ID,2026-01-01T00:00:00.000,Analyzed",
    ]


def test_verify_module_imports_without_requests():
    code = (
        "import sys; sys.modules['requests'] = None; "
        "import fetch_nvd.verify; print('ok')"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


def test_no_checksum_skips_delta_and_manifest_checksum_files(tmp_path):
    ts_file = tmp_path / "ts.txt"
    ts_file.write_text("2026-11-01T00:00:00.000")
    out_dir = tmp_path / "out"
    log_file = tmp_path / "run.log"
    page = _response({"totalResults": 1, "vulnerabilities": [_vuln("CVE-2026-1")]})
    with mock.patch.object(cli, "utc_now", return_value=cli.datetime.datetime(2026, 11, 2)), \
            mock.patch.object(cli.requests, "get", return_value=page):
        assert cli.main([
            "--no-checksum",
            "--timestamp-file", str(ts_file),
            "--output-dir", str(out_dir),
            "--log", str(log_file),
        ]) == 0
    assert len(list(out_dir.glob("cve_delta_*.json"))) == 1
    assert not list(out_dir.glob("SHA256SUMS*"))

    feeds_dir = tmp_path / "feeds"
    feeds_dir.mkdir()
    (feeds_dir / "nvdcve-2.0-2025.json").write_text(json.dumps({"vulnerabilities": [_vuln("CVE-2025-1")]}))
    manifest = tmp_path / "manifest.csv"
    assert cli.main([
        "--build-manifest",
        "--no-checksum",
        "--feeds-dir", str(feeds_dir),
        "--manifest-file", str(manifest),
        "--log", str(log_file),
    ]) == 0
    assert manifest.exists()
    assert not (tmp_path / "manifest.csv.sha256").exists()
