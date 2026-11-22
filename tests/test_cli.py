import gzip
import hashlib
import json
from unittest import mock

from fetch_nvd import cli


def _response(payload):
    resp = mock.Mock()
    resp.json.return_value = payload
    resp.raise_for_status.return_value = None
    return resp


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
        _response({"totalResults": 3, "vulnerabilities": [{"id": 1}, {"id": 2}]}),
        _response({"totalResults": 3, "vulnerabilities": [{"id": 3}]}),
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
    with mock.patch.object(cli.requests, "get", side_effect=cli.requests.exceptions.ConnectionError("boom")):
        ok = cli.fetch_nvd_delta(timestamp_file=str(ts_file), output_dir=str(tmp_path / "out"))

    assert ok is False
    assert ts_file.read_text() == "2026-01-01T00:00:00.000"


def test_completed_delta_chunk_is_saved_and_checkpointed_before_later_failure(tmp_path):
    ts_file = tmp_path / "ts.txt"
    ts_file.write_text("2026-01-01T00:00:00.000")
    out_dir = tmp_path / "out"
    pages = [
        _response({"totalResults": 1, "vulnerabilities": [{"id": "CVE-1"}]}),
        cli.requests.exceptions.ConnectionError("temporary failure"),
    ]

    with mock.patch.object(cli, "utc_now", return_value=cli.datetime.datetime(2026, 3, 15)), \
            mock.patch.object(cli.requests, "get", side_effect=pages) as get, \
            mock.patch.object(cli.time, "sleep"):
        ok = cli.fetch_nvd_delta(timestamp_file=str(ts_file), output_dir=str(out_dir))

    assert ok is False
    assert get.call_args_list[0].kwargs["params"]["lastModStartDate"] == "2026-01-01T00:00:00.000"
    assert get.call_args_list[0].kwargs["params"]["lastModEndDate"] == "2026-01-31T00:00:00.000"
    assert ts_file.read_text() == "2026-01-31T00:00:00.000"
    files = list(out_dir.glob("cve_delta_*.json"))
    assert len(files) == 1
    saved = json.loads(files[0].read_text(encoding="utf-8"))
    assert saved["vulnerabilities"] == [{"id": "CVE-1"}]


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
