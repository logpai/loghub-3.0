"""No network or live deployments needed for the reader workflow."""

from collections import Counter, defaultdict
import csv
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
from urllib.error import HTTPError
from zipfile import ZipFile

import pytest

import quickstart
from tools import pin_release, prepare_dataset

from tools.dataset_loader import Loghub3Dataset
from tools import release_data as data


def test_all_release_links_share_one_tag(tmp_path, monkeypatch):
    monkeypatch.delenv("LOGHUB_ARCHIVE_DIR", raising=False)
    entries = data.manifest()["splits"]
    assert data.all_sources(cache_dir=tmp_path) == dict.fromkeys(prepare_dataset.SPLITS)
    for split, entry in entries.items():
        name = f"loghub-3.0-{split}.zip"
        assert entry["filename"] == name
        assert (
            entry["url"] == f"https://github.com/logpai/loghub-3.0/releases/download/v3.0.0/{name}"
        )
        assert 0 < entry["bytes"] < 2**31
        assert len(bytes.fromhex(entry["sha256"])) == 32


def test_repin_only_matching_records(tmp_path, monkeypatch):
    monkeypatch.setattr(pin_release, "SPLITS", {"base": ("base", 1)})
    row = dict(split="base", scenario="demo", round=1, role="blocked")
    monkeypatch.setattr(pin_release, "load_runs", lambda: [row])
    path = tmp_path / "loghub-3.0-base.zip"
    with ZipFile(path, "w") as archive:
        metadata = dict(split="base", scenarioId="demo", round=1, role="blocked")
        archive.writestr("metadata.jsonl", json.dumps(metadata))
    with pytest.raises(ValueError, match="fixed version tag"):
        pin_release.pinned_manifest(tmp_path, "latest")
    result = pin_release.pinned_manifest(tmp_path, "v3.0.1")
    entry = result["splits"]["base"]
    assert entry["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert entry["url"].endswith("/v3.0.1/loghub-3.0-base.zip")
    assert result["templatesSha256"] == data.manifest()["templatesSha256"]
    row["round"] = 2
    with pytest.raises(ValueError, match="Run identities disagree"):
        pin_release.pinned_manifest(tmp_path, "v3.0.1")


def test_tables_pair_and_join():
    rows = data.load_runs()
    assert len(rows) == 698
    assert len({row["scenario"] for row in rows}) == 40
    assert len({row["component"] for row in rows}) == 27
    roles = defaultdict(set)
    for r in rows:
        roles[r["split"], r["scenario"], r["round"]].add(r["role"])
    assert len(roles) == 349
    for (split, _, _), pair in roles.items():
        assert pair == ({"fault", "sham"} if split == "faults" else {"exploited", "blocked"})
    for split, entry in data.manifest()["splits"].items():
        assert len(data.load_runs(split)) == entry["runs"]
    totals = Counter()
    for r in data.load_services():
        totals[r["split"], r["scenario"], r["round"], r["role"]] += r["log_lines"]
    assert len(totals) == len(rows)
    for r in rows:
        assert totals[r["split"], r["scenario"], r["round"], r["role"]] == r["log_lines"]


def test_templates_and_missing_archives(tmp_path):
    row = next(data.iter_templates("base"))
    assert len(row["template_id"]) == 24 and isinstance(row["trigger"], int)
    script = Path(__file__).resolve().parents[2] / "quickstart.py"
    result = subprocess.run(
        [sys.executable, "-B", "-S", str(script), "--archive-dir", str(tmp_path)],
        cwd=tmp_path,
        capture_output=True,
        check=False,
        text=True,
    )
    assert result.returncode != 0 and "Missing telemetry" in result.stderr
    assert "Complete:" not in result.stdout
    assert not list(tmp_path.iterdir())


def fake_archive(tmp_path, monkeypatch, *, unsafe=False):
    monkeypatch.setattr(data, "DATA", tmp_path)
    file = tmp_path / "test.zip"
    with ZipFile(file, "w") as z:
        z.writestr(
            "metadata.jsonl",
            json.dumps(
                dict(
                    split="faults",
                    instanceId="demo",
                    scenarioId="test",
                    channel="current",
                    trueChannel="referenceFixed",
                    role="fault",
                )
            ),
        )
        z.writestr("runs/demo/evidence/logs/app.log", "ok\n")
        if unsafe:
            z.writestr("runs/../../escape", "bad")
    entry = dict(
        filename=file.name,
        bytes=file.stat().st_size,
        runs=1,
        sha256=hashlib.sha256(file.read_bytes()).hexdigest(),
        url="https://example.invalid/demo",
    )
    (tmp_path / "manifest.json").write_text(json.dumps({"splits": {"faults": entry}}))
    return file


def response(request, payload, status=200, byte_range=None):
    reply = io.BytesIO(payload)
    reply.geturl = lambda: request.full_url
    reply.status = status
    reply.headers = {"Content-Range": byte_range}
    return reply


def test_zip_download_cache_and_actual_fault_version(tmp_path, monkeypatch):
    archive = fake_archive(tmp_path, monkeypatch)
    monkeypatch.delenv("LOGHUB_ARCHIVE_DIR", raising=False)
    requests = []

    def download(request, timeout):
        requests.append(request.full_url)
        return response(request, archive.read_bytes())

    monkeypatch.setattr(data, "urlopen", download)
    for _ in range(2):
        ds = Loghub3Dataset.open_split("faults", cache_dir=tmp_path)
        assert ds.load_logs("demo") == {"app": ["ok"]}
        assert ds.ground_truth("demo")["isVulnerable"] is False
    assert requests == ["https://example.invalid/demo"]
    assert not list(tmp_path.glob("*.part"))


@pytest.mark.parametrize("supports_range", [True, False])
def test_resume_after_interruption(tmp_path, monkeypatch, supports_range):
    raw = fake_archive(tmp_path, monkeypatch).read_bytes()
    monkeypatch.delenv("LOGHUB_ARCHIVE_DIR", raising=False)
    monkeypatch.setattr(data.time, "sleep", lambda _: None)
    requests = []

    def download(request, timeout):
        requests.append(request.get_header("Range"))
        if len(requests) == 1:
            return response(request, raw[:64])
        if supports_range:
            return response(request, raw[64:], 206, f"bytes 64-{len(raw) - 1}/{len(raw)}")
        return response(request, raw)

    monkeypatch.setattr(data, "urlopen", download)
    target = data.unpack("faults", cache_dir=tmp_path)
    assert requests == [None, "bytes=64-"]
    assert (target / "metadata.jsonl").is_file()
    assert not list(tmp_path.glob("*.part"))


def test_resume_on_rerun_and_reject_wrong_range(tmp_path, monkeypatch):
    raw = fake_archive(tmp_path, monkeypatch).read_bytes()
    monkeypatch.delenv("LOGHUB_ARCHIVE_DIR", raising=False)
    monkeypatch.setattr(data.time, "sleep", lambda _: None)

    def interrupted(request, timeout):
        if request.has_header("Range"):
            raise TimeoutError
        return response(request, raw[:64])

    monkeypatch.setattr(data, "urlopen", interrupted)
    with pytest.raises(OSError, match="Rerun to resume"):
        data.unpack("faults", cache_dir=tmp_path)
    (part,) = tmp_path.glob("*.part")
    assert part.read_bytes() == raw[:64]

    def wrong_range(request, timeout):
        assert request.get_header("Range") == "bytes=64-"
        return response(request, raw, 206, f"bytes 0-{len(raw) - 1}/{len(raw)}")

    monkeypatch.setattr(data, "urlopen", wrong_range)
    with pytest.raises(ValueError, match="Unexpected byte range"):
        data.unpack("faults", cache_dir=tmp_path)
    assert part.read_bytes() == raw[:64]

    def resumed(request, timeout):
        assert request.get_header("Range") == "bytes=64-"
        return response(request, raw[64:], 206, f"bytes 64-{len(raw) - 1}/{len(raw)}")

    monkeypatch.setattr(data, "urlopen", resumed)
    data.unpack("faults", cache_dir=tmp_path)
    assert not part.exists()


def test_unpublished_or_corrupt_asset(tmp_path, monkeypatch):
    raw = fake_archive(tmp_path, monkeypatch).read_bytes()
    monkeypatch.delenv("LOGHUB_ARCHIVE_DIR", raising=False)

    def unavailable(request, timeout):
        raise HTTPError(request.full_url, 404, "Not Found", {}, None)

    monkeypatch.setattr(data, "urlopen", unavailable)
    with pytest.raises(ValueError, match="Release asset not available"):
        data.unpack("faults", cache_dir=tmp_path)
    monkeypatch.setattr(
        data, "urlopen", lambda request, timeout: response(request, b"x" * len(raw))
    )
    with pytest.raises(ValueError, match="SHA-256"):
        data.unpack("faults", cache_dir=tmp_path)
    assert not list(tmp_path.glob("*.part"))
    assert not list(tmp_path.glob("faults-*"))


def test_reject_bad_archive(tmp_path, monkeypatch):
    archive = fake_archive(tmp_path, monkeypatch, unsafe=True)
    with pytest.raises(ValueError, match="Unexpected archive member"):
        data.unpack("faults", archive=archive, cache_dir=tmp_path)
    assert not (tmp_path / "escape").exists()
    archive.write_bytes(b"truncated")
    with pytest.raises(ValueError, match="SHA-256"):
        data.unpack("faults", archive=archive, cache_dir=tmp_path)
    assert not list(tmp_path.glob("faults-*"))


def test_all_splits_are_processed_and_rechecked(tmp_path, monkeypatch):
    # Two overlapping scenario/round keys catch accidental joining across splits.
    monkeypatch.setattr(data, "DATA", tmp_path)
    monkeypatch.delenv("LOGHUB_ARCHIVE_DIR", raising=False)
    monkeypatch.setattr(prepare_dataset, "SPLITS", {"base": ("base", 2), "live": ("live", 2)})
    archives = tmp_path / "archives"
    archives.mkdir()
    splits = {}
    records = []
    for split in ("base", "live"):
        path = archives / f"{split}.zip"
        rows = []
        with ZipFile(path, "w") as z:
            for channel, role, n in (("current", "exploited", 2), ("referenceFixed", "blocked", 1)):
                iid = f"{split}-{role}"
                rows.append(
                    dict(
                        split=split,
                        role=role,
                        instanceId=iid,
                        comparisonId=split,
                        scenarioId="s",
                        round=1,
                        component="app",
                        category="test",
                        channel=channel,
                        sourceRevision="abc",
                        defectRefs=[],
                        vulnerableVersion="v1",
                        fixedVersion="v2",
                        markers={
                            "TRIGGER_START": "2026-01-01T10:00:00Z",
                            "TRIGGER_END": "2026-01-01T10:00:02Z",
                        },
                    )
                )
                records.append(dict(split=split, scenario="s", round=1, role=role, log_lines=n))
                prefix = f"runs/{iid}/evidence/"
                z.writestr(prefix + "logs/app.log", b"2026-01-01T10:00:01Z example\n" * n)
                z.writestr(
                    prefix + "metrics.jsonl",
                    '{"collectedAt":"2026-01-01T10:00:01Z","containers":[]}\n',
                )
                z.writestr(prefix + "net-app.pcap", bytes.fromhex("d4c3b2a1") + bytes(20))
            z.writestr("metadata.jsonl", "".join(json.dumps(r) + "\n" for r in rows))
        splits[split] = dict(
            filename=path.name,
            bytes=path.stat().st_size,
            runs=2,
            sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
            url=None,
        )
    monkeypatch.setattr(data, "manifest", lambda: {"splits": splits})
    monkeypatch.setattr(quickstart, "load_runs", lambda: records)
    cache = tmp_path / "cache"
    quickstart.run(cache_dir=cache)
    assert (
        len(list(csv.DictReader((cache / "analysis/analysis.csv").read_text().splitlines()))) == 4
    )
    pairs = list(csv.DictReader((cache / "analysis/pairs.csv").read_text().splitlines()))
    assert [p["split"] for p in pairs] == ["base", "live"]
    assert [p["trigger_log_lines_delta"] for p in pairs] == ["1", "1"]
    archives.rename(tmp_path / "detached")
    datasets = Loghub3Dataset.open_all(cache_dir=cache)
    assert sum(map(len, datasets.values())) == 4
    monkeypatch.setenv("LOGHUB_DATA_DIR", str(cache))
    complete = Loghub3Dataset()
    assert len(complete) == 4
    expected_pairs = {(f"{name}-exploited", f"{name}-blocked") for name in ("base", "live")}
    assert {r["instanceId"] for r in complete} == {uid for pair in expected_pairs for uid in pair}
    assert {
        (first["instanceId"], control["instanceId"])
        for first, control in complete.iter_dual_channel_pairs()
    } == expected_pairs
    for first, control in expected_pairs:
        assert len(complete.load_logs(first)["app"]) == 2
        assert len(complete.load_logs(control)["app"]) == 1
        assert complete.load_metrics(first) and complete.ground_truth(control)["role"] == "blocked"
    bundle = tmp_path / "export"
    assert complete.export_release_bundle(bundle)["instances"] == 4
    restored = Loghub3Dataset(bundle / "metadata.jsonl", bundle / "runs")
    assert len(list(restored.iter_dual_channel_pairs())) == 2
    (datasets["base"].evidence_dir("base-exploited") / "logs/app.log").write_text("changed")
    with pytest.raises(ValueError, match="Corrupt cached file"):
        Loghub3Dataset()
    with pytest.raises(ValueError, match="Corrupt cached file"):
        quickstart.run(cache_dir=cache)
