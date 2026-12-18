"""Check that the public entry points work outside the development workspace."""

from pathlib import Path
import shutil
import subprocess
import sys

from benchmark.package_reader import READER_FILES


ROOT = Path(__file__).resolve().parents[2]


def test_offline_kit_has_no_workspace_dependencies(tmp_path):
    for name in READER_FILES:
        dest = tmp_path / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, dest)

    # Use only the files shipped in the kit, with no site packages or PYTHONPATH.
    for script in ("quickstart.py", "evaluate.py"):
        subprocess.run(
            [sys.executable, "-E", "-S", "-B", script, "--help"],
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )
    subprocess.run(
        [
            sys.executable,
            "-E",
            "-S",
            "-B",
            "-c",
            "from benchmark import Loghub3Dataset\n"
            "from benchmark.release_data import load_runs\n"
            "assert len(load_runs()) == 698",
        ],
        cwd=tmp_path,
        check=True,
    )


def test_legacy_reader_import_from_atrium(monkeypatch):
    monkeypatch.setenv("PYTHONPATH", str(ROOT / "atrium"))
    subprocess.run(
        [
            sys.executable,
            "-S",
            "-B",
            "-c",
            "from tools.dataset_loader import Loghub3Dataset\n"
            "from tools.release_data import load_runs\n"
            "assert len(load_runs()) == 698",
        ],
        cwd=ROOT,
        check=True,
    )
