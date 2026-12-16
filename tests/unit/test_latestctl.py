from __future__ import annotations

from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import ModuleType

import pytest
import yaml  # type: ignore[import-untyped]


def _module() -> ModuleType:
    path = Path(__file__).resolve().parents[2] / "tools" / "latestctl"
    loader = SourceFileLoader("latestctl_for_test", str(path))
    module = ModuleType(loader.name)
    module.__file__ = str(path)
    loader.exec_module(module)
    return module


def test_normalized_release_preserves_catalog_style() -> None:
    module = _module()
    assert module.normalized_release("v16.31.0", "v16.30.0") == "v16.31.0"
    assert module.normalized_release("mariadb-12.3.3", "12.3.2") == "12.3.3"


def test_normalized_release_rejects_non_version_tag() -> None:
    module = _module()
    with pytest.raises(ValueError, match="no semantic version"):
        module.normalized_release("nightly", "1.0.0")


def test_stable_key_rejects_prerelease_and_orders_maintenance_lines() -> None:
    module = _module()
    assert module._stable_key("v16.31.0") == (16, 31, 0)
    assert module._stable_key("15.117.0") == (15, 117, 0)
    assert module._stable_key("16.32.0-rc1") is None
    assert module._stable_key("v16.31.0") > module._stable_key("15.117.0")


def test_release_observation_wins_over_unrelated_higher_tag() -> None:
    module = _module()
    observed = module.choose_latest(
        "0.44.1",
        "old",
        [((0, 44, 1), "0.44.1", "release")],
        [((0, 85, 1), "0.85.1", "unrelated-tag")],
    )
    assert observed == ("0.44.1", "release")


def test_tags_cover_repositories_with_stale_github_release_objects() -> None:
    module = _module()
    observed = module.choose_latest(
        "8.10.1",
        "old",
        [((0, 3, 2), "0.3.2", "release")],
        [((8, 10, 2), "8.10.2", "tag")],
    )
    assert observed == ("8.10.2", "tag")


def test_active_catalog_paths_follow_registry_and_ignore_retired_directories(
    tmp_path: Path,
) -> None:
    module = _module()
    module.CATALOGS = tmp_path / "components"
    module.REGISTRY = tmp_path / "registry.yaml"
    for component in ("active-a", "active-b", "retired"):
        path = module.CATALOGS / component / "versions.yaml"
        path.parent.mkdir(parents=True)
        path.write_text("kind: ComponentVersionCatalog\n", encoding="utf-8")
    module.REGISTRY.write_text(
        yaml.safe_dump(
            {
                "spec": {
                    "components": [
                        {"id": "active-b"},
                        {"id": "active-a"},
                    ]
                }
            }
        ),
        encoding="utf-8",
    )

    paths = module.active_catalog_paths()

    assert [path.parent.name for path in paths] == ["active-b", "active-a"]
