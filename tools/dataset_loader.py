"""Zero-dependency Python dataset loader and bundle exporter for Loghub-3.0.

Example:
    from tools.dataset_loader import Loghub3Dataset

    ds = Loghub3Dataset()
    for inst in ds:
        logs = ds.load_logs(inst["instanceId"])
        metrics = ds.load_metrics(inst["instanceId"])
        pcaps = ds.pcap_paths(inst["instanceId"])
        traces = ds.load_agent_traces(inst["instanceId"])
"""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any
import hashlib
import json
import shutil


class Loghub3Dataset:
    """Open the complete release by default, or supply both paths for a local corpus."""

    def __init__(
        self,
        metadata_path: str | Path | None = None,
        runs_root: str | Path | None = None,
        *,
        host_slices_root: str | Path | None = None,
        archive_dir: str | Path | None = None,
        cache_dir: str | Path | None = None,
    ) -> None:
        self.metadata_path = Path(metadata_path) if metadata_path is not None else None
        self.runs_root = Path(runs_root) if runs_root is not None else None
        self.host_slices_root = Path(host_slices_root) if host_slices_root else None
        self._instances: list[dict[str, Any]] = []
        self._evidence: dict[str, Path] = {}
        if self.metadata_path is None and self.runs_root is None:
            # Keep the recordings in place. Only the index spans all archives.
            parts = self.open_all(archive_dir=archive_dir, cache_dir=cache_dir)
            for part in parts.values():
                for row in part:
                    uid = str(row["instanceId"])
                    if uid in self._evidence:
                        raise ValueError(f"Duplicate instance ID in the release: {uid}")
                    self._instances.append(row)
                    self._evidence[uid] = part.evidence_dir(uid)
            if sum(2 for _ in self.iter_dual_channel_pairs()) != len(self):
                raise ValueError("Incomplete or duplicate pairs in the release")
        elif self.metadata_path is None or self.runs_root is None:
            raise ValueError("Specify metadata_path and runs_root together")
        else:
            if archive_dir is not None or cache_dir is not None:
                raise ValueError("Use archive_dir and cache_dir only with the release reader")
            self._instances = [
                json.loads(line)
                for line in self.metadata_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        self._by_id: dict[str, dict[str, Any]] = {str(r["instanceId"]): r for r in self._instances}

    @classmethod
    def open_split(
        cls, split: str = "base", *, archive: str | Path | None = None,
        cache_dir: str | Path | None = None,
    ) -> Loghub3Dataset:
        """Open a pinned telemetry ZIP, downloading it once if available."""
        from tools.release_data import unpack

        root = unpack(split, archive=archive, cache_dir=cache_dir)
        return cls(root / "metadata.jsonl", root / "runs")

    @classmethod
    def open_all(
        cls, *, archive_dir: str | Path | None = None, cache_dir: str | Path | None = None,
    ) -> dict[str, Loghub3Dataset]:
        """Open all recorded splits, keeping overlapping scenario/round keys separate."""
        from tools.release_data import all_sources

        return {
            name: cls.open_split(name, archive=path, cache_dir=cache_dir)
            for name, path in all_sources(archive_dir, cache_dir).items()
        }

    def __len__(self) -> int:
        return len(self._instances)

    def __iter__(self) -> Iterator[dict[str, Any]]:
        return iter(self._instances)

    def get(self, instance_id: str) -> dict[str, Any]:
        return self._by_id[instance_id]

    def scenarios(self) -> list[str]:
        return sorted({str(r["scenarioId"]) for r in self._instances})

    def components(self) -> list[str]:
        return sorted({str(r.get("component") or "") for r in self._instances if r.get("component")})

    def iter_instances(
        self,
        *,
        channel: str | None = None,
        category: str | None = None,
        component: str | None = None,
        scenario_id: str | None = None,
        round_no: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        for r in self._instances:
            if channel is not None and r.get("channel") != channel:
                continue
            if category is not None and r.get("category") != category:
                continue
            if component is not None and r.get("component") != component:
                continue
            if scenario_id is not None and r.get("scenarioId") != scenario_id:
                continue
            if round_no is not None and int(r.get("round") or 0) != round_no:
                continue
            yield r

    def iter_dual_channel_pairs(self) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
        """Yield a run and its control, keeping repeated workloads in different archives distinct."""
        pairs: dict[tuple[str, str, int], dict[str, dict[str, Any]]] = {}
        for r in self._instances:
            key = str(r.get("split", "")), str(r["scenarioId"]), int(r.get("round") or 0)
            pairs.setdefault(key, {})[str(r["channel"])] = r
        for _key, pair in sorted(pairs.items()):
            if "current" in pair and "referenceFixed" in pair:
                first, control = pair["current"], pair["referenceFixed"]
                if first.get("comparisonId") != control.get("comparisonId"):
                    raise ValueError("Mismatched comparison IDs")
                yield first, control

    def evidence_dir(self, instance_id: str) -> Path:
        if self.runs_root is None:
            return self._evidence[instance_id]
        return self.runs_root / instance_id / "evidence"

    def load_logs(self, instance_id: str) -> dict[str, list[str]]:
        logs_dir = self.evidence_dir(instance_id) / "logs"
        if not logs_dir.is_dir():
            return {}
        return {
            p.stem: p.read_text(encoding="utf-8", errors="replace").splitlines()
            for p in sorted(logs_dir.glob("*.log"))
        }

    def load_metrics(self, instance_id: str) -> list[dict[str, Any]]:
        mpath = self.evidence_dir(instance_id) / "metrics.jsonl"
        if not mpath.exists():
            return []
        return [json.loads(ln) for ln in mpath.read_text(encoding="utf-8").splitlines() if ln.strip()]

    def pcap_paths(self, instance_id: str, *, include_pretrigger: bool = False) -> list[Path]:
        ev = self.evidence_dir(instance_id)
        if not ev.is_dir():
            return []
        found = list(ev.glob("net-*.pcap"))
        if include_pretrigger:
            found.extend(ev.glob("pretrigger-net-*.pcap"))
        return sorted(p for p in found if p.stat().st_size > 24)

    def load_agent_traces(self, instance_id: str) -> list[dict[str, Any]]:
        tpath = self.evidence_dir(instance_id) / "agent-traces.jsonl"
        if not tpath.exists():
            return []
        out: list[dict[str, Any]] = []
        for ln in tpath.read_text(encoding="utf-8", errors="replace").splitlines():
            if not ln.strip():
                continue
            try:
                out.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
        return out

    def ground_truth(self, instance_id: str) -> dict[str, Any]:
        inst = self._by_id[instance_id]
        return {
            "instanceId": instance_id,
            "scenarioId": inst.get("scenarioId"),
            "component": inst.get("component"),
            "category": inst.get("category"),
            "channel": inst.get("channel"),
            "isVulnerable": inst.get("trueChannel", inst.get("channel")) == "current",
            "role": inst.get("role") or (inst.get("chaos") or {}).get("role"),
            "sourceRevision": inst.get("sourceRevision"),
            "defectRefs": inst.get("defectRefs") or [],
            "cwe": inst.get("cwe") or [],
            "vulnerableVersion": inst.get("vulnerableVersion"),
            "fixedVersion": inst.get("fixedVersion"),
            "markers": inst.get("markers") or {},
            "comparisonStatus": inst.get("comparisonStatus"),
        }

    def export_release_bundle(self, out_dir: str | Path, *, include_pcaps: bool = True) -> dict[str, Any]:
        """Materialize a self-contained, SHA-256 checksummed release directory for archival."""
        dest = Path(out_dir)
        dest.mkdir(parents=True, exist_ok=True)
        if self.metadata_path is None:
            with (dest / "metadata.jsonl").open("w", encoding="utf-8") as stream:
                for row in self:
                    stream.write(json.dumps(row) + "\n")
        else:
            shutil.copy2(self.metadata_path, dest / "metadata.jsonl")
        checksums: dict[str, str] = {}
        copied_files = 0
        for inst in self._instances:
            iid = str(inst["instanceId"])
            src_ev = self.evidence_dir(iid)
            if not src_ev.is_dir():
                continue
            dst_ev = dest / "runs" / iid / "evidence"
            for f in sorted(src_ev.rglob("*")):
                if not f.is_file():
                    continue
                if not include_pcaps and f.suffix == ".pcap":
                    continue
                rel = f.relative_to(src_ev)
                target = dst_ev / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(f, target)
                rel_key = target.relative_to(dest).as_posix()
                checksums[rel_key] = hashlib.sha256(target.read_bytes()).hexdigest()
                copied_files += 1
        manifest = {
            "instances": len(self._instances),
            "scenarios": len(self.scenarios()),
            "components": len(self.components()),
            "copiedFiles": copied_files,
            "includePcaps": include_pcaps,
            "sha256": checksums,
        }
        (dest / "SHA256SUMS.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return manifest
