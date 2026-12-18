"""Unit tests for the corpus -> logdeep port extractor (d2_port_data)."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from benchmark.detection.d2_port_data import (
    PORT_VOCAB_SIZE,
    UNK_ID,
    build_vocab,
    sequence_ids,
    window_events,
)


class TestVocabPolicies:
    def test_full_vocab_assigns_every_pool_template(self) -> None:
        pool = [Counter({"a": 3, "b": 1})]
        vocab = build_vocab(pool, full=True)
        assert vocab == {"a": 2, "b": 3}

    def test_compressed_vocab_caps_and_unk_remainder(self) -> None:
        pool = [Counter({f"t{i}": 1000 - i for i in range(PORT_VOCAB_SIZE + 50)})]
        vocab = build_vocab(pool, full=False)
        assert len(vocab) == PORT_VOCAB_SIZE
        # template outside the top-512 maps to UNK in sequence_ids
        outside = f"t{PORT_VOCAB_SIZE + 10}"
        assert sequence_ids([(None, None, 0, 0, outside)], vocab) == [UNK_ID]


def _log_line(iso: str, message: str) -> str:
    return f"2026-11-19T{iso}.000000000Z {message}"


class TestBuildVocab:
    def test_frequency_ranking_with_deterministic_tiebreak(self) -> None:
        pool = [Counter({"b": 5, "a": 5, "c": 9})]
        vocab = build_vocab(pool, full=False)
        # higher count first; equal counts break by template asc
        ids = sorted(vocab.values())
        assert ids == [2, 3, 4]
        assert vocab["c"] == 2
        assert vocab["a"] == 3
        assert vocab["b"] == 4

    def test_caps_at_port_vocab_size(self) -> None:
        pool = [Counter({f"t{i}": 1000 - i for i in range(PORT_VOCAB_SIZE + 50)})]
        vocab = build_vocab(pool, full=False)
        assert len(vocab) == PORT_VOCAB_SIZE
        assert max(vocab.values()) == PORT_VOCAB_SIZE + 1


class TestSequenceIds:
    def test_unknown_templates_map_to_unk(self) -> None:
        vocab = {"known": 2}
        assert sequence_ids(["known", "novel"], vocab) == [2, UNK_ID]


class TestWindowEvents:
    def test_chronological_merge_with_service_tiebreak(self, tmp_path: Path) -> None:
        logs = tmp_path / "evidence" / "logs"
        logs.mkdir(parents=True)
        # service_b has an earlier event; same-stamp events tiebreak by service name
        (logs / "service_b.log").write_text(
            "\n".join(
                [
                    _log_line("09:00:00", "b-first"),
                    _log_line("09:00:02", "b-later"),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (logs / "service_a.log").write_text(
            _log_line("09:00:00", "a-same-stamp") + "\n",
            encoding="utf-8",
        )
        (logs / "otel-collector.log").write_text(  # excluded infra service
            _log_line("09:00:00", "infra-noise") + "\n",
            encoding="utf-8",
        )
        events = window_events(tmp_path, "2026-11-19T09:00:00Z", "2026-11-19T09:01:00Z")
        templates = [event[4] for event in events]
        assert templates == ["a-same-stamp", "b-first", "b-later"]

    def test_window_bounds_are_inclusive_of_trigger_end(self, tmp_path: Path) -> None:
        logs = tmp_path / "evidence" / "logs"
        logs.mkdir(parents=True)
        (logs / "service_a.log").write_text(
            "\n".join(
                [
                    _log_line("09:00:00", "inside-pool"),
                    _log_line("09:00:30", "inside-trigger"),
                    _log_line("09:02:00", "outside"),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        pool = window_events(tmp_path, "2026-11-19T09:00:00Z", "2026-11-19T09:00:10Z")
        trigger = window_events(tmp_path, "2026-11-19T09:00:10Z", "2026-11-19T09:01:00Z")
        assert [event[4] for event in pool] == ["inside-pool"]
        assert [event[4] for event in trigger] == ["inside-trigger"]
