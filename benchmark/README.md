# Offline benchmark

Run the two entry points from the repository root with Python 3.11 or later.

```bash
python3 quickstart.py
python3 evaluate.py
```

The first command prepares all 698 recordings. The second scores them in
349 pairs and prints one row for each of the five recording conditions.
To try a different detector, edit [`score()`](../evaluate.py) and rerun
only the second command.

| Task | Start here |
| --- | --- |
| Read logs, metrics, packet captures and traces | [Dataset API](dataset_loader.py) and [Python examples](../data/README.md#read-the-complete-collection-in-python) |
| Interpret the five rows | [Scoring guide](../data/README.md#read-the-scores) and [evaluation code](evaluation.py) |
| Compare paired runs | [Template analysis](../data/README.md#compare-all-349-pairs) |
| Explore detection and root cause analysis | [Analysis modules](detection/) and [tests](tests/) |

## Updating existing notebooks

Replace `from tools.dataset_loader import Loghub3Dataset` with
`from benchmark import Loghub3Dataset`. The dataset constructor, cache
location and recording IDs are unchanged. For older scripts, adding the
checkout's `atrium/` directory to `PYTHONPATH` while running from the repository
root keeps the earlier reader imports available.
