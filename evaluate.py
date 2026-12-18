"""Score all 698 recordings from the logs and report each condition separately."""

import argparse

from benchmark.evaluation import evaluate, print_report


def score(logs: dict[str, list[str]]) -> float:
    """Replace this function with your detector. Higher scores mean more anomalous."""
    return sum(len(messages) for messages in logs.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--threshold", type=float, help="Use score > threshold for F1 and FPR")
    # Existing scripts using --all should continue to work.
    parser.add_argument("--all", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--archive-dir", help="Directory containing the five local archives")
    parser.add_argument("--cache-dir", help="Use the same cache directory as quickstart.py")
    args = parser.parse_args()
    try:
        report = evaluate(
            score,
            inputs="logs",
            all_conditions=True,
            threshold=args.threshold,
            archive_dir=args.archive_dir,
            cache_dir=args.cache_dir,
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print_report(report)


if __name__ == "__main__":
    main()
