#!/usr/bin/env python3
"""Read-only source probe for CVE-2024-32881."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2024-32881 / GHSA-xr9w-3ggr-hr6j",
        targets=[
            (
                Path("backend/danswer/server/manage/slack_bot.py"),
                ("def put_tokens(tokens: SlackBotTokens) -> None:", "def get_tokens() -> SlackBotTokens:"),
                (
                    "tokens: SlackBotTokens,\n    _: User | None = Depends(current_admin_user),",
                    "def get_tokens(_: User | None = Depends(current_admin_user))",
                ),
            )
        ],
    )
)
