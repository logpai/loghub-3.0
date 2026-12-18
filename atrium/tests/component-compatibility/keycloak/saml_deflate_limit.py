#!/usr/bin/env python3
"""Read-only source probe for CVE-2026-2575."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from source_probe import run_probe  # noqa: E402


raise SystemExit(
    run_probe(
        advisory="CVE-2026-2575",
        targets=[
            (
                Path(
                    "saml-core/src/main/java/org/keycloak/saml/"
                    "processing/api/util/DeflateUtil.java"
                ),
                ("public static InputStream decode",),
                ("DEFAULT_MAX_INFLATING_SIZE",),
            )
        ],
    )
)
