#!/usr/bin/env python3
"""Non-destructive source probe for CVE-2025-13467.

The probe inspects the immutable Keycloak LDAP provider source. It never opens
an LDAP connection or supplies a serialized payload. The fixed boundary must
install Keycloak's JNDI object-factory filter by default; the vulnerable
boundary predates that filter.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


FACTORY = Path(
    "federation/ldap/src/main/java/org/keycloak/storage/ldap/"
    "LDAPStorageProviderFactory.java"
)
FILTER = Path(
    "federation/ldap/src/main/java/org/keycloak/storage/ldap/ObjectFactoryBuilder.java"
)


def inspect_checkout(checkout: Path) -> dict[str, object]:
    factory_path = checkout / FACTORY
    if not factory_path.is_file():
        raise FileNotFoundError(factory_path)
    content = factory_path.read_bytes()
    source = content.decode("utf-8")
    filter_path = checkout / FILTER
    filter_exists = filter_path.is_file()
    secure_default = "SECURE_REFERRAL_DEFAULT = true" in source
    installs_filter = "NamingManager.setObjectFactoryBuilder" in source
    if filter_exists and secure_default and installs_filter:
        state = "fixed"
    elif not filter_exists and not secure_default and not installs_filter:
        state = "vulnerable"
    else:
        state = "indeterminate"
    return {
        "state": state,
        "filterClassPresent": filter_exists,
        "secureReferralDefault": secure_default,
        "installsObjectFactoryFilter": installs_filter,
        "sourceSha256": "sha256:" + hashlib.sha256(content).hexdigest(),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--expect", choices=("vulnerable", "fixed"), required=True)
    arguments = parser.parse_args()
    result = inspect_checkout(arguments.checkout.resolve())
    result.update(
        {
            "advisory": "CVE-2025-13467 / GHSA-4hx9-48xh-5mxr",
            "target": FACTORY.as_posix(),
            "expected": arguments.expect,
            "passed": result["state"] == arguments.expect,
        }
    )
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
