from __future__ import annotations

import argparse
import asyncio
import json
import uuid
from typing import Any

import httpx

from oa_integration_service.config import get_settings
from oa_integration_service.frappe.client import FrappeClient
from oa_integration_service.nextcloud.client import NextcloudClient
from oa_integration_service.performance import run_performance_full, run_performance_smoke
from oa_integration_service.reconciliation.service import Reconciler
from oa_integration_service.search.client import SearchClient


async def export_all(
    frappe: FrappeClient, *, request_type: str | None, from_date: str | None, maximum: int | None
) -> list[dict[str, Any]]:
    documents: list[dict[str, Any]] = []
    cursor: str | None = None
    while maximum is None or len(documents) < maximum:
        response = await frappe.export_search_documents(
            request_type=request_type,
            from_date=from_date,
            cursor=cursor,
            page_size=min(500, maximum - len(documents)) if maximum else 500,
        )
        documents.extend(dict(item) for item in response.get("items", []))
        cursor_value = response.get("next_cursor")
        if not cursor_value:
            break
        cursor = str(cursor_value)
    return documents[:maximum] if maximum else documents


async def run(args: argparse.Namespace) -> int:
    settings = get_settings()
    http = httpx.AsyncClient(follow_redirects=False)
    frappe = FrappeClient(settings, http)
    search = SearchClient(settings)
    nextcloud = NextcloudClient(settings, http)
    try:
        if args.group == "notifications":
            result = await frappe.resend_notification(
                args.event_id, args.idempotency_key or str(uuid.uuid4())
            )
            print(json.dumps(result, sort_keys=True))
            return 0
        if args.group == "reconcile":
            result = await Reconciler(frappe, nextcloud, search).run(maximum=args.limit)
            print(json.dumps(result, sort_keys=True))
            return 0 if result["status"] != "degraded" else 1
        if args.group == "performance":
            if args.action == "full":
                result = await run_performance_full(settings, http, nextcloud, search)
            else:
                result = await run_performance_smoke(settings, http, nextcloud, search)
            print(json.dumps(result, sort_keys=True))
            return 0
        if args.action == "rebuild":
            target = await search.create_rebuild_index()
            documents = await export_all(
                frappe, request_type=args.request_type, from_date=args.from_date, maximum=None
            )
            for document in documents:
                await search.index_document(document, index=target)
            await search.activate_rebuild_index(target)
            print(json.dumps({"status": "rebuilt", "index": target, "documents": len(documents)}))
            return 0
        documents = await export_all(frappe, request_type=None, from_date=None, maximum=args.sample)
        versions = await search.get_versions([str(item["request_id"]) for item in documents])
        mismatches = [
            str(item["request_id"])
            for item in documents
            if versions.get(str(item["request_id"])) != int(item["aggregate_version"])
        ]
        print(
            json.dumps(
                {
                    "status": "verified" if not mismatches else "mismatch",
                    "sample": len(documents),
                    "mismatches": mismatches,
                }
            )
        )
        return 0 if not mismatches else 1
    finally:
        await search.close()
        await http.aclose()


def main() -> int:
    parser = argparse.ArgumentParser(prog="oa-admin")
    group = parser.add_subparsers(dest="group", required=True)
    search_parser = group.add_parser("search")
    actions = search_parser.add_subparsers(dest="action", required=True)
    rebuild = actions.add_parser("rebuild")
    rebuild.add_argument("--type", dest="request_type", choices=("contract", "expense", "leave"))
    rebuild.add_argument("--from", dest="from_date")
    verify = actions.add_parser("verify")
    verify.add_argument("--sample", type=int, default=500)
    notifications = group.add_parser("notifications")
    notification_actions = notifications.add_subparsers(dest="action", required=True)
    resend = notification_actions.add_parser("resend")
    resend.add_argument("--event-id", required=True)
    resend.add_argument("--idempotency-key")
    reconcile = group.add_parser("reconcile")
    reconcile.add_argument("--limit", type=int)
    performance = group.add_parser("performance")
    performance_actions = performance.add_subparsers(dest="action", required=True)
    performance_actions.add_parser("smoke")
    performance_actions.add_parser("full")
    args = parser.parse_args()
    if getattr(args, "sample", 1) < 1:
        parser.error("--sample must be positive")
    if getattr(args, "limit", 1) is not None and getattr(args, "limit", 1) < 1:
        parser.error("--limit must be positive")
    return asyncio.run(run(args))


if __name__ == "__main__":
    raise SystemExit(main())
