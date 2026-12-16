"""Print reconstructed HTTP transactions for the first run of given scenarios (design aid)."""
from __future__ import annotations
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from invmon.wire import read_pcap, ip_names  # noqa: E402

root = Path(sys.argv[1])
ds = sys.argv[2]
scen = set(sys.argv[3].split(","))
skip_paths = ("/metrics", "/v1/traces", "/api/method/oa_hub.api.v1.outbox.claim_batch", "/v1/logs", "/v1/metrics")
seen = set()
for line in (root / ".runtime" / ds / "metadata.jsonl").read_text().splitlines():
    r = json.loads(line)
    k = (r["scenarioId"], r["channel"])
    if r["scenarioId"] not in scen or k in seen:
        continue
    seen.add(k)
    ev = root / ".runtime" / "defect-runs" / r["instanceId"] / "evidence"
    print("=" * 30, k, r.get("round"))
    for pc in sorted(ev.glob("net-*.pcap")):
        tx = read_pcap(pc)
        names = ip_names(tx)
        for t in tx:
            if t.path in skip_paths or t.path.startswith("/realms/oa/.well-known"):
                continue
            print(f"  {t.t_req:.3f} {names.get(t.src, t.src)}->{names.get(t.dst, t.dst)}:{t.dport} {t.method} {t.host} {t.uri[:90]} "
                  f"-> {t.status} p={t.principal or '-'} ctype={t.req_headers.get('content-type','')[:30]}")
            if t.req_body:
                print("      REQ ", t.req_body[:260].replace("\n", " "))
            if t.resp_body:
                print("      RESP", t.resp_body[:260].replace("\n", " "))
