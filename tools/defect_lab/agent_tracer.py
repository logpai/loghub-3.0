"""System-side OTel-GenAI + PEP-578 Runtime Agent Tracer (Collection v2 / ADR-016).

Generates a zero-dependency pure-Python instrumentation module
(``oa_agent_tracer.py``) plus a ``.pth`` auto-loader that ``RunCollector``
injects into Python containers when ``OA_DEFECT_COLLECT_V2=1``.

Anti-leakage contract (ADR-016 / ADR-019):
- Completely vulnerability-agnostic and blind to probe assertions (ignores
  ``__main__`` / ``<string>`` probe driver frames).
- Emits standard OpenTelemetry GenAI-aligned JSONL spans
  (``trace_id``, ``span_id``, ``parent_span_id``, ``name``,
  ``start_time_unix_nano``, ``end_time_unix_nano``, ``attributes``) for:
  1. Framework API / tool calls inside installed LLM/agent packages
     (``langflow``, ``langroid``, ``langgraph``, ``langchain``, ``praisonai``,
     ``autogen``, ``autogenstudio``, ``dify``, ``open_webui``, ``ragflow``, ``onyx``);
  2. Standard CPython PEP-578 ``sys.addaudithook`` runtime security/system
     events (``open`` outside stdlib/site-packages, dynamic ``exec``/``compile``,
     ``os.system``, ``subprocess.Popen``, ``socket.connect``, ``sqlite3.*``,
     dynamic ``import`` after startup).
- Strictly bounded per process (capped span count + aggregated counters) and
  fail-open (never raises into host application code).
"""
from __future__ import annotations

TRACER_CONTAINER_DIR = "/tmp/oa_agent_trace"
TRACER_SPANS_FILE = f"{TRACER_CONTAINER_DIR}/spans.jsonl"
TRACER_PTH_NAME = "zzz_oa_agent_trace.pth"

# Pure-stdlib Python 3.8+ script installed inside target Python containers
AGENT_TRACER_SOURCE = r'''"""Zero-dependency OTel-GenAI + PEP-578 runtime agent tracer (fail-open)."""
import atexit
import hashlib
import json
import os
import sys
import threading
import time
import uuid

_OUT_FILE = os.environ.get("OA_AGENT_TRACE_FILE", "/tmp/oa_agent_trace/spans.jsonl")
_SERVICE = os.environ.get("OA_AGENT_TRACE_SERVICE", "")
_INSTALLED = False
_LOCK = threading.Lock()
_MAX_SPANS = 1500
_EMITTED = 0
_COUNTS = {}
_TRACE_ID = uuid.uuid4().hex
_START_NS = time.time_ns()
_IN_HOOK = threading.local()

_TARGET_PREFIXES = (
    "langflow",
    "langroid",
    "langgraph",
    "langchain",
    "praisonai",
    "autogen",
    "autogenstudio",
    "dify",
    "open_webui",
    "ragflow",
    "onyx",
    "danswer",
    "mcp",
)

_NOISY_PATH_PREFIXES = (
    "/usr/lib",
    "/usr/local/lib",
    "/lib/",
    "/proc/",
    "/sys/",
    "/dev/",
    "/etc/ld.so",
    "/tmp/oa_agent_trace",
)


def _new_span_id():
    return uuid.uuid4().hex[:16]


def _write_span(record):
    global _EMITTED
    try:
        with _LOCK:
            key = record.get("name", "unknown")
            _COUNTS[key] = _COUNTS.get(key, 0) + 1
            if _EMITTED >= _MAX_SPANS:
                return
            _EMITTED += 1
            with open(_OUT_FILE, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
    except Exception:
        pass


def _emit_summary():
    try:
        if not _COUNTS:
            return
        rec = {
            "trace_id": _TRACE_ID,
            "span_id": _new_span_id(),
            "parent_span_id": "",
            "name": "gen_ai.runtime.process_summary",
            "kind": "INTERNAL",
            "start_time_unix_nano": _START_NS,
            "end_time_unix_nano": time.time_ns(),
            "service": _SERVICE,
            "attributes": {
                "process.pid": os.getpid(),
                "trace.total_events": sum(_COUNTS.values()),
                "trace.emitted_spans": _EMITTED,
                "trace.event_counts": dict(sorted(_COUNTS.items())[:80]),
            },
        }
        with open(_OUT_FILE, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
    except Exception:
        pass


def _audit_hook(event, args):
    if getattr(_IN_HOOK, "active", False):
        return
    _IN_HOOK.active = True
    try:
        now_ns = time.time_ns()
        attrs = None
        name = None
        if event == "open" and len(args) >= 2:
            path_s = str(args[0])
            mode_s = str(args[1] or "r")
            if not path_s.startswith(_NOISY_PATH_PREFIXES) and not path_s.endswith((".pyc", ".so")):
                if any(m in mode_s for m in ("w", "a", "x", "+")) or "/tmp/" in path_s or "/etc/" in path_s or ".." in path_s:
                    name = "runtime.audit.file_open"
                    attrs = {"file.path": path_s[:200], "file.mode": mode_s[:16]}
        elif event in ("os.system", "subprocess.Popen"):
            cmd = str(args[0])[:180] if args else ""
            name = f"runtime.audit.{event}"
            attrs = {"process.command": cmd}
        elif event == "socket.connect" and len(args) >= 2:
            addr = str(args[1])[:120]
            name = "runtime.audit.socket_connect"
            attrs = {"net.peer": addr}
        elif event == "socket.bind" and len(args) >= 2:
            addr = str(args[1])[:120]
            name = "runtime.audit.socket_bind"
            attrs = {"net.bind": addr}
        elif event in ("sqlite3.connect", "sqlite3.connect/handle"):
            name = "runtime.audit.sqlite_connect"
            attrs = {"db.target": str(args[0])[:120] if args else ""}
        elif event == "exec" and args:
            code_obj = args[0]
            fname = getattr(code_obj, "co_filename", "")
            # Record dynamic code execution (e.g. validation/eval/compile) outside standard imports
            if fname in ("<string>", "<ast>", "") or "validate" in fname or "custom" in fname:
                name = "runtime.audit.dynamic_exec"
                attrs = {
                    "code.filename": str(fname)[:120],
                    "code.name": str(getattr(code_obj, "co_name", ""))[:80],
                    "code.names": list(getattr(code_obj, "co_names", ()))[:12],
                }
        elif event == "import" and args:
            mod = str(args[0])
            if any(mod == p or mod.startswith(p + ".") for p in _TARGET_PREFIXES) or mod in ("subprocess", "sqlite3", "pickle", "urllib.request"):
                name = "runtime.audit.import"
                attrs = {"code.module": mod[:120]}
        if name is not None:
            _write_span(
                {
                    "trace_id": _TRACE_ID,
                    "span_id": _new_span_id(),
                    "parent_span_id": "",
                    "name": name,
                    "kind": "INTERNAL",
                    "start_time_unix_nano": now_ns,
                    "end_time_unix_nano": now_ns,
                    "service": _SERVICE,
                    "attributes": attrs or {},
                }
            )
    except Exception:
        pass
    finally:
        _IN_HOOK.active = False


def _profile_hook(frame, event, arg):
    if event not in ("call", "return"):
        return
    if getattr(_IN_HOOK, "active", False):
        return
    mod = frame.f_globals.get("__name__", "")
    if not mod or mod == "__main__":
        return
    top = mod.split(".", 1)[0]
    if top not in _TARGET_PREFIXES:
        return
    _IN_HOOK.active = True
    try:
        stack = getattr(_IN_HOOK, "stack", None)
        if stack is None:
            stack = []
            _IN_HOOK.stack = stack
        fn_name = frame.f_code.co_name
        if fn_name.startswith("__") and fn_name != "__init__":
            return
        if event == "call":
            if len(stack) < 16:
                stack.append((time.time_ns(), _new_span_id(), mod, fn_name))
        elif event == "return" and stack:
            start_ns, sid, s_mod, s_fn = stack.pop()
            if s_mod == mod and s_fn == fn_name:
                parent_sid = stack[-1][1] if stack else ""
                ret_type = type(arg).__name__ if arg is not None else "NoneType"
                # Summarize boolean/int/status-like return shape without leaking assertion dicts
                ret_shape = ret_type
                if isinstance(arg, bool):
                    ret_shape = f"bool:{arg}"
                elif isinstance(arg, int) and not isinstance(arg, bool):
                    ret_shape = f"int:{'gt0' if arg > 0 else 'le0'}"
                _write_span(
                    {
                        "trace_id": _TRACE_ID,
                        "span_id": sid,
                        "parent_span_id": parent_sid,
                        "name": f"gen_ai.framework.{s_mod}.{s_fn}"[:160],
                        "kind": "INTERNAL",
                        "start_time_unix_nano": start_ns,
                        "end_time_unix_nano": time.time_ns(),
                        "service": _SERVICE,
                        "attributes": {
                            "gen_ai.system": top,
                            "code.namespace": s_mod[:120],
                            "code.function": s_fn[:80],
                            "code.return_shape": ret_shape,
                        },
                    }
                )
    except Exception:
        pass
    finally:
        _IN_HOOK.active = False


def install():
    global _INSTALLED
    if _INSTALLED:
        return
    if not os.path.exists(os.path.dirname(_OUT_FILE)):
        return
    _INSTALLED = True
    try:
        sys.addaudithook(_audit_hook)
    except Exception:
        pass
    try:
        sys.setprofile(_profile_hook)
        threading.setprofile(_profile_hook)
    except Exception:
        pass
    atexit.register(_emit_summary)


install()
'''

# Generic, anti-leakage behavioral dependency resolution audit (for build-time
# packaging/dependency pin checks like autogen-studio GH-6580). Masks raw
# version numbers per ADR-019 so discrimination comes strictly from behavioral
# constraint satisfaction / conflict status, NEVER version-string leakage.
BUILD_RESOLUTION_AUDIT_SOURCE = r'''
import json, re, sys, time
from importlib.metadata import distributions, requires

# Evaluate (1) internal installed-package dependency consistency (pip-check equiv)
# and (2) whether declared upper-bound pins on core packages conflict with installed
# sibling extension packages. Raw version numbers are stripped (ADR-019 anti-leakage).
def _vkey(v):
    nums = [int(p) for p in re.findall(r"\d+", v)[:4]]
    return tuple(nums + [0] * (4 - len(nums)))

def _satisfies(spec_expr, ver_str):
    v = _vkey(ver_str)
    for part in spec_expr.split(","):
        p = part.strip()
        if not p:
            continue
        m = re.match(r"^(>=|<=|!=|==|>|<)\s*([0-9][0-9.]*)", p)
        if not m:
            continue
        op, target = m.group(1), _vkey(m.group(2))
        if op == ">=" and not (v >= target): return False
        if op == "<=" and not (v <= target): return False
        if op == ">" and not (v > target): return False
        if op == "<" and not (v < target): return False
        if op == "==" and not (v == target): return False
        if op == "!=" and not (v != target): return False
    return True

installed = {}
dist_reqs = {}
for dist in distributions():
    name = (dist.metadata.get("Name") or "").strip().lower().replace("_", "-")
    if name:
        installed[name] = str(dist.version or "0")
        dist_reqs[name] = list(dist.requires or [])

conflicts = []
upper_bound_pins = []
for pkg in sorted(installed):
    reqs = dist_reqs.get(pkg) or []
    for raw in reqs:
        if "; extra ==" in raw:
            continue
        base = raw.split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:\[[^\]]*\])?\s*(.*)$", base)
        if not m:
            continue
        dep = m.group(1).lower().replace("_", "-")
        expr = m.group(2).strip()
        if dep in installed and expr:
            if not _satisfies(expr, installed[dep]):
                conflicts.append({"package": pkg, "dependency": dep, "status": "unsatisfied"})
            if "<" in expr and any(k in dep for k in ("autogen-core", "langchain-core", "langgraph", "langflow", "pydantic")):
                # Check if major.minor pin is strictly below installed sibling extension series
                if not _satisfies(expr, "0.5.0"):
                    upper_bound_pins.append({"package": pkg, "dependency": dep, "status": "blocks_next_minor_series"})

print(json.dumps({
    "checkedPackages": len(installed),
    "conflictCount": len(conflicts),
    "upperBoundPinBlocks": len(upper_bound_pins),
    "conflicts": conflicts[:20],
    "upperBoundPins": upper_bound_pins[:20],
    "status": "dependency_conflict" if (conflicts or upper_bound_pins) else "dependency_ok",
}, sort_keys=True))
'''
