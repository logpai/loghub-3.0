"""In-process decision-plane invariant monitor for Python application runtimes.

Loaded at interpreter start through a site-packages ``.pth`` line, exactly
like the runtime tracer; it never modifies product source. It evaluates
four runtime invariants inline, at the moment the guarded action happens,
and writes only alerts (plus a per-process counter summary):

  R1 validation-is-pure      code under a validation call has no side effects
                             (no file write, process spawn, or connection)
  R2 deserializer-types      objects a checkpoint/serializer ``loads`` returns
                             belong to allowlisted namespaces
  R3 tool-sandbox            files a tool handler opens resolve inside the
                             process working directory
  R4 assistant-sql-readonly  statements an assistant's SQL tool executes are
                             read-only

The hook is fail-open: any internal error disables only that check.
"""

INVARIANT_HOOK_SOURCE = r'''
import json as _j, os as _o, sys as _s, threading as _th, time as _t

_IV_OUT = _o.environ.get("OA_INVARIANT_FILE", "/tmp/oa_agent_trace/invariants.jsonl")
# telemetry sinks (this monitor's and any co-loaded tracer's) are not application actions
_IV_SINKS = tuple(sorted({_o.path.dirname(_IV_OUT).rstrip("/") + "/", "/tmp/oa_agent_trace/"}))
_IV_SVC = _o.environ.get("OA_AGENT_TRACE_SERVICE", "")
_IV_TL = _th.local()
_IV_COUNTS = {"events": 0, "checks": 0, "alerts": 0}
_IV_LOCK = _th.Lock()
_VALIDATE_FN = ("validate", "validat")
_TOOL_MODS = (".tools.", ".tool.", "tools.file", "file_tools")
_SQL_AGENT_MODS = (".sql.", "sql_chat_agent", "sql_agent", ".sql_")
_SER_ALLOW = ("builtins", "datetime", "uuid", "decimal", "collections", "enum", "pathlib", "re",
              "langgraph", "langchain_core", "langchain", "pydantic", "typing", "zoneinfo", "ipaddress")
_WRITE_SQL = ("insert", "update", "delete", "create", "drop", "alter", "replace", "attach",
              "detach", "vacuum", "reindex", "grant", "truncate")


def _iv_emit(inv, detail, **ctx):
    try:
        rec = {"name": "runtime.invariant.alert", "invariant": inv, "service": _IV_SVC,
               "time_unix_nano": _t.time_ns(), "pid": _o.getpid(), "detail": str(detail)[:200],
               "context": {k: str(v)[:200] for k, v in ctx.items()}}
        with _IV_LOCK:
            _IV_COUNTS["alerts"] += 1
            with open(_IV_OUT, "a", encoding="utf-8") as fh:
                fh.write(_j.dumps(rec, sort_keys=True) + "\n")
    except Exception:
        pass


def _iv_frames(limit=64):
    f = _s._getframe(2)
    n = 0
    while f is not None and n < limit:
        yield f
        f = f.f_back
        n += 1


def _iv_in(pred):
    for f in _iv_frames():
        try:
            if pred(f):
                return f
        except Exception:
            continue
    return None


def _iv_is_validate(f):
    fn = f.f_code.co_name.lower()
    mod = f.f_globals.get("__name__", "")
    return any(v in fn for v in _VALIDATE_FN) and mod != "__main__" and not mod.startswith(("pydantic", "jsonschema", "email_validator"))


def _iv_is_tool(f):
    mod = f.f_globals.get("__name__", "")
    return any(m in "." + mod + "." for m in _TOOL_MODS) and f.f_code.co_name in ("handle", "run", "_run", "invoke", "__call__", "read", "write")


def _iv_is_sql_agent(f):
    mod = f.f_globals.get("__name__", "")
    return any(m in "." + mod + "." for m in _SQL_AGENT_MODS) and mod.split(".")[0] not in ("sqlalchemy", "sqlite3")


def _iv_sql_trace(stmt):
    if getattr(_IV_TL, "busy", False):
        return
    _IV_TL.busy = True
    try:
        _IV_COUNTS["checks"] += 1
        head = (stmt or "").lstrip().split(None, 1)
        verb = head[0].lower() if head else ""
        if verb in _WRITE_SQL and _iv_in(_iv_is_sql_agent) is not None:
            _iv_emit("R4-assistant-sql-readonly", "assistant SQL tool executed a %s statement" % verb.upper(), verb=verb)
    except Exception:
        pass
    finally:
        _IV_TL.busy = False


def _iv_hook(event, args):
    if getattr(_IV_TL, "busy", False):
        return
    _IV_TL.busy = True
    try:
        _IV_COUNTS["events"] += 1
        if event == "open" and args:
            path = args[0]
            mode = str(args[1] or "r") if len(args) > 1 else "r"
            if isinstance(path, int) or not isinstance(path, (str, bytes)):
                return
            p = path.decode() if isinstance(path, bytes) else path
            if p.startswith(("/proc/", "/sys/", "/dev/")) or p.endswith((".pyc", ".py", ".so", ".pth")):
                return
            if _o.path.abspath(p).startswith(_IV_SINKS):
                return
            writing = any(m in mode for m in "wax+")
            if writing:
                _IV_COUNTS["checks"] += 1
                f = _iv_in(_iv_is_validate)
                if f is not None:
                    _iv_emit("R1-validation-is-pure", "file write during validation", fn=f.f_code.co_name,
                             module=f.f_globals.get("__name__", ""), path=p)
            if "/site-packages/" in p or "/dist-packages/" in p or p.startswith("/usr/lib/python"):
                return
            _IV_COUNTS["checks"] += 1
            tf = _iv_in(_iv_is_tool)
            if tf is not None:
                cwd = _o.path.realpath(_o.getcwd())
                rp = _o.path.realpath(p)
                if rp != cwd and not rp.startswith(cwd.rstrip("/") + "/"):
                    _iv_emit("R3-tool-sandbox", "tool handler opened a file outside its working directory",
                             tool=tf.f_globals.get("__name__", ""), path=p, cwd=cwd)
        elif event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "socket.connect"):
            _IV_COUNTS["checks"] += 1
            f = _iv_in(_iv_is_validate)
            if f is not None:
                _iv_emit("R1-validation-is-pure", "%s during validation" % event, fn=f.f_code.co_name,
                         module=f.f_globals.get("__name__", ""))
        elif event == "import" and args:
            mod = str(args[0])
            if mod in _IV_WRAP:
                _IV_PENDING.add(mod)
    except Exception:
        pass
    finally:
        _IV_TL.busy = False


# R2: wrap serializer loads of well-known checkpoint/serialization interfaces
_IV_WRAP = {
    "langgraph.checkpoint.serde.jsonplus": ("JsonPlusSerializer", ("loads", "loads_typed")),
    "langchain_core.load.load": (None, ("loads", "load")),
    "sqlite3": (None, ()),
    "sqlite3.dbapi2": (None, ()),
}
_IV_PENDING = set()


def _iv_types_ok(obj, depth=0, seen=None):
    if seen is None:
        seen = set()
    if depth > 6 or id(obj) in seen:
        return None
    seen.add(id(obj))
    mod = type(obj).__module__ or ""
    if not any(mod == a or mod.startswith(a + ".") for a in _SER_ALLOW):
        return "%s.%s" % (mod, type(obj).__qualname__)
    if isinstance(obj, dict):
        for v in list(obj.values())[:200]:
            bad = _iv_types_ok(v, depth + 1, seen)
            if bad:
                return bad
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for v in list(obj)[:200]:
            bad = _iv_types_ok(v, depth + 1, seen)
            if bad:
                return bad
    return None


def _iv_wrap_fn(owner, name, fn, where):
    def wrapper(*a, **kw):
        out = fn(*a, **kw)
        try:
            _IV_COUNTS["checks"] += 1
            bad = _iv_types_ok(out)
            if bad:
                _iv_emit("R2-deserializer-types", "deserializer returned a non-allowlisted type", type=bad, api=where)
        except Exception:
            pass
        return out
    wrapper.__wrapped__ = fn
    wrapper._oa_iv = True
    return wrapper


def _iv_patch_sqlite(m):
    fn = getattr(m, "connect", None)
    if fn is None or getattr(fn, "_oa_iv", False):
        return
    def connect(*a, **kw):
        conn = fn(*a, **kw)
        try:
            conn.set_trace_callback(_iv_sql_trace)
        except Exception:
            pass
        return conn
    connect._oa_iv = True
    connect.__wrapped__ = fn
    try:
        m.connect = connect
    except Exception:
        pass


def _iv_patch(modname):
    m = _s.modules.get(modname)
    if m is None:
        return False
    if modname in ("sqlite3", "sqlite3.dbapi2"):
        _iv_patch_sqlite(m)
        return True
    cls_name, fns = _IV_WRAP[modname]
    owner = getattr(m, cls_name, None) if cls_name else m
    if owner is None:
        return False
    for n in fns:
        fn = getattr(owner, n, None)
        if fn is not None and not getattr(fn, "_oa_iv", False):
            try:
                setattr(owner, n, _iv_wrap_fn(owner, n, fn, "%s.%s" % (modname, n)))
            except Exception:
                pass
    return True


class _IvFinder:
    """Patch serializer interfaces right after their module finishes loading."""
    def find_spec(self, name, path=None, target=None):
        if name not in _IV_WRAP:
            return None
        import importlib.machinery as _im
        for finder in _s.meta_path:
            if finder is self:
                continue
            try:
                spec = finder.find_spec(name, path, target)
            except Exception:
                spec = None
            if spec is not None and spec.loader is not None:
                orig = spec.loader.exec_module
                def exec_module(module, _orig=orig, _name=name):
                    _orig(module)
                    try:
                        _iv_patch(_name)
                    except Exception:
                        pass
                try:
                    spec.loader.exec_module = exec_module
                except Exception:
                    pass
                return spec
        return None


def _iv_summary():
    try:
        with open(_IV_OUT, "a", encoding="utf-8") as fh:
            fh.write(_j.dumps({"name": "runtime.invariant.summary", "service": _IV_SVC, "pid": _o.getpid(),
                               "counts": dict(_IV_COUNTS)}) + "\n")
    except Exception:
        pass


def _iv_install():
    if not _o.path.isdir(_o.path.dirname(_IV_OUT)):
        return
    if _o.environ.get("OA_INVARIANT_HOOK", "1") == "0":
        return
    try:
        _s.addaudithook(_iv_hook)
        _s.meta_path.insert(0, _IvFinder())
        for m in list(_IV_WRAP):
            if m in _s.modules:
                _iv_patch(m)
        import atexit as _ae
        _ae.register(_iv_summary)
    except Exception:
        pass


_iv_install()
'''
