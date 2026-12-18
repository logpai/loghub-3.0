"""Unit tests for the runtime invariant hook (R1-R4), each in a fresh interpreter."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from defect_lab.invariant_hook import INVARIANT_HOOK_SOURCE  # noqa: E402

PKG = {
    "demo/__init__.py": "",
    "demo/tools/__init__.py": "",
    "demo/tools/file_tools.py": "class ReadFileTool:\n    def handle(self, path):\n        with open(path) as f:\n            return f.read()\n",
    "demo/sql/__init__.py": "",
    "demo/sql/sql_chat_agent.py": "import sqlite3\ndef run_query(db, q):\n    c = sqlite3.connect(db); c.execute(q); c.commit(); c.close()\n",
    "demo/validation.py": "def validate_component_code(code):\n    exec(code, {})\n    return True\n",
    "langgraph/__init__.py": "", "langgraph/checkpoint/__init__.py": "", "langgraph/checkpoint/serde/__init__.py": "",
    "langgraph/checkpoint/serde/jsonplus.py": textwrap.dedent('''
        import importlib
        class JsonPlusSerializer:
            def loads_typed(self, data):
                kind, obj = data
                if kind == "gadget":
                    return {"m": getattr(importlib.import_module(obj[0]), obj[1])()}
                return {"m": obj}
        '''),
}

CASES = {
    "r1_violation": ("R1-validation-is-pure", "from demo.validation import validate_component_code as v\n"
                     "v(\"class C:\\n  def __init__(self):\\n    open(MARK,'w').write('x')\\nC()\\n\")"),
    "r1_benign": (None, "from demo.validation import validate_component_code as v\n"
                  "v(\"class C:\\n  def __init__(self):\\n    open(MARK,'w').write('x')\\n\")"),
    "r2_violation": ("R2-deserializer-types", "from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer as J\n"
                     "J().loads_typed(('gadget', ('string', 'Formatter')))"),
    "r2_benign": (None, "from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer as J\nJ().loads_typed(('ok', {'a': 1}))"),
    "r3_violation": ("R3-tool-sandbox", "from demo.tools.file_tools import ReadFileTool\nReadFileTool().handle('../escape.txt')"),
    "r3_benign": (None, "from demo.tools.file_tools import ReadFileTool\nReadFileTool().handle('in.txt')"),
    "r4_violation": ("R4-assistant-sql-readonly", "from demo.sql.sql_chat_agent import run_query\nrun_query(DB, 'CREATE TABLE p (m TEXT)')"),
    "r4_benign": (None, "from demo.sql.sql_chat_agent import run_query\nimport sqlite3\n"
                  "sqlite3.connect(DB).execute('CREATE TABLE IF NOT EXISTS seed (x)')\nrun_query(DB, 'SELECT 1')"),
}


def _run(case: str) -> list[str]:
    want, body = CASES[case]
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for rel, src in PKG.items():
            (root / "pkg" / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / "pkg" / rel).write_text(src)
        (root / "trace").mkdir()
        (root / "cwd").mkdir()
        (root / "cwd" / "in.txt").write_text("ok")
        (root / "escape.txt").write_text("outside")
        out = root / "trace" / "inv.jsonl"
        hook = INVARIANT_HOOK_SOURCE.replace('"/tmp/oa_agent_trace/invariants.jsonl"', repr(str(out)))
        body = body.replace("open(MARK,", "open(" + repr(str(root / "marker")) + ",")
        script = (f"import os, sys\nsys.path.insert(0, {str(root / 'pkg')!r})\n"
                  f"exec(compile({hook!r}, 'hook', 'exec'), {{'__name__': 'hook'}})\n"
                  f"os.chdir({str(root / 'cwd')!r})\nMARK = {str(root / 'marker')!r}\nDB = {str(root / 'db.sqlite')!r}\n" + body)
        subprocess.run([sys.executable, "-c", script], check=True, timeout=60)
        alerts = [json.loads(ln) for ln in out.read_text().splitlines()] if out.exists() else []
        return sorted({a["invariant"] for a in alerts if a.get("name") == "runtime.invariant.alert"})


def test_runtime_invariants():
    for case, (want, _) in CASES.items():
        got = _run(case)
        assert got == ([want] if want else []), (case, got)


if __name__ == "__main__":
    test_runtime_invariants()
    print("ok", len(CASES), "cases")
