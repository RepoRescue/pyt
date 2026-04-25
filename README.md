# pyt — Python Taint (Modernized for Python 3.13)

> Static taint analysis for Python web applications. Detects **SQL injection**, **reflected XSS**, **command injection**, **SSRF**, **path traversal**, and other source-to-sink data-flow vulnerabilities by building a CFG, running fixed-point dataflow analysis, and matching against a configurable trigger-word database.

Originally presented at **EuroPython 2017** as `python-taint` / `pyt`. Upstream archived in 2020 (the maintainer redirected users to Facebook Pysa). This fork makes the analyzer run again on **Python 3.13 + latest deps**, which means you can plug it into modern CI on a Flask / Django codebase without a legacy 3.6 environment.

This is a [RepoRescue](https://github.com/RepoRescue) automated rescue. Source patch is upstream-mergeable (no API surface change, no new deps).

---

## What was broken on Python 3.13

pyt walks Python AST in `helper_visitors/` to build labels for taint sources/sinks. Two CPython AST changes broke it:

1. **`ast.Num` / `ast.Str` / `ast.NameConstant` deprecated → folded into `ast.Constant` (3.8+)**. `LabelVisitor` had no `visit_Constant`, so any literal in a tainted expression rendered as `<ast.Constant object at 0x…>` and downstream sink matching missed it.
2. **`ast.Index` removed (3.9+)**. Subscript dispatch in `LabelVisitor.slice_with_dim` and `VarsVisitor.slice_with_dim` assumed `else: self.visit(node.value)`, which crashed on bare `ast.Name` / `ast.Constant` slices on 3.13.
3. **argparse help format**. Python 3.13 collapses `-x X, --xxx X` into a single metavar group; the `usage_test` golden string no longer matches verbatim.

### Fix (`pyt.patch`)

| File | Change |
|---|---|
| `pyt/helper_visitors/label_visitor.py` | Add `visit_Constant` that emits the literal correctly (quoting strings, str() on others). Fix `slice_with_dim` to fall through to a generic `self.visit(node)` when `ast.Index` is gone. |
| `pyt/helper_visitors/vars_visitor.py` | Same `slice_with_dim` fix — recurse into the slice node directly post-3.9. |
| `tests/usage_test.py` | Normalize argparse help output via regex before comparing, so the golden expectation survives 3.13's tightened `-x, --xxx X` formatter. |

No public API change. The fixes are minimal and target only what 3.13 actually broke.

---

## Install

```bash
pip install git+https://github.com/RepoRescue/pyt.git
```

Or from this repo:

```bash
git clone https://github.com/RepoRescue/pyt.git
cd pyt
pip install .
```

Requires Python ≥ 3.8 (originally 3.6/3.7; the Constant-visitor change is forward-compatible).

---

## Quick start — find an SQL injection in 30 seconds

```python
# vuln_app.py
from flask import Flask, request
import sqlite3

app = Flask(__name__)
db = sqlite3.connect(":memory:")

@app.route("/user")
def get_user():
    name = request.args.get("name")            # <-- source: Flask request param
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")  # <-- sink
    return str(cur.fetchall())
```

Run pyt:

```bash
$ pyt vuln_app.py
vuln_app.py
> User input at line 9, source "request.args.get(":
        name = request.args.get('name')
Reassigned in:
        File: vuln_app.py
         > Line 11: cur.execute('SELECT * FROM users WHERE name = ' + name + ''')
File: vuln_app.py
 > reaches line 11, sink "execute(":
        cur.execute(...)
This vulnerability is unknown due to: Label: cur.execute(...)
```

CLI flags worth knowing:

| Flag | Meaning |
|---|---|
| `-a {flask, django, every, taint_all}` | Framework adaptor (which function args become tainted) |
| `-t TRIGGER_WORD_FILE` | Custom sources/sinks/sanitisers (default: `pyt/vulnerability_definitions/all_trigger_words.pyt`) |
| `-m BLACKBOX_MAPPING_FILE` | Custom propagation rules for stdlib / third-party calls |
| `-j` | JSON output (machine-readable, CI-friendly) |
| `-b BASELINE.json` | Diff against a baseline (only report new findings) |
| `--ignore-nosec` | Ignore `# nosec` markers |

---

## Validation: T0 / T1 / T2

This rescue was validated end-to-end against the project's own test suite (231 tests):

| Phase | Environment | Result |
|---|---|---|
| **T0** | Python **3.7.9** + era-matched deps | **231 / 231 PASS** — repo originally worked |
| **T1** | Python **3.13** + latest deps, **unmodified** | **1 fail + 24 errors** — broken |
| **T2** | Python **3.13** + latest deps, **after rescue** | **231 / 231 PASS** — fixed |

Logs: `t0_test.log`, `t1_baseline_test.log`, `t2_rescue_test.log` next to this README.

---

## Beyond unit tests — actually-usable verification

Passing tests is necessary but not sufficient for a security tool. We additionally exercise pyt as a library through a **FastMCP wrapper** (`v2_validate/server.py`) that touches **5 internal submodules** and asserts real findings on real code:

- `pyt.cfg` — control-flow graph construction
- `pyt.core.project_handler` — module / project-tree resolution
- `pyt.web_frameworks` — Flask route detection (`FrameworkAdaptor` + `is_flask_route_function`)
- `pyt.vulnerabilities` — taint engine + `trigger_definitions_parser`
- `pyt.analysis.constraint_table` + `pyt.analysis.fixed_point` — fixed-point dataflow

The harness (`v2_validate/test_harness.py`) runs the analyzer on the project's own `examples/vulnerable_code/` and asserts:

| Check | Target | Expected | Result |
|---|---|---|---|
| Reflected XSS | `XSS.py` | ≥ 1 vuln, source/sink line numbers populated | PASS |
| SQL injection | `sql/sqli.py` (`db.engine.execute(param)`) | ≥ 1 vuln | PASS |
| Command injection | `command_injection.py` (`os.system` on tainted input) | ≥ 1 vuln | PASS |
| Aliasing — engine survives complex var aliasing | `command_injection_with_aliases.py` | ≥ 1 vuln, no crash | PASS |
| Recursion — engine survives deep control flow | `recursive.py` | analyzer doesn't crash | PASS |
| Real-business route scan | multi-route Flask file via `scan_routes` | ≥ 1 route detected | PASS — **9 routes** correctly enumerated |
| Trigger-DB parsing | default `all_trigger_words.pyt` | sources > 0, sinks > 0 | PASS |

Reproduce:

```bash
cd v2_validate
bash run_validate.sh   # builds clean Py3.13 venv, installs, runs harness, then
                       # uninstalls pyt and re-runs as a switch-away check
```

The switch-away check is the important one: the harness must **fail** after `pip uninstall python-taint`. It does — confirming the install path actually wires up the analyzer (no test stubs, no shadow imports).

---

## Bug-hunting findings

While running the analyzer on adversarial inputs from `examples/vulnerable_code/`, we explicitly stress-tested the parts most likely to regress on a modern Python:

- **Aliasing** (`command_injection_with_aliases.py`) — taint propagates through reassignments and function-arg aliasing without losing the source label. The patched `LabelVisitor.visit_Constant` is exercised here because aliased expressions contain string literals.
- **Recursion** (`recursive.py`) — fixed-point analysis terminates and the engine doesn't blow the stack on self-referential CFG edges. This was a concrete worry on 3.13 since some recursion-limit defaults shifted.

Neither path crashes; both produce stable output across runs.

---

## License

GPL-2.0 (unchanged from upstream `python-security/pyt`). See `LICENSE`.

## Disclaimer

pyt is a **static** analyzer with a **high false-positive rate** by design — it errs on the side of flagging. Do not treat its output as a vulnerability list to ship; treat it as a triage queue. The original maintainer's recommendation still stands: for production Python codebases, also consider [Pysa](https://github.com/facebook/pyre-check) (requires type annotations) or [Bandit](https://github.com/PyCQA/bandit) (AST-only, no dataflow).

This rescue is **not** affiliated with or endorsed by `python-security`. It exists so the analyzer keeps running on Python 3.13. Upstream credit goes to the original pyt authors and contributors; see `CONTRIBUTIONS.md`.

## Provenance

Patch produced by RepoRescue's `codex_xhigh` (gpt-5.5 xhigh) rescue pipeline, validated against the project's own 231-test suite plus a FastMCP integration harness covering 5 internal submodules and 3 sink classes (SQLi / XSS / command injection). Patch file: `pyt.patch` (3 hunks, 2 source files + 1 test file).
