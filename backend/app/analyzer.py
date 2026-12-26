"""Repo Autopsy — static codebase analysis engine.

Pure standard library. The analyzed code is NEVER executed: Python files are
parsed with `ast`, other languages with targeted patterns. This is the
sandbox boundary — untrusted repositories are only ever read as text.
"""
from __future__ import annotations

import ast
import re
from collections import Counter, defaultdict
from pathlib import Path

IGNORE_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build",
    ".next", "vendor", "target", ".idea", ".vscode", "coverage", ".tox",
    "Pods", "DerivedData", ".gradle", "out", "bin", "obj",
}
MAX_FILES = 4000
MAX_FILE_BYTES = 512 * 1024

LANGUAGES = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".dart": "Dart",
    ".java": "Java", ".kt": "Kotlin", ".go": "Go", ".rs": "Rust",
    ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".cpp": "C++", ".c": "C",
    ".h": "C/C++", ".swift": "Swift", ".sql": "SQL", ".html": "HTML",
    ".css": "CSS", ".vue": "Vue", ".prisma": "Prisma",
}
CODE_EXTS = set(LANGUAGES)

SECRET_RE = re.compile(
    r"""(?i)(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)"""
    r"""\s*[:=]\s*['"]([^'"]{8,})['"]""")
AWS_KEY_RE = re.compile(r"AKIA[0-9A-Z]{16}")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")

LAYER_RULES = [
    ("tests", ("test", "tests", "spec", "__tests__")),
    ("frontend", ("components", "pages", "views", "ui", "templates",
                  "static", "screens", "widgets", "frontend", "client")),
    ("api", ("api", "routes", "routers", "controllers", "endpoints", "handlers")),
    ("data", ("models", "model", "db", "database", "repository",
              "repositories", "migrations", "schema", "entities")),
    ("services", ("services", "service", "domain", "usecases", "use_cases")),
    ("config", ("config", "settings", "conf")),
]


def classify_layer(rel: str) -> str:
    parts = {p.lower() for p in Path(rel).parts[:-1]}
    name = Path(rel).name.lower()
    if name.startswith("test_") or name.endswith(("_test.py", ".test.ts",
                                                  ".test.js", "_spec.rb")):
        return "tests"
    for layer, keywords in LAYER_RULES:
        if parts & set(keywords):
            return layer
    return "core"


def _risk(kind, severity, rel, line, detail):
    return {"kind": kind, "severity": severity, "file": rel,
            "line": line, "detail": detail}


# ---------------------------------------------------------------- Python AST
def parse_python(text: str, rel: str):
    imports, routes, models, risks = [], [], [], []
    functions = classes = 0
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        risks.append(_risk("syntax_error", "high", rel, e.lineno or 1,
                           f"File does not parse: {e.msg}"))
        return imports, routes, models, risks, functions, classes

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                imports.append((a.name, 0))
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imports.append((node.module, node.level or 0))
            elif node.level:  # from . import x
                for a in node.names:
                    imports.append((a.name, node.level))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions += 1
            for d in node.decorator_list:
                route = _py_route(d)
                if route:
                    routes.append({**route, "file": rel, "line": node.lineno,
                                   "handler": node.name})
            for default in node.args.defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    risks.append(_risk(
                        "mutable_default_arg", "medium", rel, node.lineno,
                        f"`{node.name}` uses a mutable default argument — "
                        "shared across calls, a classic Python bug."))
        elif isinstance(node, ast.ClassDef):
            classes += 1
            model = _py_model(node, rel)
            if model:
                models.append(model)
        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                risks.append(_risk("bare_except", "medium", rel, node.lineno,
                                   "Bare `except:` swallows every error, "
                                   "including KeyboardInterrupt."))
        elif isinstance(node, ast.Call):
            risks.extend(_py_call_risks(node, rel))
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and re.search(
                        r"(?i)password|secret|api_key|token", t.id):
                    if isinstance(node.value, ast.Constant) and isinstance(
                            node.value.value, str) and len(node.value.value) >= 8:
                        risks.append(_risk(
                            "hardcoded_secret", "critical", rel, node.lineno,
                            f"`{t.id}` is assigned a hardcoded string literal."))
    return imports, routes, models, risks, functions, classes


def _py_route(decorator):
    """@app.get('/x'), @router.post('/x'), @bp.route('/x', methods=[...])"""
    if not isinstance(decorator, ast.Call):
        return None
    func = decorator.func
    if not isinstance(func, ast.Attribute):
        return None
    method = func.attr.lower()
    if method not in {"get", "post", "put", "patch", "delete", "route",
                      "websocket"}:
        return None
    if not decorator.args or not isinstance(decorator.args[0], ast.Constant):
        return None
    path = decorator.args[0].value
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    methods = [method.upper()] if method != "route" else ["GET"]
    for kw in decorator.keywords:
        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
            methods = [str(e.value).upper() for e in kw.value.elts
                       if isinstance(e, ast.Constant)]
    return {"methods": methods, "path": path, "framework": "python-web"}


def _py_model(node: ast.ClassDef, rel: str):
    bases = {b.attr if isinstance(b, ast.Attribute) else
             b.id if isinstance(b, ast.Name) else "" for b in node.bases}
    table, fields = None, []
    for stmt in node.body:
        if not isinstance(stmt, ast.Assign) or not stmt.targets:
            continue
        target = stmt.targets[0]
        if not isinstance(target, ast.Name):
            continue
        if target.id == "__tablename__" and isinstance(stmt.value, ast.Constant):
            table = stmt.value.value
        elif isinstance(stmt.value, ast.Call):
            f = stmt.value.func
            fname = f.attr if isinstance(f, ast.Attribute) else \
                f.id if isinstance(f, ast.Name) else ""
            if fname in {"Column", "mapped_column"} or fname.endswith("Field"):
                fields.append({"name": target.id, "type": fname})
    if table or (bases & {"Base", "Model", "DeclarativeBase"} and fields):
        return {"name": node.name, "table": table or node.name.lower(),
                "fields": fields, "file": rel, "source": "python-orm"}
    return None


def _py_call_risks(node: ast.Call, rel: str):
    risks = []
    f = node.func
    name = f.id if isinstance(f, ast.Name) else \
        f.attr if isinstance(f, ast.Attribute) else ""
    dotted = ""
    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
        dotted = f"{f.value.id}.{f.attr}"
    if name in {"eval", "exec"}:
        risks.append(_risk("code_execution", "critical", rel, node.lineno,
                           f"`{name}()` executes dynamic code."))
    if dotted in {"pickle.loads", "pickle.load", "marshal.loads"}:
        risks.append(_risk("unsafe_deserialization", "critical", rel,
                           node.lineno, f"`{dotted}` on untrusted data "
                           "allows remote code execution."))
    if dotted == "yaml.load":
        risks.append(_risk("unsafe_deserialization", "high", rel, node.lineno,
                           "`yaml.load` without SafeLoader can construct "
                           "arbitrary objects."))
    if dotted.startswith(("os.system", "os.popen")) or name == "system":
        risks.append(_risk("shell_execution", "high", rel, node.lineno,
                           f"`{dotted or name}` runs a shell command."))
    for kw in node.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) \
                and kw.value.value is True:
            risks.append(_risk("shell_execution", "high", rel, node.lineno,
                               "`shell=True` invites command injection."))
        if kw.arg == "verify" and isinstance(kw.value, ast.Constant) \
                and kw.value.value is False:
            risks.append(_risk("tls_verification_off", "high", rel, node.lineno,
                               "TLS certificate verification disabled "
                               "(`verify=False`)."))
        if kw.arg == "debug" and isinstance(kw.value, ast.Constant) \
                and kw.value.value is True:
            risks.append(_risk("debug_mode", "medium", rel, node.lineno,
                               "Debug mode enabled — never ship this."))
    return risks


# ------------------------------------------------------------------- JS / TS
JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[^'"]+\s+from\s+)?|require\s*\(\s*|import\s*\(\s*)"""
    r"""['"]([^'"]+)['"]""")
JS_ROUTE_RE = re.compile(
    r"""\b(?:app|router|server)\.(get|post|put|patch|delete|all)\s*\(\s*"""
    r"""['"`]([^'"`]+)['"`]""")
JS_RISKS = [
    (re.compile(r"\beval\s*\("), "code_execution", "critical",
     "`eval()` executes dynamic code."),
    (re.compile(r"\.innerHTML\s*="), "xss_sink", "high",
     "`innerHTML` assignment — XSS sink if data is user-controlled."),
    (re.compile(r"dangerouslySetInnerHTML"), "xss_sink", "high",
     "`dangerouslySetInnerHTML` bypasses React's XSS protection."),
    (re.compile(r"child_process|execSync\s*\("), "shell_execution", "medium",
     "Shell command execution from Node."),
]


def parse_js(text: str, rel: str):
    imports = [m.group(1) for m in JS_IMPORT_RE.finditer(text)]
    routes = [{"methods": [m.group(1).upper()], "path": m.group(2),
               "file": rel, "framework": "express-like",
               "line": text[:m.start()].count("\n") + 1, "handler": ""}
              for m in JS_ROUTE_RE.finditer(text)]
    risks = []
    for pattern, kind, severity, detail in JS_RISKS:
        for m in pattern.finditer(text):
            risks.append(_risk(kind, severity, rel,
                               text[:m.start()].count("\n") + 1, detail))
    return imports, routes, risks


# --------------------------------------------------------------- SQL / Prisma
def parse_sql(text: str, rel: str):
    models = []
    for m in re.finditer(r"(?is)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
                         r"[`\"']?([\w.]+)[`\"']?\s*\((.*?)\)\s*;", text):
        fields = []
        for line in m.group(2).split(","):
            parts = line.strip().split()
            if len(parts) >= 2 and parts[0].upper() not in {
                    "PRIMARY", "FOREIGN", "UNIQUE", "KEY", "CONSTRAINT", "INDEX"}:
                fields.append({"name": parts[0].strip('`"[]'),
                               "type": parts[1].upper()})
        models.append({"name": m.group(1), "table": m.group(1),
                       "fields": fields, "file": rel, "source": "sql-ddl"})
    return models


def parse_prisma(text: str, rel: str):
    models = []
    for m in re.finditer(r"(?m)^model\s+(\w+)\s*\{([^}]*)\}", text):
        fields = []
        for line in m.group(2).splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and not line.strip().startswith(("@@", "//")):
                fields.append({"name": parts[0], "type": parts[1]})
        models.append({"name": m.group(1), "table": m.group(1),
                       "fields": fields, "file": rel, "source": "prisma"})
    return models


def generic_risks(text: str, rel: str):
    risks = []
    for i, line in enumerate(text.splitlines(), 1):
        if SECRET_RE.search(line) and "os.environ" not in line \
                and "process.env" not in line and "getenv" not in line:
            risks.append(_risk("hardcoded_secret", "critical", rel, i,
                               "Possible hardcoded credential (value masked)."))
        if AWS_KEY_RE.search(line):
            risks.append(_risk("hardcoded_secret", "critical", rel, i,
                               "AWS access key pattern found."))
        if PRIVATE_KEY_RE.search(line):
            risks.append(_risk("hardcoded_secret", "critical", rel, i,
                               "Private key material committed to the repo."))
        if "TODO" in line or "FIXME" in line:
            risks.append(_risk("todo", "low", rel, i, line.strip()[:120]))
    # SQL built by string formatting
    for m in re.finditer(r"""(?i)(execute|query)\s*\(\s*f?['"][^'"]*"""
                         r"""(SELECT|INSERT|UPDATE|DELETE)[^'"]*['"]\s*[%+]""",
                         text):
        risks.append(_risk("sql_injection", "critical", rel,
                           text[:m.start()].count("\n") + 1,
                           "SQL string built by interpolation — use "
                           "parameterized queries."))
    if re.search(r"""allow_origins\s*=\s*\[['"]\*['"]\]|"""
                 r"""Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*""", text):
        risks.append(_risk("cors_wildcard", "medium", rel, 1,
                           "CORS allows every origin (`*`)."))
    return risks


# ------------------------------------------------------------- dependency map
def _resolve_python(module: str, level: int, rel: str, py_files: set):
    parts = Path(rel).parts[:-1]
    if level:
        base = parts[:len(parts) - (level - 1)] if level - 1 <= len(parts) else ()
        candidates = ["/".join(base + tuple(module.split(".")))]
    else:
        candidates = [module.replace(".", "/")]
        # src-layout / nested packages: try suffix matches
        suffix = "/" + module.replace(".", "/")
        candidates += [f[:-3] for f in py_files
                       if f.endswith(suffix + ".py")]
    for cand in candidates:
        for path in (cand + ".py", cand + "/__init__.py"):
            if path in py_files and path != rel:
                return path
    return None


def _resolve_js(spec: str, rel: str, all_files: set):
    if not spec.startswith("."):
        return None  # external package
    base = (Path(rel).parent / spec).as_posix()
    # normalize ../ segments
    stack = []
    for part in base.split("/"):
        if part == "..":
            if stack:
                stack.pop()
        elif part not in (".", ""):
            stack.append(part)
    base = "/".join(stack)
    for cand in (base, base + ".js", base + ".ts", base + ".jsx",
                 base + ".tsx", base + "/index.js", base + "/index.ts",
                 base + "/index.jsx", base + "/index.tsx"):
        if cand in all_files and cand != rel:
            return cand
    return None


def find_cycles(edges):
    """Tarjan SCC — groups of files that depend on each other cyclically."""
    graph = defaultdict(list)
    nodes = set()
    for e in edges:
        graph[e["source"]].append(e["target"])
        nodes.update((e["source"], e["target"]))
    index, low, on_stack, stack, result = {}, {}, set(), [], []
    counter = [0]

    def strongconnect(v):
        index[v] = low[v] = counter[0]
        counter[0] += 1
        stack.append(v)
        on_stack.add(v)
        for w in graph[v]:
            if w not in index:
                strongconnect(w)
                low[v] = min(low[v], low[w])
            elif w in on_stack:
                low[v] = min(low[v], index[w])
        if low[v] == index[v]:
            comp = []
            while True:
                w = stack.pop()
                on_stack.discard(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                result.append(sorted(comp))

    import sys
    sys.setrecursionlimit(max(10000, len(nodes) * 4))
    for v in nodes:
        if v not in index:
            strongconnect(v)
    return result


def compute_impact(edges, target: str):
    """Files affected if `target` changes: everything that (transitively)
    depends on it, plus what it directly depends on."""
    dependents = defaultdict(set)
    dependencies = defaultdict(set)
    for e in edges:
        dependents[e["target"]].add(e["source"])
        dependencies[e["source"]].add(e["target"])
    seen, frontier = set(), [target]
    while frontier:
        cur = frontier.pop()
        for nxt in dependents.get(cur, ()):
            if nxt not in seen and nxt != target:
                seen.add(nxt)
                frontier.append(nxt)
    return {
        "file": target,
        "direct_dependents": sorted(dependents.get(target, ())),
        "all_affected": sorted(seen),
        "depends_on": sorted(dependencies.get(target, ())),
        "blast_radius": len(seen),
    }


# ------------------------------------------------------------------ main pass
def analyze(root: Path, repo_name: str) -> dict:
    root = Path(root)
    files, texts = [], {}
    for path in sorted(root.rglob("*")):
        if len(files) >= MAX_FILES:
            break
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if any(part in IGNORE_DIRS for part in Path(rel).parts):
            continue
        if path.suffix.lower() not in CODE_EXTS and \
                path.name not in {"Dockerfile", "requirements.txt",
                                  "package.json", "pubspec.yaml"}:
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        texts[rel] = text
        files.append({
            "path": rel,
            "language": LANGUAGES.get(path.suffix.lower(), "Config"),
            "layer": classify_layer(rel),
            "lines": text.count("\n") + 1,
            "functions": 0, "classes": 0,
        })

    py_files = {f["path"] for f in files if f["path"].endswith(".py")}
    all_files = {f["path"] for f in files}
    by_path = {f["path"]: f for f in files}
    edges, seen_edges = [], set()
    routes, models, risks = [], [], []
    external = Counter()

    for f in files:
        rel = f["path"]
        text = texts[rel]
        if rel.endswith(".py"):
            imports, r, m, rk, fn, cl = parse_python(text, rel)
            routes += r
            models += m
            risks += rk
            f["functions"], f["classes"] = fn, cl
            for module, level in imports:
                target = _resolve_python(module, level, rel, py_files)
                if target:
                    if (rel, target) not in seen_edges:
                        seen_edges.add((rel, target))
                        edges.append({"source": rel, "target": target})
                elif level == 0:
                    top = module.split(".")[0]
                    import sys
                    if top not in sys.stdlib_module_names:
                        external[top] += 1
        elif Path(rel).suffix.lower() in {".js", ".jsx", ".ts", ".tsx", ".vue"}:
            imports, r, rk = parse_js(text, rel)
            routes += r
            risks += rk
            for spec in imports:
                target = _resolve_js(spec, rel, all_files)
                if target:
                    if (rel, target) not in seen_edges:
                        seen_edges.add((rel, target))
                        edges.append({"source": rel, "target": target})
                elif not spec.startswith("."):
                    external[spec.split("/")[0]] += 1
        elif rel.endswith(".sql"):
            models += parse_sql(text, rel)
        elif rel.endswith(".prisma"):
            models += parse_prisma(text, rel)
        risks += generic_risks(text, rel)

    # De-duplicate risks (AST + generic can both flag one line)
    uniq, seen_r = [], set()
    for r in sorted(risks, key=lambda x: (x["file"], x["line"], x["kind"])):
        key = (r["kind"], r["file"], r["line"])
        if key not in seen_r:
            seen_r.add(key)
            uniq.append(r)
    # Secrets in test fixtures are usually fake — flag, but don't cry wolf.
    for r in uniq:
        if r["kind"] == "hardcoded_secret" and \
                classify_layer(r["file"]) == "tests":
            r["severity"] = "medium"
            r["detail"] += " (in test code — verify it is a fixture)"
    risks = uniq

    indegree = Counter(e["target"] for e in edges)
    outdegree = Counter(e["source"] for e in edges)
    for f in files:
        f["dependents"] = indegree.get(f["path"], 0)
        f["dependencies"] = outdegree.get(f["path"], 0)

    cycles = find_cycles(edges)
    for cyc in cycles:
        risks.append(_risk("circular_dependency", "medium", cyc[0], 1,
                           "Circular dependency: " + " → ".join(cyc[:6])))

    languages = Counter(f["language"] for f in files)
    layers = Counter(f["layer"] for f in files)
    modules = {}
    for f in files:
        top = f["path"].split("/")[0] if "/" in f["path"] else "(root)"
        mod = modules.setdefault(top, {"name": top, "files": 0, "lines": 0,
                                       "layers": Counter()})
        mod["files"] += 1
        mod["lines"] += f["lines"]
        mod["layers"][f["layer"]] += 1
    module_edges = Counter()
    for e in edges:
        a = e["source"].split("/")[0] if "/" in e["source"] else "(root)"
        b = e["target"].split("/")[0] if "/" in e["target"] else "(root)"
        if a != b:
            module_edges[(a, b)] += 1

    entry_names = {"main.py", "app.py", "manage.py", "__main__.py",
                   "index.js", "index.ts", "server.js", "main.dart",
                   "main.go", "main.rs", "index.html"}
    entry_points = [f["path"] for f in files
                    if Path(f["path"]).name in entry_names]
    key_files = sorted(files, key=lambda f: -f["dependents"])[:8]
    reading_order, seen_ro = [], set()
    for path in entry_points + [f["path"] for f in key_files] + \
            [r["file"] for r in routes[:5]] + [m["file"] for m in models[:5]]:
        if path not in seen_ro:
            seen_ro.add(path)
            reading_order.append(path)

    severity = Counter(r["severity"] for r in risks if r["kind"] != "todo")
    return {
        "repo": repo_name,
        "summary": {
            "files": len(files),
            "lines": sum(f["lines"] for f in files),
            "languages": dict(languages.most_common()),
            "layers": dict(layers.most_common()),
            "api_routes": len(routes),
            "db_models": len(models),
            "dependency_edges": len(edges),
            "circular_groups": len(cycles),
            "risks_by_severity": dict(severity),
            "external_packages": [name for name, _ in external.most_common(20)],
        },
        "architecture": {
            "modules": [{**m, "layers": dict(m["layers"])}
                        for m in sorted(modules.values(),
                                        key=lambda m: -m["lines"])],
            "module_edges": [{"source": a, "target": b, "count": c}
                             for (a, b), c in module_edges.most_common()],
        },
        "files": sorted(files, key=lambda f: -f["lines"]),
        "dependencies": {"edges": edges, "cycles": cycles},
        "api_routes": sorted(routes, key=lambda r: r["path"]),
        "db_schema": models,
        "risks": risks,
        "onboarding": {
            "entry_points": entry_points,
            "reading_order": reading_order[:12],
            "key_files": [{"path": f["path"], "dependents": f["dependents"],
                           "lines": f["lines"]} for f in key_files
                          if f["dependents"] > 0],
            "hotspots": [{"path": f["path"], "lines": f["lines"]}
                         for f in sorted(files, key=lambda f: -f["lines"])[:8]],
        },
        "_texts": texts,  # internal: RAG index source, stripped before API out
    }
