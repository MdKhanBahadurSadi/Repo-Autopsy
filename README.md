# 🔬 Repo Autopsy — AI Codebase Investigator

Paste a GitHub repository URL. Repo Autopsy dissects the whole codebase and
shows you how it actually works — before you read a single file.

## What it does

- **Architecture map** — modules, layers (frontend / API / services / data /
  tests), languages, and how modules depend on each other
- **Dependency graph** — file-to-file imports, visualized; click any file to
  see its **blast radius**: everything affected if you change it
- **API route detection** — FastAPI / Flask / Express-style routes with
  handlers and locations
- **Database schema** — SQL DDL, Prisma models, SQLAlchemy & Django models
- **Bug & security scan** — hardcoded secrets, `eval`, unsafe
  deserialization, SQL injection patterns, XSS sinks, `shell=True`,
  TLS verification off, bare `except:`, mutable default args, circular
  dependencies, TODOs
- **New-developer onboarding** — entry points, a suggested reading order,
  and the key files everyone depends on
- **Ask the codebase (RAG)** — ask questions in plain English; answers cite
  `file:line` excerpts. Works offline with extractive retrieval, upgrades to
  written Gemini answers when `GEMINI_API_KEY` is set

## Run it

```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000 — paste a public GitHub URL, or click
**“Demo: analyze itself”** to watch Repo Autopsy dissect its own code.

Optional environment variables (see `.env.example`):

- `GEMINI_API_KEY` — written AI answers in Ask-the-Codebase
- `GITHUB_TOKEN` — higher GitHub API rate limits

Or with Docker:

```bash
docker compose up --build
```

## How it works

```
GitHub URL ──► zipball download (no clone, no hooks, nothing executed)
           ──► safe extraction (zip-slip + size limits)
           ──► static analysis
                 ├─ Python: real AST parsing (ast module)
                 ├─ JS/TS: import/route/risk patterns
                 ├─ SQL / Prisma / ORM schema extraction
                 └─ dependency graph + Tarjan cycle detection
           ──► TF-IDF vector index over code chunks (RAG)
           ──► background job → JSON report → web UI
```

**Safety model:** analyzed code is *never executed*. It is read as text,
parsed statically, and deleted after analysis. That is the sandbox boundary
that makes pointing this at untrusted repositories acceptable.

## API

| Endpoint | Description |
|---|---|
| `POST /api/analyze` `{repo_url}` | Start analysis (background job) |
| `POST /api/analyze/demo` | Analyze Repo Autopsy itself |
| `GET /api/jobs/{id}` | Job status + full report |
| `GET /api/jobs/{id}/impact?file=…` | Blast radius of changing a file |
| `POST /api/jobs/{id}/ask` `{question}` | RAG answer with citations |

## Tests

```bash
cd backend
python -m unittest discover tests -v
```

The analyzer is pure standard library, so tests need no installs.

## Engineering notes & roadmap

Current MVP deliberately keeps the hard parts real and the infra light:
in-memory job store + thread workers, TF-IDF instead of an embedding model.
The production path, in order:

1. **Workers** — Redis + Celery/RQ replacing threads (same job interface)
2. **Vector DB** — ChromaDB / pgvector + embeddings replacing TF-IDF
   (`VectorIndex` is the swap point)
3. **More languages** — tree-sitter grammars for Go, Java, Dart, Rust
   (today: deep Python AST, solid JS/TS, schema for SQL/Prisma/ORMs)
4. **Private repos** — GitHub OAuth instead of public zipballs
5. **PR impact bot** — comment the blast radius on every pull request
6. **History** — store reports per commit, diff architecture over time

## Project structure

```
repo-autopsy/
├── backend/
│   ├── app/
│   │   ├── main.py          # FastAPI API + background jobs
│   │   ├── analyzer.py      # AST parsing, graph, routes, schema, risks
│   │   ├── github_fetch.py  # safe zipball download + extraction
│   │   └── rag.py           # chunking, TF-IDF vector index, Q&A
│   └── tests/
└── frontend/
    └── index.html           # single-file web UI (graph, tabs, ask)
```
