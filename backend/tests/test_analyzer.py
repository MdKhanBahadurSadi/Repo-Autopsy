"""Run from backend/:  python -m unittest discover tests -v
No third-party packages needed — the analyzer is pure standard library.
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.analyzer import analyze, compute_impact          # noqa: E402
from app.github_fetch import FetchError, parse_github_url  # noqa: E402
from app.rag import VectorIndex, ask                       # noqa: E402


def build_fixture(root: Path):
    (root / "app").mkdir()
    (root / "app" / "__init__.py").write_text("")
    (root / "app" / "db.py").write_text(
        "from sqlalchemy import Column, Integer, String\n\n\n"
        "class User(Base):\n"
        "    __tablename__ = 'users'\n"
        "    id = Column(Integer)\n"
        "    email = Column(String)\n")
    (root / "app" / "auth.py").write_text(
        "from app.db import User\n\n"
        "API_KEY = 'sk-live-1234567890'\n\n\n"
        "def login(email, password):\n"
        "    return eval(password)\n")
    (root / "app" / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "from app.auth import login\n\n"
        "app = FastAPI()\n\n\n"
        "@app.post('/login')\n"
        "def login_route():\n"
        "    return login('a@b.c', 'x')\n\n\n"
        "@app.get('/users')\n"
        "def list_users():\n"
        "    return []\n")
    (root / "schema.sql").write_text(
        "CREATE TABLE orders (id INT, total DECIMAL, user_id INT);\n")
    (root / "web.js").write_text(
        "const express = require('express');\n"
        "app.get('/health', (req, res) => res.send('ok'));\n"
        "el.innerHTML = userInput;\n")


class AnalyzerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        build_fixture(Path(cls.tmp.name))
        cls.result = analyze(Path(cls.tmp.name), "fixture")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_routes_detected(self):
        paths = {(tuple(r["methods"]), r["path"])
                 for r in self.result["api_routes"]}
        self.assertIn((("POST",), "/login"), paths)
        self.assertIn((("GET",), "/users"), paths)
        self.assertIn((("GET",), "/health"), paths)

    def test_schema_detected(self):
        tables = {m["table"] for m in self.result["db_schema"]}
        self.assertIn("users", tables)
        self.assertIn("orders", tables)

    def test_risks_detected(self):
        kinds = {r["kind"] for r in self.result["risks"]}
        self.assertIn("hardcoded_secret", kinds)
        self.assertIn("code_execution", kinds)
        self.assertIn("xss_sink", kinds)

    def test_dependency_edges_and_impact(self):
        edges = self.result["dependencies"]["edges"]
        pairs = {(e["source"], e["target"]) for e in edges}
        self.assertIn(("app/main.py", "app/auth.py"), pairs)
        self.assertIn(("app/auth.py", "app/db.py"), pairs)
        impact = compute_impact(edges, "app/db.py")
        self.assertEqual(impact["blast_radius"], 2)  # auth + main
        self.assertIn("app/main.py", impact["all_affected"])

    def test_rag_ask(self):
        index = VectorIndex(self.result["_texts"])
        answer = ask(index, "where is the login function?")
        self.assertTrue(answer["sources"])
        self.assertEqual(answer["sources"][0]["file"], "app/auth.py")


class GithubUrlTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(
            parse_github_url("https://github.com/owner/repo"),
            ("owner", "repo", None))
        self.assertEqual(
            parse_github_url("https://github.com/owner/repo.git"),
            ("owner", "repo", None))

    def test_reject_non_github(self):
        with self.assertRaises(FetchError):
            parse_github_url("https://example.com/owner/repo")


if __name__ == "__main__":
    unittest.main()
