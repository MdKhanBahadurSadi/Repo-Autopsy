"""Ask-the-codebase: retrieval over the analyzed files.

Chunks every file, builds a TF-IDF vector index in memory (the local
stand-in for a vector DB — swap `VectorIndex` for ChromaDB/pgvector in
production), and answers extractively with file:line citations. If
GEMINI_API_KEY is set, the retrieved chunks are handed to Gemini for a
written answer; without a key the system still works fully offline.
"""
from __future__ import annotations

import json
import math
import os
import re
import urllib.request
from collections import Counter

CHUNK_LINES = 60
TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _tokens(text: str):
    out = []
    for raw in TOKEN_RE.findall(text):
        out.append(raw.lower())
        # split snake_case / camelCase so "auth token" finds `authToken`
        for part in re.findall(r"[a-z]+|[A-Z][a-z]*|\d+", raw.replace("_", " ")):
            if len(part) > 2:
                out.append(part.lower())
    return out


class VectorIndex:
    def __init__(self, texts: dict[str, str]):
        self.chunks = []  # {file, start_line, text, tf}
        doc_freq = Counter()
        for path, text in texts.items():
            lines = text.splitlines()
            for i in range(0, max(len(lines), 1), CHUNK_LINES):
                chunk = "\n".join(lines[i:i + CHUNK_LINES])
                if not chunk.strip():
                    continue
                tf = Counter(_tokens(chunk))
                self.chunks.append({"file": path, "start_line": i + 1,
                                    "text": chunk, "tf": tf})
                doc_freq.update(tf.keys())
        n = max(len(self.chunks), 1)
        self.idf = {t: math.log(1 + n / (1 + c)) for t, c in doc_freq.items()}

    def search(self, query: str, k: int = 5):
        q = Counter(_tokens(query))
        scored = []
        for chunk in self.chunks:
            score = sum(q[t] * chunk["tf"].get(t, 0) * self.idf.get(t, 0) ** 2
                        for t in q)
            # Definition boost: "where is login?" should rank `def login`
            # above files that merely call it.
            lowered = chunk["text"].lower()
            for t in q:
                if re.search(rf"\b(def|function|class)\s+{re.escape(t)}\b",
                             lowered):
                    score += 5 * self.idf.get(t, 1) ** 2
            norm = math.sqrt(sum(v * v for v in chunk["tf"].values())) or 1
            if score > 0:
                scored.append((score / norm, chunk))
        scored.sort(key=lambda s: -s[0])
        return [c for _, c in scored[:k]]


def _gemini_answer(question: str, chunks) -> str | None:
    key = os.environ.get("GEMINI_API_KEY")
    if not key:
        return None
    context = "\n\n".join(
        f"[{c['file']}:{c['start_line']}]\n{c['text'][:3000]}" for c in chunks)
    prompt = ("Answer the question about this codebase using ONLY the code "
              "below. Cite files as [path:line]. If the code does not "
              f"answer it, say so.\n\n{context}\n\nQuestion: {question}")
    body = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode()
    req = urllib.request.Request(
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"gemini-2.0-flash:generateContent?key={key}",
        data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read())
        return data["candidates"][0]["content"]["parts"][0]["text"]
    except Exception:  # noqa: BLE001 - fall back to extractive answer
        return None


def ask(index: VectorIndex, question: str) -> dict:
    chunks = index.search(question)
    if not chunks:
        return {"answer": "I could not find anything in this codebase "
                          "related to that question.", "sources": []}
    llm = _gemini_answer(question, chunks)
    if llm:
        answer, mode = llm, "gemini-rag"
    else:
        mode = "extractive-rag"
        files = []
        for c in chunks:
            if c["file"] not in files:
                files.append(c["file"])
        answer = ("The most relevant code lives in: "
                  + ", ".join(f"`{f}`" for f in files)
                  + ". See the cited excerpts below. "
                  "(Set GEMINI_API_KEY for a written AI answer.)")
    return {
        "answer": answer,
        "mode": mode,
        "sources": [{"file": c["file"], "line": c["start_line"],
                     "excerpt": c["text"][:1200]} for c in chunks],
    }
