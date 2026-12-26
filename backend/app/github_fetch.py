"""Fetch a GitHub repository safely.

Downloads the zipball (no `git clone`, no hooks, nothing executed) and
extracts it with zip-slip protection and hard size limits.
"""
from __future__ import annotations

import io
import os
import re
import shutil
import tempfile
import urllib.request
import zipfile
from pathlib import Path

MAX_ZIP_BYTES = 60 * 1024 * 1024        # 60 MB download cap
MAX_EXTRACTED_BYTES = 250 * 1024 * 1024  # zip-bomb guard
URL_RE = re.compile(
    r"^https?://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?"
    r"(?:/tree/([\w./-]+))?/?$")


class FetchError(Exception):
    pass


def parse_github_url(url: str):
    m = URL_RE.match(url.strip())
    if not m:
        raise FetchError(
            "Only public GitHub URLs are supported, e.g. "
            "https://github.com/owner/repo")
    owner, repo, branch = m.group(1), m.group(2), m.group(3)
    return owner, repo, branch


def fetch_repo(url: str) -> tuple[Path, str]:
    """Returns (extracted_root, 'owner/repo'). Caller must clean up."""
    owner, repo, branch = parse_github_url(url)
    api = f"https://api.github.com/repos/{owner}/{repo}/zipball"
    if branch:
        api += f"/{branch}"
    headers = {"User-Agent": "RepoAutopsy/1.0",
               "Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")  # optional: raises rate limits
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(api, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = resp.read(MAX_ZIP_BYTES + 1)
    except Exception as e:  # noqa: BLE001 - surface a clean message
        raise FetchError(f"Could not download repository: {e}") from e
    if len(data) > MAX_ZIP_BYTES:
        raise FetchError("Repository is larger than the 60 MB analysis limit.")

    tmp = Path(tempfile.mkdtemp(prefix="repo-autopsy-"))
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            total = sum(i.file_size for i in zf.infolist())
            if total > MAX_EXTRACTED_BYTES:
                raise FetchError("Repository extracts to more than 250 MB.")
            for info in zf.infolist():
                dest = (tmp / info.filename).resolve()
                if not str(dest).startswith(str(tmp.resolve())):
                    raise FetchError("Unsafe path inside repository archive.")
                if info.is_dir():
                    dest.mkdir(parents=True, exist_ok=True)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(zf.read(info))
    except zipfile.BadZipFile as e:
        shutil.rmtree(tmp, ignore_errors=True)
        raise FetchError("GitHub returned an invalid archive.") from e

    roots = [p for p in tmp.iterdir() if p.is_dir()]
    root = roots[0] if len(roots) == 1 else tmp
    return root, f"{owner}/{repo}"
