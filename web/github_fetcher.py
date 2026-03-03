"""Clone a GitHub repo to a temp directory, validate URL."""
from __future__ import annotations

import re
import shutil
import tempfile
from pathlib import Path

import git  # gitpython

GITHUB_URL_RE = re.compile(
    r"^https?://github\.com/[\w.\-]+/[\w.\-]+(\.git)?(/.*)?$"
)


class FetchError(Exception):
    pass


def validate_github_url(url: str) -> str:
    """Raise FetchError if not a valid GitHub URL. Returns normalized URL."""
    url = url.strip().rstrip("/")
    if not GITHUB_URL_RE.match(url):
        raise FetchError(f"Not a valid GitHub URL: {url}")
    # Strip .git suffix and path/query fragments, keep just repo root
    url = url.split("#")[0].split("?")[0]
    url = re.sub(r"\.git$", "", url)
    return url


def clone_repo(url: str) -> Path:
    """Clone repo to a temp dir. Caller must delete it."""
    tmp = tempfile.mkdtemp(prefix="crypto_scan_")
    try:
        git.Repo.clone_from(url, tmp, depth=1)
    except Exception as e:
        shutil.rmtree(tmp, ignore_errors=True)
        raise FetchError(f"Failed to clone {url}: {e}")
    return Path(tmp)


def cleanup(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)
