from __future__ import annotations

import shutil
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator
from uuid import uuid4

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def temp_repo() -> Iterator[str]:
    temp_root = PROJECT_ROOT / ".tmp-tests"
    temp_root.mkdir(exist_ok=True)
    repo = temp_root / f"repo-{uuid4().hex}"
    repo.mkdir()
    try:
        yield str(repo)
    finally:
        shutil.rmtree(repo, ignore_errors=True)
