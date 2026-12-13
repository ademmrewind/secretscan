"""Shared helpers.

Test secrets are assembled at runtime from harmless pieces, so this repository
never contains a string that looks like a real credential. That keeps it
clean for secretscan itself and for GitHub push protection.
"""

from __future__ import annotations

import random
import string

import pytest

_rng = random.Random(1337)


def rand(n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(_rng.choice(alphabet) for _ in range(n))


def join(*parts: str) -> str:
    return "".join(parts)


@pytest.fixture
def make_tree(tmp_path):
    def build(files: dict):
        for name, content in files.items():
            target = tmp_path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                target.write_bytes(content)
            else:
                target.write_text(content, encoding="utf-8")
        return tmp_path

    return build
