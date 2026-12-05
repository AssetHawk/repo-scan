import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock


class TempRepoTest(unittest.TestCase):
    """Creates a temp directory and makes any real network access fail loudly."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        for target in ("urllib.request.build_opener", "urllib.request.urlopen"):
            patcher = mock.patch(target, side_effect=AssertionError("network access attempted"))
            patcher.start()
            self.addCleanup(patcher.stop)

    def write(self, rel: str, text: str | bytes) -> Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, bytes):
            p.write_bytes(text)
        else:
            p.write_text(text, encoding="utf-8")
        return p
