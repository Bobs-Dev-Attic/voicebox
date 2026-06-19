"""Unit tests for upload / ZIP decompression-bomb guards (AUDIT S6)."""

import io
import zipfile

import pytest

from backend.utils import limits
from backend.utils.limits import MaliciousArchiveError, UploadTooLargeError, stream_upload_to, validate_zip


def _zip(members: dict[str, bytes]) -> zipfile.ZipFile:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    buf.seek(0)
    return zipfile.ZipFile(buf, "r")


def test_validate_zip_accepts_normal_archive():
    zf = _zip({"manifest.json": b'{"version": "1.0"}', "samples/a.wav": b"RIFF" + b"\x00" * 2048})
    validate_zip(zf)  # should not raise


def test_validate_zip_rejects_too_many_members(monkeypatch):
    monkeypatch.setattr(limits, "MAX_ZIP_MEMBERS", 3)
    zf = _zip({f"f{i}.txt": b"x" for i in range(10)})
    with pytest.raises(MaliciousArchiveError):
        validate_zip(zf)


def test_validate_zip_rejects_oversized_member(monkeypatch):
    monkeypatch.setattr(limits, "MAX_ZIP_MEMBER_BYTES", 1024)
    zf = _zip({"big.bin": b"\x00" * 4096})
    with pytest.raises(MaliciousArchiveError):
        validate_zip(zf)


def test_validate_zip_rejects_bomb_ratio(monkeypatch):
    # Highly compressible payload above the ratio floor -> looks like a bomb.
    monkeypatch.setattr(limits, "MAX_ZIP_COMPRESSION_RATIO", 50.0)
    zf = _zip({"bomb.bin": b"\x00" * (5 * 1024 * 1024)})
    with pytest.raises(MaliciousArchiveError):
        validate_zip(zf)


class _FakeUpload:
    """Minimal async-read stand-in for Starlette's UploadFile."""

    def __init__(self, data: bytes, chunk: int):
        self._data = data
        self._chunk = chunk
        self._pos = 0

    async def read(self, n: int = -1) -> bytes:
        size = self._chunk if n is None or n < 0 else n
        out = self._data[self._pos : self._pos + size]
        self._pos += len(out)
        return out


async def test_stream_upload_caps_size():
    up = _FakeUpload(b"a" * 5000, chunk=1000)
    sink = io.BytesIO()
    with pytest.raises(UploadTooLargeError):
        await stream_upload_to(up, sink, max_bytes=2000, chunk_size=1000)


async def test_stream_upload_ok_under_limit():
    up = _FakeUpload(b"a" * 1500, chunk=1000)
    sink = io.BytesIO()
    written = await stream_upload_to(up, sink, max_bytes=4000, chunk_size=1000)
    assert written == 1500
    assert sink.getvalue() == b"a" * 1500
