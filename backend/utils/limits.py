"""Resource limits for untrusted uploads (anti-DoS).

The API accepts file uploads (audio for transcription/captures/import) and ZIP
archives (profile / generation import). Without caps, a single request can
exhaust disk or memory:

  * a multi-GB upload streamed to a temp file fills the disk;
  * a ZIP bomb expands to far more than its on-disk size when read.

These helpers enforce conservative ceilings. Tune via the ``VOICEBOX_MAX_*``
env vars if a legitimate workflow needs more.
"""

from __future__ import annotations

import os
import zipfile

# Max bytes accepted for a single uploaded media file (audio).
MAX_UPLOAD_BYTES = int(os.environ.get("VOICEBOX_MAX_UPLOAD_BYTES", 500 * 1024 * 1024))

# Max *decompressed* bytes across all members of an imported ZIP.
MAX_ZIP_TOTAL_BYTES = int(os.environ.get("VOICEBOX_MAX_ZIP_BYTES", 1024 * 1024 * 1024))

# Max decompressed bytes for any single ZIP member.
MAX_ZIP_MEMBER_BYTES = int(os.environ.get("VOICEBOX_MAX_ZIP_MEMBER_BYTES", 500 * 1024 * 1024))

# Max number of entries in an imported ZIP.
MAX_ZIP_MEMBERS = int(os.environ.get("VOICEBOX_MAX_ZIP_MEMBERS", 2000))

# Reject archives whose declared decompressed/compressed ratio is implausible
# (classic zip-bomb signature) once they're past a small floor.
MAX_ZIP_COMPRESSION_RATIO = float(os.environ.get("VOICEBOX_MAX_ZIP_RATIO", 200.0))


class UploadTooLargeError(Exception):
    """Raised when an upload exceeds its size ceiling."""


class MaliciousArchiveError(Exception):
    """Raised when a ZIP looks like a decompression bomb or is malformed."""


async def stream_upload_to(file, dest, *, max_bytes: int = MAX_UPLOAD_BYTES, chunk_size: int = 1024 * 1024) -> int:
    """Stream a Starlette ``UploadFile`` to an open file, capping total bytes.

    Args:
        file: the ``UploadFile`` (or anything with an async ``read(n)``).
        dest: an open binary file handle to write into.
        max_bytes: hard ceiling; raises ``UploadTooLargeError`` once exceeded.
        chunk_size: read granularity.

    Returns:
        Number of bytes written.

    Raises:
        UploadTooLargeError: if the stream exceeds ``max_bytes``.
    """
    written = 0
    while chunk := await file.read(chunk_size):
        written += len(chunk)
        if written > max_bytes:
            raise UploadTooLargeError(
                f"Upload exceeds the {max_bytes // (1024 * 1024)} MB limit."
            )
        dest.write(chunk)
    return written


def validate_zip(zf: zipfile.ZipFile) -> None:
    """Reject archives that look like decompression bombs.

    Inspects the central directory (``infolist``) without extracting, so we
    fail before reading any member into memory.

    Raises:
        MaliciousArchiveError: on too many members, oversized members, an
            implausible total, or an implausible compression ratio.
    """
    infos = zf.infolist()
    if len(infos) > MAX_ZIP_MEMBERS:
        raise MaliciousArchiveError(
            f"Archive has too many entries ({len(infos)} > {MAX_ZIP_MEMBERS})."
        )

    total_uncompressed = 0
    total_compressed = 0
    for info in infos:
        if info.file_size > MAX_ZIP_MEMBER_BYTES:
            raise MaliciousArchiveError(
                f"Archive member '{info.filename}' is too large "
                f"({info.file_size} bytes)."
            )
        total_uncompressed += info.file_size
        total_compressed += info.compress_size

    if total_uncompressed > MAX_ZIP_TOTAL_BYTES:
        raise MaliciousArchiveError(
            f"Archive expands to too much data ({total_uncompressed} bytes)."
        )

    # Ratio check only kicks in past a small floor so tiny, highly-compressible
    # text files (e.g. manifest.json) don't trip it.
    if total_compressed > 4096 and total_uncompressed / max(total_compressed, 1) > MAX_ZIP_COMPRESSION_RATIO:
        raise MaliciousArchiveError("Archive compression ratio is implausibly high.")
