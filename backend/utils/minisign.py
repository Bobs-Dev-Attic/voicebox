"""Minisign signature verification (Ed25519).

The CUDA sidecar binary is downloaded from GitHub Releases and then *executed*.
A co-located ``.sha256`` only proves transport integrity — an attacker who can
replace the release asset replaces the checksum too. To get *authenticity* we
verify a detached minisign (``.minisig``) signature against a public key that
ships inside the (minisign-signed) app bundle, mirroring the auto-updater's
trust model (AUDIT S5).

This implements the documented minisign format:

    pubkey   = base64( "Ed"        | key_id[8] | ed25519_pub[32] )
    .minisig line 2 = base64( sig_alg[2] | key_id[8] | ed25519_sig[64] )

``sig_alg`` is ``Ed`` (sign the raw file) or ``ED`` (sign BLAKE2b-512 of the
file, "prehashed" mode — what we use so large archives stream).

Only the standard library + ``cryptography`` are required; ``cryptography`` is
already a transitive dependency.
"""

from __future__ import annotations

import base64
import hashlib
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


class SignatureError(Exception):
    """Raised when a signature is malformed or fails verification."""


def _decode_pubkey(pubkey_b64: str) -> tuple[bytes, bytes]:
    """Return (key_id, ed25519_public_key_bytes) from a minisign pubkey line.

    Accepts either the raw base64 key line or a full pubkey file (the
    untrusted-comment line is ignored).
    """
    line = ""
    for candidate in pubkey_b64.strip().splitlines():
        candidate = candidate.strip()
        if candidate and not candidate.lower().startswith("untrusted comment:"):
            line = candidate
            break
    if not line:
        raise SignatureError("Empty minisign public key")
    raw = base64.b64decode(line)
    if len(raw) != 42 or raw[:2] != b"Ed":
        raise SignatureError("Unsupported minisign public key format")
    return raw[2:10], raw[10:42]


def _parse_signature(sig_text: str) -> tuple[bytes, bytes, bytes]:
    """Return (sig_alg, key_id, signature) from a .minisig file's body."""
    lines = [ln.strip() for ln in sig_text.strip().splitlines() if ln.strip()]
    # Line 0 is the untrusted comment; line 1 is the base64 signature.
    body_lines = [ln for ln in lines if not ln.lower().startswith("untrusted comment:")]
    if not body_lines:
        raise SignatureError("Malformed .minisig: no signature line")
    raw = base64.b64decode(body_lines[0])
    if len(raw) != 74:
        raise SignatureError("Malformed .minisig: bad signature length")
    sig_alg, key_id, signature = raw[:2], raw[2:10], raw[10:74]
    if sig_alg not in (b"Ed", b"ED"):
        raise SignatureError(f"Unsupported signature algorithm {sig_alg!r}")
    return sig_alg, key_id, signature


def _blake2b512(path: Path) -> bytes:
    h = hashlib.blake2b(digest_size=64)
    with open(path, "rb") as f:
        while data := f.read(1024 * 1024):
            h.update(data)
    return h.digest()


def verify_file(file_path: Path, signature_text: str, pubkey_b64: str) -> None:
    """Verify ``file_path`` against a minisign ``.minisig`` body and public key.

    Raises:
        SignatureError: if the signature is malformed, the key id doesn't
            match, or verification fails.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key_id_pub, pub_bytes = _decode_pubkey(pubkey_b64)
    sig_alg, key_id_sig, signature = _parse_signature(signature_text)

    if key_id_pub != key_id_sig:
        raise SignatureError("Signature key id does not match the trusted public key")

    if sig_alg == b"ED":
        message = _blake2b512(file_path)
    else:  # legacy "Ed" — sign the raw file contents
        message = file_path.read_bytes()

    try:
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(signature, message)
    except InvalidSignature as e:
        raise SignatureError("Minisign signature verification failed") from e
