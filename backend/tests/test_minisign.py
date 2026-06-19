"""Unit tests for the minisign verifier used to authenticate CUDA archives."""

import base64
import hashlib
from pathlib import Path

import pytest

cryptography = pytest.importorskip("cryptography")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from backend.utils.minisign import SignatureError, verify_file  # noqa: E402

KEY_ID = b"\x01\x02\x03\x04\x05\x06\x07\x08"


def _pubkey_b64(priv: Ed25519PrivateKey) -> str:
    from cryptography.hazmat.primitives import serialization

    pub = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(b"Ed" + KEY_ID + pub).decode()


def _minisig(priv: Ed25519PrivateKey, message: bytes, alg: bytes) -> str:
    sig = priv.sign(message)
    body = base64.b64encode(alg + KEY_ID + sig).decode()
    return f"untrusted comment: signature\n{body}\n"


def test_verify_prehashed_ok(tmp_path: Path):
    priv = Ed25519PrivateKey.generate()
    data = b"voicebox cuda archive" * 1000
    f = tmp_path / "archive.tar.gz"
    f.write_bytes(data)

    digest = hashlib.blake2b(data, digest_size=64).digest()
    sig_text = _minisig(priv, digest, b"ED")

    verify_file(f, sig_text, _pubkey_b64(priv))  # should not raise


def test_verify_legacy_ok(tmp_path: Path):
    priv = Ed25519PrivateKey.generate()
    data = b"small file"
    f = tmp_path / "archive.tar.gz"
    f.write_bytes(data)

    sig_text = _minisig(priv, data, b"Ed")
    verify_file(f, sig_text, _pubkey_b64(priv))


def test_tampered_file_fails(tmp_path: Path):
    priv = Ed25519PrivateKey.generate()
    data = b"original" * 100
    f = tmp_path / "archive.tar.gz"
    f.write_bytes(data)
    digest = hashlib.blake2b(data, digest_size=64).digest()
    sig_text = _minisig(priv, digest, b"ED")

    f.write_bytes(b"tampered" * 100)  # swap contents after signing
    with pytest.raises(SignatureError):
        verify_file(f, sig_text, _pubkey_b64(priv))


def test_wrong_key_rejected(tmp_path: Path):
    signer = Ed25519PrivateKey.generate()
    attacker = Ed25519PrivateKey.generate()
    data = b"payload"
    f = tmp_path / "archive.tar.gz"
    f.write_bytes(data)
    sig_text = _minisig(signer, data, b"Ed")

    with pytest.raises(SignatureError):
        verify_file(f, sig_text, _pubkey_b64(attacker))


def test_malformed_signature(tmp_path: Path):
    priv = Ed25519PrivateKey.generate()
    f = tmp_path / "archive.tar.gz"
    f.write_bytes(b"x")
    with pytest.raises(SignatureError):
        verify_file(f, "untrusted comment: x\nnot-base64-!!!\n", _pubkey_b64(priv))
