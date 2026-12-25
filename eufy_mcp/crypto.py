"""Authenticated AES-256-GCM encryption at rest for Eufy Safe Vault media blobs and local secrets."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

from .config import ensure_private_dir, get_default_config_dir, tighten_file_permissions

BLOB_MAGIC = b"REUV1"
_DPAPI_ENTROPY = b"roshi-eufy-mcp-vault-v1"


class VaultCryptoError(RuntimeError):
    """Raised when encrypting, decrypting, or verifying local Eufy Safe Vault materials fails."""


if sys.platform == "win32":

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", ctypes.c_uint32),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32
    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = ctypes.c_bool
    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = ctypes.c_bool
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p


def _dpapi_protect(plaintext: bytes) -> bytes:
    if sys.platform != "win32":
        raise VaultCryptoError("Windows DPAPI unavailable on this platform")
    in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    ent_buf = ctypes.create_string_buffer(_DPAPI_ENTROPY, len(_DPAPI_ENTROPY))
    in_blob = _DATA_BLOB(len(plaintext), in_buf)
    ent_blob = _DATA_BLOB(len(_DPAPI_ENTROPY), ent_buf)
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "roshi-eufy-mcp",
        ctypes.byref(ent_blob),
        None,
        None,
        0x01,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise VaultCryptoError("Windows DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(ciphertext: bytes) -> bytes:
    if sys.platform != "win32":
        raise VaultCryptoError("Windows DPAPI unavailable on this platform")
    in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    ent_buf = ctypes.create_string_buffer(_DPAPI_ENTROPY, len(_DPAPI_ENTROPY))
    in_blob = _DATA_BLOB(len(ciphertext), in_buf)
    ent_blob = _DATA_BLOB(len(_DPAPI_ENTROPY), ent_buf)
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        0x01,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise VaultCryptoError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def master_key_path(state_dir: Path | None = None) -> Path:
    base = ensure_private_dir(Path(state_dir or get_default_config_dir()))
    return base / "vault_master_key.json"


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(path)
    tighten_file_permissions(path)


def get_or_create_master_key(state_dir: Path | None = None) -> bytes:
    """Return the persistent 32-byte AES-256 master key without ever exposing it."""
    path = master_key_path(state_dir)
    if path.is_file():
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            scheme = str(doc.get("scheme") or "")
            raw = base64.b64decode(str(doc.get("wrapped_b64") or ""))
            if scheme == "dpapi":
                key = _dpapi_unprotect(raw)
            elif scheme == "posix_file":
                key = raw
            else:
                raise VaultCryptoError(f"Unsupported key protection scheme: {scheme!r}")
            if len(key) != 32:
                raise VaultCryptoError("Master key length mismatch")
            expected_fp = str(doc.get("key_sha256_prefix") or "")
            actual_fp = hashlib.sha256(key).hexdigest()[:16]
            if expected_fp and not hmac.compare_digest(expected_fp, actual_fp):
                raise VaultCryptoError("Master key fingerprint mismatch")
            return key
        except VaultCryptoError:
            raise
        except Exception as exc:
            raise VaultCryptoError(f"Failed reading vault master key: {exc}") from exc

    key = secrets.token_bytes(32)
    fp = hashlib.sha256(key).hexdigest()[:16]
    if sys.platform == "win32":
        wrapped = _dpapi_protect(key)
        scheme = "dpapi"
    else:
        wrapped = key
        scheme = "posix_file"
    _atomic_write_json(
        path,
        {
            "version": 1,
            "scheme": scheme,
            "wrapped_b64": base64.b64encode(wrapped).decode("ascii"),
            "key_sha256_prefix": fp,
        },
    )
    return key


def encrypt_bytes(plaintext: bytes, key: bytes, *, aad: bytes = b"") -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if len(key) != 32:
        raise VaultCryptoError("AES-256-GCM requires a 32-byte key")
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return BLOB_MAGIC + nonce + ct


def decrypt_bytes(blob: bytes, key: bytes, *, aad: bytes = b"") -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if len(key) != 32:
        raise VaultCryptoError("AES-256-GCM requires a 32-byte key")
    if not blob.startswith(BLOB_MAGIC) or len(blob) < len(BLOB_MAGIC) + 12 + 16:
        raise VaultCryptoError("Encrypted blob header invalid or corrupted")
    nonce_start = len(BLOB_MAGIC)
    nonce = blob[nonce_start : nonce_start + 12]
    ct = blob[nonce_start + 12 :]
    try:
        return AESGCM(key).decrypt(nonce, ct, aad)
    except Exception as exc:
        raise VaultCryptoError(f"Authenticated decryption failed: {exc}") from exc


def encrypt_json_payload(payload: dict[str, Any], *, state_dir: Path | None = None, aad_label: str) -> str:
    key = get_or_create_master_key(state_dir)
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    blob = encrypt_bytes(raw, key, aad=aad_label.encode("utf-8"))
    return base64.b64encode(blob).decode("ascii")


def decrypt_json_payload(b64_blob: str, *, state_dir: Path | None = None, aad_label: str) -> dict[str, Any]:
    key = get_or_create_master_key(state_dir)
    raw = decrypt_bytes(base64.b64decode(b64_blob), key, aad=aad_label.encode("utf-8"))
    return json.loads(raw.decode("utf-8"))


def get_crypto_status(state_dir: Path | None = None) -> dict[str, Any]:
    path = master_key_path(state_dir)
    if not path.is_file():
        return {"key_initialized": False, "protection_scheme": "dpapi" if sys.platform == "win32" else "posix_file"}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        _ = get_or_create_master_key(state_dir)
        return {
            "key_initialized": True,
            "key_healthy": True,
            "protection_scheme": doc.get("scheme"),
            "key_fingerprint": doc.get("key_sha256_prefix"),
        }
    except Exception as exc:
        return {"key_initialized": True, "key_healthy": False, "error": str(exc)}
