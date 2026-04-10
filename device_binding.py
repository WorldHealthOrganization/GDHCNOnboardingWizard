"""
Windows-only device-bound wrapper for small internal secrets (DPAPI).

The release target for this application is Windows only. If DPAPI is unavailable
or protection fails, callers must keep secrets process-local instead of writing a
recoverable fallback to disk.
"""

from __future__ import annotations

import os
import ctypes
from ctypes import wintypes

MAGIC = b"WBDP2"
LEGACY_MAGIC = b"WBDP1"


class DeviceBindingError(RuntimeError):
    """Raised when secure device binding cannot be used safely."""


class DeviceBindingUnavailable(DeviceBindingError):
    """Raised when the OS/runtime cannot provide DPAPI protection."""


class DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


def _bytes_to_blob(data: bytes) -> DataBlob:
    buf = (ctypes.c_byte * len(data)).from_buffer_copy(data)
    return DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))


def _blob_to_bytes(blob: DataBlob) -> bytes:
    if not blob.pbData:
        return b""

    data = ctypes.string_at(blob.pbData, blob.cbData)
    try:
        ctypes.windll.kernel32.LocalFree(blob.pbData)
    except OSError:
        pass
    return data


def _ensure_windows_dpapi() -> None:
    if os.name != "nt" or not hasattr(ctypes, "windll"):
        raise DeviceBindingUnavailable("Windows DPAPI is required for persisted app secrets")


def _dpapi_protect(data: bytes) -> bytes:
    if not data:
        return b""

    _ensure_windows_dpapi()
    crypt32 = ctypes.windll.crypt32

    in_blob = _bytes_to_blob(data)
    out_blob = DataBlob()

    res = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    if not res:
        raise OSError("CryptProtectData failed")

    return _blob_to_bytes(out_blob)


def _dpapi_unprotect(data: bytes) -> bytes:
    if not data:
        return b""

    _ensure_windows_dpapi()
    crypt32 = ctypes.windll.crypt32
    in_blob = _bytes_to_blob(data)
    out_blob = DataBlob()

    res = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    if not res:
        raise OSError("CryptUnprotectData failed")

    return _blob_to_bytes(out_blob)


def protect_bytes(data: bytes) -> bytes:
    if data is None:
        data = b""
    if data.startswith(MAGIC):
        return data
    if data.startswith(LEGACY_MAGIC):
        raise DeviceBindingError("Legacy insecure device-bound payload cannot be re-used")

    protected = _dpapi_protect(data)
    return MAGIC + protected


def unprotect_bytes(stored: bytes) -> bytes:
    if stored is None:
        return b""

    if stored.startswith(LEGACY_MAGIC):
        raise DeviceBindingError("Legacy insecure device-bound payload is not accepted")

    if not stored.startswith(MAGIC):
        raise DeviceBindingError("Unrecognized device-bound payload format")

    payload = stored[len(MAGIC):]
    return _dpapi_unprotect(payload)
