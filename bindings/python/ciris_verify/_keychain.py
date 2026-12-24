"""Is Verify waiting for the macOS keychain? (CIRISVerify#411)

Exposes :func:`keychain_wait`, a thin wrapper over the FFI symbol
``ciris_verify_keychain_wait``.
"""

from __future__ import annotations

import ctypes
import json as _json

from ._accord_invocation import _load_lib

__all__ = ["keychain_wait"]


def keychain_wait() -> dict:
    """The keychain call of this process that has waited longest.

    macOS may ask the person at the computer for permission to use a key, and
    the Verify call that needs the key returns only after the answer. Ask this
    from another thread while such a call runs, the constructor of
    ``CIRISVerify`` included. It asks the keychain nothing and never waits.

    Returns ``{"waiting", "key", "waiting_ms"}``. An ordinary keychain call is
    over in milliseconds, so tell the person that macOS is waiting for them
    once ``waiting_ms`` passes a second or two. On platforms without a keychain
    it is always ``{"waiting": False, "key": None, "waiting_ms": 0}``.
    """
    lib = _load_lib()
    fn = lib.ciris_verify_keychain_wait
    fn.argtypes = [
        ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),  # result_out
        ctypes.POINTER(ctypes.c_size_t),  # result_len_out
    ]
    fn.restype = ctypes.c_int
    lib.ciris_verify_free.argtypes = [ctypes.c_void_p]
    lib.ciris_verify_free.restype = None
    out_ptr = ctypes.POINTER(ctypes.c_ubyte)()
    out_len = ctypes.c_size_t(0)
    rc = fn(ctypes.byref(out_ptr), ctypes.byref(out_len))
    if rc != 0:
        raise RuntimeError(f"ciris_verify_keychain_wait failed (FFI code {rc})")
    try:
        raw = ctypes.string_at(out_ptr, out_len.value)
    finally:
        lib.ciris_verify_free(ctypes.cast(out_ptr, ctypes.c_void_p))
    return _json.loads(raw)
