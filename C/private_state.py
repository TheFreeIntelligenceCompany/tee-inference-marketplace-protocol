"""Encrypt local spill records with a per-session key and typed authenticated context."""
from recovery import crypt


def spill(key, request, kind, position, value):
    return crypt("seal", key, value, label(request, kind, position))


def restore(key, request, kind, position, ciphertext):
    return crypt("open", key, ciphertext, label(request, kind, position))


def label(request, kind, position):
    if len(request) != 32 or kind not in ("prompt", "kv") or position < 0:
        raise ValueError("unknown session, record type or position")
    return b'spill-v1/' + request + kind.encode('ascii') + position.to_bytes(8,'big')
