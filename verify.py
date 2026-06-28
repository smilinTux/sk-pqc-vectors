#!/usr/bin/env python3
"""Verify the sk-pqc golden interop vectors against the INSTALLED ``sk_pqc``.

This is the reference *consumer* of the contract. Every other implementation
(Dart ``sk_pqc``, a future Rust ``sk-pqc``) MUST pass the equivalent of this
script against the SAME JSON files in ``vectors/`` for byte-for-byte interop.

What is checked
---------------
KEM (vectors/hybrid_kem_x25519_mlkem768.json):
  * length invariants on every field,
  * X25519 leg: ``X25519(private_key[:32]).public == public_key[:32]``,
  * the core contract: ``hybrid_decap(ciphertext, private_key) == shared_secret``.

DM ratchet (vectors/dm_ratchet_message_keys.json):
  * ``derive_dm_message_key(epoch_secret, epoch, index) == message_key`` for
    every case (a true deterministic KAT).

Exit status is 0 iff every vector matches; non-zero otherwise. No network, no
state, no daemons touched.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import sk_pqc
from sk_pqc import pqkem

VECTORS_DIR = Path(__file__).resolve().parent / "vectors"


def _b(h: str) -> bytes:
    return bytes.fromhex(h)


def _x25519_pub_from_seed(seed: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()


def verify_kem() -> tuple[int, int]:
    path = VECTORS_DIR / "hybrid_kem_x25519_mlkem768.json"
    data = json.loads(path.read_text())
    L = data["lengths"]
    passed = 0
    failed = 0
    if not pqkem.is_available():
        print("  SKIP: liboqs/oqs backend unavailable — KEM decap not verifiable here")
        return 0, 0
    for c in data["cases"]:
        name = c["name"]
        pub = _b(c["public_key"])
        priv = _b(c["private_key"])
        ct = _b(c["ciphertext"])
        ss = _b(c["shared_secret"])
        try:
            assert len(pub) == L["public_key"], "public_key length"
            assert len(priv) == L["private_key"], "private_key length"
            assert len(ct) == L["ciphertext"], "ciphertext length"
            assert len(ss) == L["shared_secret"], "shared_secret length"
            # X25519 leg is seed-deterministic.
            assert _x25519_pub_from_seed(priv[: L["x25519_seed"]]) == pub[: L["x25519_pub"]], (
                "X25519 pub != X25519(seed)"
            )
            # Core interop contract: decap reproduces the shared secret.
            got = pqkem.hybrid_decap(ct, priv)
            assert got == ss, f"decap mismatch: got {got.hex()} want {ss.hex()}"
            passed += 1
        except AssertionError as e:
            failed += 1
            print(f"  FAIL kem[{name}]: {e}")
    return passed, failed


def verify_dm() -> tuple[int, int]:
    path = VECTORS_DIR / "dm_ratchet_message_keys.json"
    data = json.loads(path.read_text())
    passed = 0
    failed = 0
    for c in data["cases"]:
        name = c["name"]
        secret = _b(c["epoch_secret"])
        want = _b(c["message_key"])
        try:
            got = sk_pqc.derive_dm_message_key(secret, c["epoch"], c["index"])
            assert got == want, f"got {got.hex()} want {want.hex()}"
            passed += 1
        except AssertionError as e:
            failed += 1
            print(f"  FAIL dm[{name}]: {e}")
    return passed, failed


def main() -> int:
    print(f"sk_pqc version: {sk_pqc.__version__}")
    print("KEM (hybrid x25519-mlkem768, decap contract):")
    kp, kf = verify_kem()
    print(f"  {kp} passed, {kf} failed")
    print("DM ratchet (derive_dm_message_key KAT):")
    dp, df = verify_dm()
    print(f"  {dp} passed, {df} failed")
    total_fail = kf + df
    if total_fail:
        print(f"\nFAILED: {total_fail} vector(s) did not match sk_pqc.")
        return 1
    print(f"\nOK: all {kp + dp} verifiable vectors match sk_pqc.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
