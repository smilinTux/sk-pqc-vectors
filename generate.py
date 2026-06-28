#!/usr/bin/env python3
"""Regenerate the sk-pqc golden interop vectors from the INSTALLED ``sk_pqc``.

This script is the *producer* side of the contract. It imports the reference
Python implementation (``sk_pqc``) and emits language-neutral JSON KAT files
under ``vectors/``. The companion ``verify.py`` is the *consumer* side: it
re-derives from ``sk_pqc`` and asserts every frozen value still matches.

Honesty about determinism (read this before you "fix" a vector):

* ``derive_dm_message_key(epoch_secret, epoch, index)`` is a pure HKDF-SHA256
  derivation — fully deterministic. Its vectors are true KATs: every impl
  (py/dart/rs) MUST reproduce the exact 32-byte key from the same inputs.

* The hybrid KEM keygen and ``hybrid_encap`` are RANDOMIZED. ML-KEM-768 keygen
  and encapsulation draw fresh entropy from liboqs's internal RNG, and the
  X25519 leg generates a fresh ephemeral key per encap. The installed sk_pqc
  API exposes no seed parameter, so keygen/encap output cannot be frozen
  byte-for-byte. What IS deterministic — and what actually defines cross-impl
  interop — is **decapsulation**: given a fixed (private_key, ciphertext), every
  impl MUST derive the identical 32-byte shared secret. The KEM vectors
  therefore pin captured (public_key, private_key, ciphertext, shared_secret)
  tuples and the contract is: ``decap(ciphertext, private_key) == shared_secret``.
  The X25519 leg's public key is additionally seed-deterministic, so we also
  pin and check ``x25519_pub == X25519(seed)``.

FIPS references: ML-KEM-768 is FIPS 203; ML-DSA (used elsewhere in sk_pqc) is
FIPS 204. This KEM is hybrid: the derived secret is secure if EITHER the X25519
leg OR the ML-KEM-768 leg holds. It is NOT "quantum-proof" — it is quantum-
RESISTANT under the either-leg combiner.
"""
from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import sk_pqc
from sk_pqc import pqkem

VECTORS_DIR = Path(__file__).resolve().parent / "vectors"
SUITE_ID = pqkem.SUITE_ID
HKDF_INFO = pqkem.HKDF_INFO
X25519_PUB_LEN = pqkem.X25519_PUB_LEN
X25519_SEED_LEN = pqkem.X25519_SEED_LEN


def _hex(b: bytes) -> str:
    return b.hex()


def gen_kem_vectors(n: int = 5) -> dict:
    """Generate ``n`` hybrid KEM decap KATs from the live sk_pqc."""
    if not pqkem.is_available():
        raise SystemExit(
            "liboqs/oqs backend unavailable — cannot generate KEM vectors. "
            "Install liboqs-python and a liboqs shared library."
        )
    cases = []
    for i in range(n):
        kp = pqkem.hybrid_keypair()
        ciphertext, shared_secret = pqkem.hybrid_encap(kp.public_key)
        # Self-check: the producer must itself satisfy the contract.
        assert pqkem.hybrid_decap(ciphertext, kp.private_key) == shared_secret
        cases.append(
            {
                "name": f"kem-{i}",
                "public_key": _hex(kp.public_key),
                "private_key": _hex(kp.private_key),
                "ciphertext": _hex(ciphertext),
                "shared_secret": _hex(shared_secret),
            }
        )
    return {
        "schema": "sk-pqc/kem-decap/v1",
        "suite_id": SUITE_ID,
        "fips": "ML-KEM-768 = FIPS 203 (hybrid: secure if EITHER X25519 or ML-KEM-768 holds)",
        "hkdf_info": _hex(HKDF_INFO),
        "lengths": {
            "public_key": pqkem.PUBLIC_KEY_LEN,
            "private_key": pqkem.PRIVATE_KEY_LEN,
            "ciphertext": pqkem.CIPHERTEXT_LEN,
            "shared_secret": pqkem.SHARED_SECRET_LEN,
            "x25519_pub": X25519_PUB_LEN,
            "x25519_seed": X25519_SEED_LEN,
        },
        "contract": [
            "hybrid_decap(ciphertext, private_key) == shared_secret",
            "X25519(private_key[:32]).public == public_key[:32]",
        ],
        "note": (
            "keygen and encap are RANDOMIZED (liboqs internal RNG, no seed in the "
            "public API); these vectors pin the deterministic DECAP relation, which "
            "is the actual cross-impl interop contract."
        ),
        "sk_pqc_version": sk_pqc.__version__,
        "cases": cases,
    }


def gen_dm_ratchet_vectors() -> dict:
    """Generate deterministic derive_dm_message_key KATs."""
    # Fixed, reproducible inputs (NOT secrets — test fixtures only).
    epoch_secrets = [
        bytes(range(32)),  # 00..1f
        bytes([0xAB] * 32),
        bytes.fromhex(
            "00112233445566778899aabbccddeeff"
            "ffeeddccbbaa99887766554433221100"
        ),
    ]
    cases = []
    for s_idx, secret in enumerate(epoch_secrets):
        for epoch in (0, 1, 7, 1000):
            for index in (0, 1, 5, 255, 65536):
                key = sk_pqc.derive_dm_message_key(secret, epoch, index)
                cases.append(
                    {
                        "name": f"s{s_idx}-e{epoch}-i{index}",
                        "epoch_secret": _hex(secret),
                        "epoch": epoch,
                        "index": index,
                        "message_key": _hex(key),
                    }
                )
    return {
        "schema": "sk-pqc/dm-ratchet-message-key/v1",
        "function": "derive_dm_message_key(epoch_secret, epoch, index) -> 32-byte AES-256 key",
        "construction": "HKDF-SHA256, salt folds epoch, info folds index; fully deterministic",
        "contract": [
            "derive_dm_message_key(epoch_secret, epoch, index) == message_key",
        ],
        "lengths": {"epoch_secret": 32, "message_key": 32},
        "sk_pqc_version": sk_pqc.__version__,
        "cases": cases,
    }


def main() -> None:
    VECTORS_DIR.mkdir(parents=True, exist_ok=True)
    kem = gen_kem_vectors()
    dm = gen_dm_ratchet_vectors()
    (VECTORS_DIR / "hybrid_kem_x25519_mlkem768.json").write_text(
        json.dumps(kem, indent=2) + "\n"
    )
    (VECTORS_DIR / "dm_ratchet_message_keys.json").write_text(
        json.dumps(dm, indent=2) + "\n"
    )
    print(f"wrote {len(kem['cases'])} KEM decap vectors")
    print(f"wrote {len(dm['cases'])} DM-ratchet message-key vectors")


if __name__ == "__main__":
    main()
