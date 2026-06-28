# sk-pqc-vectors — the frozen interop CONTRACT

Golden, language-neutral KAT (known-answer test) vectors that **every**
`sk_pqc` implementation — Python (`sk-pqc-py`), Dart (`sk_pqc`), and a future
Rust `sk-pqc` — MUST satisfy byte-for-byte. This repo is the single source of
truth for cross-implementation interop. If two impls both pass these vectors,
a ciphertext or DM key produced by one will be understood by the other.

## Honest crypto banner

This is **hybrid post-quantum** crypto, not "quantum-proof" and not
"unbreakable". The hybrid KEM is `x25519-mlkem768`:

- **ML-KEM-768** leg — FIPS 203 (lattice KEM).
- **X25519** leg — classical ECDH (RFC 7748), used as ephemeral-static DHKEM.
- **Combiner** — `HKDF-SHA256(X25519_ss || ML-KEM_ss, salt="", info="sk_pqc/x25519-mlkem768/v1", L=32)`.

The derived secret is secure if **EITHER leg holds** ("either-leg" / belt-and-
suspenders). It does not claim security against a future quantum computer that
breaks *both* primitives, and it is not a proof of any kind. Signatures
elsewhere in the suite use ML-DSA (FIPS 204); they are not part of these
vectors. We never say "quantum-proof".

## What is frozen

### 1. Hybrid KEM — `vectors/hybrid_kem_x25519_mlkem768.json`

Each case pins `(public_key, private_key, ciphertext, shared_secret)` plus the
fixed wire lengths.

**Contract** every impl must satisfy:

```
hybrid_decap(ciphertext, private_key) == shared_secret      # the core relation
X25519(private_key[:32]).public        == public_key[:32]    # X25519 leg consistency
```

**Why decap, not keygen/encap?** ML-KEM-768 keygen and encapsulation are
*randomized* (liboqs draws fresh entropy; the installed `sk_pqc` API exposes no
seed), and the X25519 leg uses a fresh ephemeral key per encap — so keygen and
encap output cannot be frozen byte-for-byte. **Decapsulation is deterministic**
and is what actually defines interop: given a fixed private key and ciphertext,
all impls must derive the identical 32-byte shared secret. The X25519 public
key is additionally seed-deterministic, so that leg is checked directly too.

Wire layout (fixed, MUST NOT change):

| field         | bytes | layout                                   |
|---------------|-------|------------------------------------------|
| public_key    | 1216  | X25519_pub(32) ‖ ML-KEM-768_pub(1184)    |
| private_key   | 2432  | X25519_seed(32) ‖ ML-KEM-768_secret(2400)|
| ciphertext    | 1120  | X25519_eph_pub(32) ‖ ML-KEM-768_ct(1088) |
| shared_secret | 32    | HKDF-SHA256 output                        |

### 2. DM ratchet message-key derivation — `vectors/dm_ratchet_message_keys.json`

True deterministic KAT for `derive_dm_message_key(epoch_secret, epoch, index)`,
the per-message key schedule of the 1:1 DM epoch ratchet (RFC-0001 P1).

**Contract:**

```
derive_dm_message_key(epoch_secret, epoch, index) == message_key
```

Construction: HKDF-SHA256 with the `epoch` folded into the salt and the `index`
folded into the `info` — index-addressable (loss/reorder tolerant), 32-byte
AES-256 output. The `epoch_secret` values in the vectors are fixed test
fixtures, not real secrets.

## How to run

Requires the reference Python impl: `pip install sk-pqc` (and a liboqs shared
library for the KEM half — see `sk-pqc-py`). Then:

```bash
python3 verify.py     # re-derive from sk_pqc and assert every vector matches
```

Exit status is `0` iff all verifiable vectors match. If `liboqs`/`oqs` is not
installed, the KEM decap checks are SKIPPED (and reported as such); the DM
ratchet KATs always run.

To regenerate the vectors from the currently installed `sk_pqc` (e.g. after a
deliberate, versioned wire change — which breaks the contract on purpose):

```bash
python3 generate.py
```

## For non-Python implementations

A Dart or Rust impl satisfies the contract by loading the same JSON, parsing
the hex fields, and asserting the same two relations (KEM decap + X25519 leg;
DM-ratchet KAT). The JSON is intentionally minimal and language-neutral: hex
strings, integers, and fixed schema ids (`sk-pqc/kem-decap/v1`,
`sk-pqc/dm-ratchet-message-key/v1`).

## License

Apache-2.0 (matches `sk-pqc-py`). Vectors are test data, freely redistributable.

---
Generated from `sk_pqc` 0.1.0. Part of the SKWorld PQC migration
(coord `7cb9cc9a`). Additive only — nothing here touches live skchat/skcomms
daemons.
