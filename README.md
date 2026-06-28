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

## Three-way machine-checked interop

The same JSON vectors are verified by three independent implementations, each
binding a **different** ML-KEM-768 backend. A shared pass is therefore a genuine
cross-implementation interop proof — not one library agreeing with itself:

| verifier | dir          | ML-KEM-768 backend           | run                                              |
|----------|--------------|------------------------------|--------------------------------------------------|
| Python   | `verify.py`  | liboqs (C, via `oqs`)        | `python3 verify.py`                              |
| Rust     | `rust/`      | `ml-kem` (pure Rust, RustCrypto) | `cargo test` (or `cargo run --bin verify`)   |
| Dart     | `dart/`      | liboqs over `dart:ffi`       | `dart test` (or `dart run sk_pqc_vectors_verify:verify`) |

Each one loads `vectors/*.json`, parses the hex fields, and asserts the **same**
relations: the KEM decap contract + the X25519 leg consistency, and the
DM-ratchet KAT. The JSON is intentionally minimal and language-neutral (hex
strings, integers, fixed schema ids `sk-pqc/kem-decap/v1` and
`sk-pqc/dm-ratchet-message-key/v1`).

### What is and isn't frozen (read before "fixing" a failure)

The frozen, machine-checkable part is the **deterministic decap relation** plus
the seed-deterministic X25519 public key — **never keygen/encap output**.
ML-KEM-768 keygen and encapsulation are randomized (each backend draws fresh
entropy and exposes no seed in its public API), and the X25519 leg uses a fresh
ephemeral per encap, so those cannot be pinned byte-for-byte. Decapsulation is
deterministic and is what actually defines interop. All three verifiers honor
this: they re-derive `decap(ct, priv)` and `derive_dm_message_key(...)` and
compare against the golden bytes.

## How to run

### Python (reference)

Requires `pip install sk-pqc` (and a liboqs shared library for the KEM half —
see `sk-pqc-py`):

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

### Rust

A small cargo project in `rust/` with a path dependency on the read-only
`sk-pqc-rs` core. The KEM decap is pure-Rust `ml-kem`, so it needs **no liboqs**.

```bash
cd rust
cargo test                  # asserts zero failures + exact case counts (5 KEM, 60 DM)
cargo run --bin verify      # same checks, human-readable summary + exit code
```

### Dart

A small package in `dart/` with a path dependency on the read-only `sk-pqc-dart`
core. The native KEM path uses **liboqs over `dart:ffi`**, so a liboqs shared
library (>= 0.10, ML-KEM-768) must be loadable. If it is not on the default
loader search path, point at it with `SK_PQC_LIBOQS`:

```bash
cd dart
dart pub get
dart test                                       # zero failures + exact case counts
dart run sk_pqc_vectors_verify:verify           # human-readable summary + exit code
# e.g. if liboqs is in a non-standard location:
SK_PQC_LIBOQS=/path/to/liboqs.so dart test
```

The unseeded-keygen caveat above applies identically to all three — only the
decap relation (and the X25519 public key) is byte-frozen.

## License

Apache-2.0 (matches `sk-pqc-py`). Vectors are test data, freely redistributable.

---
Generated from `sk_pqc` 0.1.0. Part of the SKWorld PQC migration
(coord `7cb9cc9a`). Additive only — nothing here touches live skchat/skcomms
daemons.
