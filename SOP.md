# sk-pqc-vectors — Standard Operating Procedures

The frozen, language-neutral interop CONTRACT: golden KAT vectors that every `sk_pqc`
implementation (Python `sk-pqc-py`, Dart `sk_pqc`, Rust `sk-pqc-rs`) MUST satisfy
byte-for-byte. The single source of truth for cross-implementation interop.

## 1. Overview

**Owns:** the frozen test vectors (`vectors/*.json`) for the hybrid KEM
`x25519-mlkem768` and the DM ratchet message keys, plus `generate.py` / `verify.py`.

**Does NOT do:** ship runnable crypto — it is data + a verifier. The crypto lives in the
per-language `sk_pqc` libraries.

## 2. Architecture

```mermaid
flowchart LR
    VEC[(vectors/*.json<br/>frozen KAT contract)]
    PY[sk-pqc-py] -->|verify byte-for-byte| VEC
    DART[sk_pqc dart] -->|verify byte-for-byte| VEC
    RS[sk-pqc-rs] -->|verify byte-for-byte| VEC
    GEN[generate.py] -->|regenerate under new suite id| VEC
    classDef priv fill:#efe,stroke:#0a0;
    class VEC,PY,DART,RS,GEN priv
```

If two impls both pass these vectors, a ciphertext or DM key produced by one is understood
by the other. A wire-affecting change ships under a **new suite id** with all impls updated
in lockstep — never as a patch.

## 3. Build

No build artifact — the vectors are checked-in JSON. `generate.py` (re)produces them;
`verify.py` validates an implementation against them.

## 4. Test

`python verify.py` against each language's output. Cross-impl byte-identity is the gate.

## 5. Release / Deploy

Versioned by the suite id baked into each vector file (e.g. `sk_pqc/x25519-mlkem768/v1`).
A new suite id is a new frozen contract; tag `vX.Y.Z`, add a `CHANGELOG` note, and update
the three consuming libraries in lockstep.

### Front-end / Exposure

Per [sk-standards `UNIFIED_INGRESS_STANDARD.md`](https://github.com/smilinTux/sk-standards/blob/main/standards/UNIFIED_INGRESS_STANDARD.md):
**N/A — no network surface (library).** This repo is frozen test-vector data + a verifier
script; it has no daemon, port, or listener and answers no public `:443` route.

## 6. Configuration / Usage

Consumers point their test suite at `vectors/*.json`. No config, no secrets.

## 7. API / Reference

`generate.py` (regenerate vectors), `verify.py` (validate an impl). Vectors:
`hybrid_kem_x25519_mlkem768.json`, `dm_ratchet_message_keys.json`.

## 8. Troubleshooting

| Symptom | Check |
|---|---|
| Impl fails a vector | wire lengths + HKDF `info` label match the suite id exactly |
| Vectors changed unexpectedly | a wire/combiner change is a NEW suite id, never a patch |

## 9. Maturity-tier + Version reference

Crypto-contract component. Hybrid KEM `HKDF-SHA256(X25519 ‖ ML-KEM-768)` (FIPS 203) — see
the honest-crypto banner in `README.md` and
[CRYPTOGRAPHY_STANDARD.md](https://github.com/smilinTux/sk-standards/blob/main/standards/CRYPTOGRAPHY_STANDARD.md).
VERSION_LIFECYCLE: Shared. Versioned by suite id. (License: Apache-2.0.)
