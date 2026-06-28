//! Rust consumer of the frozen `sk-pqc` interop KAT vectors.
//!
//! This re-derives from the `sk-pqc` Rust core (path-dependency on the
//! read-only lib repo) and asserts every golden value in `../vectors/*.json`
//! byte-for-byte. It is the Rust mirror of the reference Python `verify.py`.
//!
//! What is checked (identical to the Python verifier):
//!
//! * **Hybrid KEM** (`hybrid_kem_x25519_mlkem768.json`) — length invariants,
//!   the X25519 leg consistency (`X25519(priv[:32]).public == pub[:32]`), and
//!   the core interop contract `hybrid_decap(ct, priv) == shared_secret`.
//! * **DM ratchet** (`dm_ratchet_message_keys.json`) — the deterministic KAT
//!   `derive_dm_message_key(epoch_secret, epoch, index) == message_key`.
//!
//! Honest caveat (same as the contract README): keygen/encap are randomized, so
//! the frozen, machine-checkable part is the **deterministic decap relation**
//! plus the seed-deterministic X25519 public key — never keygen output. This is
//! hybrid post-quantum crypto (ML-KEM-768 = FIPS 203, X25519 = RFC 7748),
//! secure if EITHER leg holds — not "quantum-proof".

use std::path::{Path, PathBuf};

use serde_json::Value;
use x25519_dalek::{PublicKey, StaticSecret};

/// Tally of a verification pass over one vector file.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    pub passed: usize,
    pub failed: usize,
}

impl Tally {
    fn pass(&mut self) {
        self.passed += 1;
    }
    fn fail(&mut self, msg: &str) {
        self.failed += 1;
        eprintln!("  FAIL: {msg}");
    }
}

/// Absolute path to the repo-root `vectors/` dir (sibling of `rust/`).
pub fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("rust/ has a parent (the repo root)")
        .join("vectors")
}

fn load(name: &str) -> Value {
    let path = vectors_dir().join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("cannot parse {}: {e}", path.display()))
}

fn hexb(v: &Value, key: &str) -> Vec<u8> {
    let s = v[key]
        .as_str()
        .unwrap_or_else(|| panic!("field {key} is not a hex string"));
    hex::decode(s).unwrap_or_else(|e| panic!("field {key} is not valid hex: {e}"))
}

fn x25519_pub_from_seed(seed: &[u8]) -> [u8; 32] {
    let mut arr = [0u8; 32];
    arr.copy_from_slice(seed);
    let secret = StaticSecret::from(arr);
    *PublicKey::from(&secret).as_bytes()
}

/// Verify the hybrid KEM decap KATs against the Rust core.
pub fn verify_kem() -> Tally {
    let data = load("hybrid_kem_x25519_mlkem768.json");
    let lengths = &data["lengths"];
    let lpub = lengths["public_key"].as_u64().unwrap() as usize;
    let lpriv = lengths["private_key"].as_u64().unwrap() as usize;
    let lct = lengths["ciphertext"].as_u64().unwrap() as usize;
    let lss = lengths["shared_secret"].as_u64().unwrap() as usize;
    let lxseed = lengths["x25519_seed"].as_u64().unwrap() as usize;
    let lxpub = lengths["x25519_pub"].as_u64().unwrap() as usize;

    // Cross-check the frozen wire lengths against the Rust core's own constants
    // (a drift here would mean the contract and the lib disagree on layout).
    assert_eq!(lpub, sk_pqc::kem::PUBLIC_KEY_LEN, "public_key len drift");
    assert_eq!(lpriv, sk_pqc::kem::PRIVATE_KEY_LEN, "private_key len drift");
    assert_eq!(lct, sk_pqc::kem::CIPHERTEXT_LEN, "ciphertext len drift");
    assert_eq!(lss, sk_pqc::kem::SHARED_SECRET_LEN, "shared_secret len drift");

    let mut t = Tally::default();
    for c in data["cases"].as_array().expect("cases array") {
        let name = c["name"].as_str().unwrap_or("?");
        let pubk = hexb(c, "public_key");
        let priv_ = hexb(c, "private_key");
        let ct = hexb(c, "ciphertext");
        let ss = hexb(c, "shared_secret");

        if pubk.len() != lpub || priv_.len() != lpriv || ct.len() != lct || ss.len() != lss {
            t.fail(&format!("kem[{name}]: length invariant violated"));
            continue;
        }
        if x25519_pub_from_seed(&priv_[..lxseed]) != pubk[..lxpub] {
            t.fail(&format!("kem[{name}]: X25519 pub != X25519(seed)"));
            continue;
        }
        match sk_pqc::kem::hybrid_decap(&ct, &priv_) {
            Ok(got) if got.as_slice() == ss.as_slice() => t.pass(),
            Ok(got) => t.fail(&format!(
                "kem[{name}]: decap mismatch: got {} want {}",
                hex::encode(got),
                hex::encode(&ss)
            )),
            Err(e) => t.fail(&format!("kem[{name}]: decap error: {e}")),
        }
    }
    t
}

/// Verify the deterministic `derive_dm_message_key` KATs against the Rust core.
pub fn verify_dm() -> Tally {
    let data = load("dm_ratchet_message_keys.json");
    let mut t = Tally::default();
    for c in data["cases"].as_array().expect("cases array") {
        let name = c["name"].as_str().unwrap_or("?");
        let secret = hexb(c, "epoch_secret");
        let want = hexb(c, "message_key");
        let epoch = c["epoch"].as_u64().expect("epoch u64");
        let index = c["index"].as_u64().expect("index u64");
        match sk_pqc::ratchet::derive_dm_message_key(&secret, epoch, index) {
            Ok(got) if got.as_slice() == want.as_slice() => t.pass(),
            Ok(got) => t.fail(&format!(
                "dm[{name}]: got {} want {}",
                hex::encode(got),
                hex::encode(&want)
            )),
            Err(e) => t.fail(&format!("dm[{name}]: derive error: {e}")),
        }
    }
    t
}
