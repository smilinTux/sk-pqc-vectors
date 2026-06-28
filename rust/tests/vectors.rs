//! Integration test: the Rust sk-pqc core MUST satisfy every frozen vector.
//!
//! `cargo test` is the machine-checked side of the interop contract. These
//! assert not only "zero failures" but the exact expected case counts, so a
//! truncated or silently-empty vector file fails loudly instead of trivially
//! passing.

use sk_pqc_vectors_verify::{verify_dm, verify_kem};

#[test]
fn kem_decap_vectors_match_rust_core() {
    let t = verify_kem();
    assert_eq!(t.failed, 0, "KEM decap vectors failed: {t:?}");
    assert!(t.passed >= 5, "expected >=5 KEM cases, got {}", t.passed);
}

#[test]
fn dm_ratchet_vectors_match_rust_core() {
    let t = verify_dm();
    assert_eq!(t.failed, 0, "DM ratchet vectors failed: {t:?}");
    assert_eq!(t.passed, 60, "expected 60 DM-ratchet cases, got {}", t.passed);
}
