//! Human-runnable Rust verifier for the frozen sk-pqc interop vectors.
//!
//! `cargo run --bin verify` (or `cargo test`) re-derives from the sk-pqc Rust
//! core and asserts every golden vector. Exit status is 0 iff all match.

use sk_pqc_vectors_verify::{verify_dm, verify_kem};

fn main() -> std::process::ExitCode {
    println!("sk-pqc Rust core: ml-kem (RustCrypto) + x25519-dalek");
    println!("KEM (hybrid x25519-mlkem768, decap contract):");
    let kem = verify_kem();
    println!("  {} passed, {} failed", kem.passed, kem.failed);
    println!("DM ratchet (derive_dm_message_key KAT):");
    let dm = verify_dm();
    println!("  {} passed, {} failed", dm.passed, dm.failed);

    let total_fail = kem.failed + dm.failed;
    if total_fail > 0 {
        eprintln!("\nFAILED: {total_fail} vector(s) did not match the Rust sk-pqc core.");
        return std::process::ExitCode::FAILURE;
    }
    println!("\nOK: all {} vectors match the Rust sk-pqc core.", kem.passed + dm.passed);
    std::process::ExitCode::SUCCESS
}
