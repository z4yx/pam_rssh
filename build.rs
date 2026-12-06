//! Sets `cfg(ossl350)` when building against OpenSSL 3.5 or newer, the
//! first version with ML-DSA.

use std::env;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(ossl350)");
    println!("cargo:rerun-if-env-changed=DEP_OPENSSL_VERSION_NUMBER");

    // Set by openssl-sys for crates that depend on it directly; LibreSSL
    // and BoringSSL builds leave it out and get no ML-DSA.
    if let Ok(version) = env::var("DEP_OPENSSL_VERSION_NUMBER") {
        if u64::from_str_radix(&version, 16).is_ok_and(|v| v >= 0x3050_0000) {
            println!("cargo:rustc-cfg=ossl350");
        }
    }
}
