//! The process-wide rustls crypto provider, and the one place it is chosen.
//!
//! Overslash injects user secrets and OAuth tokens into outbound HTTPS, so a
//! recorded handshake is worth decrypting later. Every outbound rustls client
//! must therefore lead with the hybrid post-quantum key exchange
//! `X25519MLKEM768` (classical X25519 + ML-KEM-768), which defeats
//! harvest-now-decrypt-later while staying as strong as X25519 if ML-KEM falls.
//!
//! Two things make that hold, and both are easy to lose silently:
//!
//! 1. **The `prefer-post-quantum` rustls feature.** The workspace builds rustls
//!    with `default-features = false`, which drops it; without it
//!    `aws_lc_rs::DEFAULT_KX_GROUPS` puts X25519 first and only sends a key
//!    share for it, so most handshakes negotiate classical X25519.
//! 2. **A process-default provider.** `ring` is linked too (ureq, via
//!    fastembed → hf-hub, enables it), so libraries that read
//!    `CryptoProvider::get_default()` — `redis`, `ureq` — either panic on the
//!    ambiguity or fall back to ring, which has no ML-KEM at all.
//!
//! Every binary calls [`install_default_provider`] first thing in `main`. The
//! unit tests pin (1) so a feature change fails CI instead of downgrading TLS.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rustls::NamedGroup;
use rustls::crypto::CryptoProvider;

/// The key exchange group every outbound handshake must offer first.
pub const PREFERRED_KX_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// The aws-lc-rs provider with its default (post-quantum-first) groups.
pub fn provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// Install [`provider`] as the process default and check that the default now
/// in force leads with [`PREFERRED_KX_GROUP`].
///
/// Idempotent: a second call finds the provider already installed and only
/// re-checks it.
///
/// # Panics
///
/// If some other provider (e.g. ring) was installed before this ran, or the
/// build lost `prefer-post-quantum`. Both are build/boot bugs that would
/// quietly downgrade every outbound handshake to classical key exchange, so
/// refusing to start is the right outcome.
pub fn install_default_provider() {
    // An `Err` only means a provider was already installed; the check below
    // decides whether that one is acceptable.
    let _ = provider().install_default();
    let installed =
        CryptoProvider::get_default().expect("a rustls crypto provider was just installed");
    assert_post_quantum_first(installed);
}

fn assert_post_quantum_first(provider: &Arc<CryptoProvider>) {
    let first = provider.kx_groups.first().map(|g| g.name());
    assert_eq!(
        first,
        Some(PREFERRED_KX_GROUP),
        "the process-default rustls provider must offer {PREFERRED_KX_GROUP:?} first \
         (is rustls built without `prefer-post-quantum`, or was another provider installed?)",
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_offers_hybrid_post_quantum_group_first() {
        let groups: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups.first(),
            Some(&NamedGroup::X25519MLKEM768),
            "{groups:?}"
        );
        // Classical groups stay available for servers without ML-KEM.
        assert!(groups.contains(&NamedGroup::X25519), "{groups:?}");
    }

    #[test]
    fn installed_default_is_post_quantum_first() {
        install_default_provider();
        install_default_provider(); // idempotent
        let installed = CryptoProvider::get_default().unwrap();
        assert_eq!(installed.kx_groups[0].name(), PREFERRED_KX_GROUP);
    }

    #[test]
    #[should_panic(expected = "must offer X25519MLKEM768 first")]
    fn a_classical_first_provider_is_refused() {
        let mut classical = provider();
        classical
            .kx_groups
            .retain(|g| g.name() != NamedGroup::X25519MLKEM768);
        assert_post_quantum_first(&Arc::new(classical));
    }
}
