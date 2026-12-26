//! BIP-39 mnemonic generation, validation and seed stretching.

use alloc::string::{String, ToString};

use zeroize::Zeroizing;

use crate::hd::HdError;
use crate::seed::SeedError;

use bip39::{Language, Mnemonic, Seed};

/// Generate a BIP-39 mnemonic (12 or 24 words) from entropy bytes.
/// Entropy must be 16, 20, 24, 28 or 32 bytes.
pub fn mnemonic_from_entropy(entropy: &[u8]) -> Result<String, HdError> {
    let m = Mnemonic::from_entropy(entropy, Language::English)
        .map_err(|_| HdError::InvalidEntropy)?;
    Ok(m.phrase().to_string())
}

/// Validate a mnemonic and return its word count.
pub fn validate_mnemonic(words: &str) -> Result<usize, HdError> {
    let m = Mnemonic::from_phrase(words, Language::English).map_err(|_| HdError::BadMnemonic)?;
    Ok(m.phrase().split_whitespace().count())
}

/// BIP-39 seed stretching: mnemonic + passphrase -> 64-byte seed.
pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> Result<Zeroizing<[u8; 64]>, HdError> {
    let m = Mnemonic::from_phrase(mnemonic, Language::English).map_err(|_| HdError::BadMnemonic)?;
    let seed = Seed::new(&m, passphrase);
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&seed.as_bytes()[..64]);
    Ok(out)
}

/// Build an [`crate::seed::XonSeed`] from a mnemonic phrase.
pub fn seed_from_mnemonic(
    mnemonic: &str,
    passphrase: &str,
    ephemeral: bool,
) -> Result<crate::seed::XonSeed, SeedError> {
    let seed = mnemonic_to_seed(mnemonic, passphrase)?;
    Ok(crate::seed::XonSeed {
        seed,
        mnemonic: mnemonic.to_string(),
        passphrase: passphrase.to_string(),
        ephemeral,
        is_decoy: false,
    })
}

/// Re-export used by [`crate::seed`] helpers.
pub(crate) fn bip39_mnemonic_from_entropy(entropy: &[u8]) -> Result<String, SeedError> {
    mnemonic_from_entropy(entropy).map_err(SeedError::from)
}
