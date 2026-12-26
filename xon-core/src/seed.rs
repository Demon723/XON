//! Master seed management: entropy combination, BIP-39 mnemonics, ephemeral
//! (stateless) mode and duress derivation.

use alloc::string::String;
use alloc::vec::Vec;

use hmac::{Hmac, Mac};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Domain-separation header for every signed offline registry payload.
pub const ABI_HEADER: &str = "XON-ABI-V1";

/// Sources of entropy that are folded into the master seed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropySource {
    /// Bytes produced by the OS CSPRNG (`SecRandomCopyBytes` on iOS).
    OsCsprng,
    /// SHA-256 hash of camera sensor noise captured during onboarding.
    CameraNoise,
    /// Hex-encoded user dice rolls.
    DiceRolls,
}

/// A BIP-39 / SLIP-39 backed master secret. Zeroized on drop unless the seed
/// is moved into long-lived vault storage by the caller.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct XonSeed {
    /// 64-byte BIP-32 master seed material (already stretched via PBKDF2/HMAC).
    pub seed: Zeroizing<[u8; 64]>,
    /// 12 or 24 lowercase BIP-39 words, space separated. Empty for raw-seed
    /// imports that were never expressed as a mnemonic.
    pub mnemonic: String,
    /// Passphrase ("25th word") applied during mnemonic -> seed stretching.
    pub passphrase: String,
    /// Ephemeral Stateless Mode (SeedSigner): key exists only in RAM and is
    /// never persisted to iOS Keychain / Secure Enclave storage.
    pub ephemeral: bool,
    /// True when this seed was derived from the duress PIN. Decoy vaults are
    /// cryptographically indistinguishable from the primary vault.
    pub is_decoy: bool,
}

impl core::fmt::Debug for XonSeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("XonSeed")
            .field("seed", &"<redacted>")
            .field("mnemonic", &"<redacted>")
            .field("passphrase", &"<redacted>")
            .field("ephemeral", &self.ephemeral)
            .field("is_decoy", &self.is_decoy)
            .finish()
    }
}

/// Fold OS CSPRNG bytes together with user-supplied entropy sources via
/// SHA-256 and produce a 64-byte master seed.
///
/// `os_random` MUST be at least 16 bytes of CSPRNG output.
/// `camera_noise` is the raw sensor-noise buffer; `dice_rolls` is an even-length
/// hex string (each byte = one die face 1-6 encoded by the caller).
pub fn combine_entropy(
    os_random: &[u8],
    camera_noise: &[u8],
    dice_rolls_hex: &str,
) -> Result<Zeroizing<[u8; 64]>, SeedError> {
    use sha2::{Digest, Sha256};

    if os_random.len() < 16 {
        return Err(SeedError::WeakEntropy);
    }

    let dice = hex_decode(dice_rolls_hex)?;
    let mut hasher = Sha256::new();
    hasher.update(b"XON-ENTROPY-V1\x00");
    hasher.update(os_random);
    hasher.update([0x01]);
    hasher.update(camera_noise);
    hasher.update([0x02]);
    hasher.update(&dice);
    let digest = hasher.finalize();

    // Stretch the 32-byte digest to 64 bytes with HMAC-SHA512 under a fixed key.
    let mut out = Zeroizing::new([0u8; 64]);
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(b"xon-seed-stretch-v1")
        .map_err(|_| SeedError::StretchFailed)?;
    mac.update(&digest);
    mac.update(&[0x00]);
    out[..32].copy_from_slice(&mac.finalize().into_bytes()[..32]);
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(b"xon-seed-stretch-v1")
        .map_err(|_| SeedError::StretchFailed)?;
    mac.update(&digest);
    mac.update(&[0x01]);
    out[32..].copy_from_slice(&mac.finalize().into_bytes()[..32]);
    Ok(out)
}

/// Deterministically derive a decoy master seed from the primary seed and the
/// duress PIN. The result is a fully functional but unrelated wallet.
pub fn derive_decoy_seed(primary: &XonSeed, duress_pin: &str) -> Result<XonSeed, SeedError> {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"XON-DURESS-V1\x00");
    hasher.update(&primary.seed[..]);
    hasher.update(duress_pin.as_bytes());
    let digest = hasher.finalize();

    let mut seed = Zeroizing::new([0u8; 64]);
    for (i, chunk) in seed.chunks_mut(32).enumerate() {
        let mut h = Sha256::new();
        h.update(b"XON-DURESS-SEED\x00");
        h.update(digest);
        h.update([i as u8]);
        chunk.copy_from_slice(&h.finalize());
    }

    // Express the decoy as a BIP-39 mnemonic so it survives the same UX flows.
    let entropy = Zeroizing::new(digest.to_vec());
    let mnemonic = crate::bip39::bip39_mnemonic_from_entropy(&entropy)?;

    Ok(XonSeed {
        seed,
        mnemonic,
        passphrase: primary.passphrase.clone(),
        ephemeral: primary.ephemeral,
        is_decoy: true,
    })
}

fn hex_decode(s: &str) -> Result<Zeroizing<Vec<u8>>, SeedError> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SeedError::BadHex);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() / 2));
    let bytes = s.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or(SeedError::BadHex)?;
        let lo = (pair[1] as char).to_digit(16).ok_or(SeedError::BadHex)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedError {
    WeakEntropy,
    BadHex,
    StretchFailed,
    Bip39(crate::hd::HdError),
}

impl From<crate::hd::HdError> for SeedError {
    fn from(e: crate::hd::HdError) -> Self {
        SeedError::Bip39(e)
    }
}


