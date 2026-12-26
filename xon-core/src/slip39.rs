//! SLIP-39 Shamir Secret Sharing (2-of-3 / 3-of-5 style groups).
//!
//! Wraps `slip39-core` (Apache-2.0, tested against the reference
//! trezor/python-shamir-mnemonic implementation). All randomness is supplied
//! by the caller (OS CSPRNG bytes passed from Swift) to preserve the air-gap
//! contract.

use alloc::string::String;
use alloc::vec::Vec;

use slip39_core::{combine_mnemonics, generate_mnemonics_with_rng, GroupSpec, RandomSource};
use zeroize::Zeroizing;

use crate::seed::SeedError;

pub use slip39_core::{wordlist, Error as Slip39Error};

/// Caller-supplied randomness source backed by an OS-CSPRNG buffer.
pub struct SliceRandom<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SliceRandom<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        SliceRandom { buf, pos: 0 }
    }
}

impl RandomSource for SliceRandom<'_> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Slip39Error> {
        if self.pos + out.len() > self.buf.len() {
            return Err(Slip39Error::Random);
        }
        out.copy_from_slice(&self.buf[self.pos..self.pos + out.len()]);
        self.pos += out.len();
        Ok(())
    }
}

/// Split `master_secret` (16 or 32 bytes, even length) into SLIP-39 mnemonic
/// shares. `group_threshold` = how many groups are needed overall;
/// `groups` = per-group (member_threshold, count) specs.
/// `rng` must supply at least 32 bytes of OS CSPRNG output.
pub fn generate_shares(
    group_threshold: u8,
    groups: &[GroupSpec],
    master_secret: &[u8],
    passphrase: &[u8],
    extendable: bool,
    iteration_exponent: u8,
    rng: &mut SliceRandom,
) -> Result<Vec<Vec<String>>, SeedError> {
    if iteration_exponent > 15 {
        return Err(SeedError::StretchFailed);
    }
    generate_mnemonics_with_rng(
        group_threshold,
        groups,
        master_secret,
        passphrase,
        extendable,
        iteration_exponent,
        rng,
    )
    .map_err(|_| SeedError::StretchFailed)
}

/// Recover the master secret from SLIP-39 mnemonic shares.
/// Returns the raw secret bytes (16 or 32 typically).
pub fn combine_shares(shares: &[&str], passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, SeedError> {
    combine_mnemonics(shares, passphrase).map_err(|_| SeedError::StretchFailed)
}

/// Sanity-check share word count (full validation incl. checksum happens in
/// `combine_mnemonics`).
pub fn looks_like_share(share: &str) -> bool {
    let words: Vec<&str> = share.split_whitespace().collect();
    matches!(words.len(), 20 | 33 | 49 | 65)
}
