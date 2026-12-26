//! High-level key handles tying seeds to per-chain signing operations.

use alloc::string::String;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use crate::evm;
use crate::hd::{self, HdError, Xpriv};
use crate::seed::XonSeed;

/// Which coin family a derived key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Evm,
    Bitcoin,
    Solana,
}

/// An unlocked signing context. Holds the master seed in RAM only; every
/// derived scalar is zeroized after use.
pub struct XonSigner<'a> {
    seed: &'a XonSeed,
    /// Optional passphrase already folded into the seed.
    master: Option<Xpriv>,
}

impl<'a> XonSigner<'a> {
    pub fn new(seed: &'a XonSeed) -> Self {
        XonSigner {
            seed,
            master: None,
        }
    }

    fn master(&mut self) -> Result<&Xpriv, HdError> {
        if self.master.is_none() {
            self.master = Some(hd::master_from_seed(&self.seed.seed[..])?);
        }
        Ok(self.master.as_ref().unwrap())
    }

    /// Derive an EVM private key at `path` (default m/44'/60'/0'/0/0).
    pub fn evm_key(&mut self, path: Option<&str>) -> Result<Zeroizing<[u8; 32]>, HdError> {
        let p = path.unwrap_or("m/44'/60'/0'/0/0");
        let master = self.master()?.clone_shallow();
        let node = hd::derive_path(&master, p)?;
        Ok(node.private_key)
    }

    /// Sign an EVM transaction hex at the given derivation path.
    pub fn sign_evm_tx(
        &mut self,
        tx_hex: &str,
        path: Option<&str>,
    ) -> Result<String, HdError> {
        let tx = evm::decode_transaction(tx_hex)?;
        let key = self.evm_key(path)?;
        evm::sign_transaction(&tx, &key)
    }

    /// Sign EIP-712 typed data JSON.
    pub fn sign_eip712(
        &mut self,
        typed_data_json: &str,
        path: Option<&str>,
    ) -> Result<(u64, [u8; 32], [u8; 32]), crate::eip712::Eip712Error> {
        let key = self.evm_key(path)?;
        let chain = 1u64;
        crate::eip712::sign_typed_data(typed_data_json, &key, chain)
    }

    /// Derive a Bitcoin private key at `path` (default m/84'/0'/0'/0/0).
    pub fn btc_key(&mut self, path: Option<&str>) -> Result<Zeroizing<[u8; 32]>, HdError> {
        let p = path.unwrap_or("m/84'/0'/0'/0/0");
        let master = self.master()?.clone_shallow();
        let node = hd::derive_path(&master, p)?;
        Ok(node.private_key)
    }

    /// Derive a Solana ed25519 seed at `path` (default m/44'/501'/0'/0').
    pub fn solana_key(&mut self, path: Option<&str>) -> Result<Zeroizing<[u8; 32]>, HdError> {
        let indices = match path {
            None => alloc::vec![44 | hd::HARDENED, 501 | hd::HARDENED, hd::HARDENED, 0],
            Some(p) => hd::parse_path(p)?,
        };
        let (mut key, mut chain) = hd::slip10_ed25519_master(&self.seed.seed[..])?;
        for &i in &indices {
            let (nk, nc) = hd::slip10_ed25519_derive(&key, &chain, i)?;
            key = nk;
            chain = nc;
        }
        Ok(key)
    }

    /// Sign a serialized Solana transaction.
    pub fn sign_solana_tx(
        &mut self,
        tx_bytes: &[u8],
        path: Option<&str>,
    ) -> Result<Vec<u8>, HdError> {
        let tx = crate::solana::parse_transaction(tx_bytes)?;
        let key = self.solana_key(path)?;
        crate::solana::sign_transaction(&tx, &key)
    }

    /// Watch-only exports.
    pub fn evm_address(&mut self, path: Option<&str>) -> Result<String, HdError> {
        let p = path.unwrap_or("m/44'/60'/0'/0/0");
        let master = self.master()?.clone_shallow();
        let node = hd::derive_path(&master, p)?;
        let pk = secret_pubkey(&node.private_key)?;
        evm::address_from_pubkey(&pk)
    }

    pub fn btc_addresses(&mut self) -> Result<(String, String), HdError> {
        let master = self.master()?.clone_shallow();
        let node = hd::derive_path(&master, "m/84'/0'/0'/0/0")?;
        let pk = secret_pubkey(&node.private_key)?;
        let p2wpkh = crate::bitcoin::p2wpkh_address(&pk, "bc")?;
        let p2tr = crate::bitcoin::p2tr_address(&pk, "bc")?;
        Ok((p2wpkh, p2tr))
    }

    pub fn solana_address(&mut self) -> Result<String, HdError> {
        let key = self.solana_key(None)?;
        crate::solana::address_from_seed(&key)
    }
}

impl Xpriv {
    /// Shallow copy that keeps zeroization semantics (chain_code/private_key
    /// are Zeroizing arrays; cloning copies bytes — callers should drop the
    /// clone promptly).
    fn clone_shallow(&self) -> Xpriv {
        Xpriv {
            depth: self.depth,
            fingerprint: self.fingerprint,
            child_number: self.child_number,
            chain_code: zeroize::Zeroizing::new(*self.chain_code),
            private_key: zeroize::Zeroizing::new(*self.private_key),
        }
    }
}

pub fn secret_pubkey(privkey: &[u8; 32]) -> Result<[u8; 33], HdError> {
    use k256::elliptic_curve::sec1::ToSec1Point;
    use k256::SecretKey;
    let sk = SecretKey::from_slice(privkey).map_err(|_| HdError::InvalidKey)?;
    let pk = sk.public_key().to_sec1_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(pk.as_bytes());
    Ok(out)
}

/// Re-export for callers that need the raw seed bytes for slip10 derivation.
pub fn seed_bytes(seed: &XonSeed) -> &[u8] {
    &seed.seed[..]
}

pub fn hd_error_string(e: &HdError) -> String {
    alloc::format!("{:?}", e)
}
