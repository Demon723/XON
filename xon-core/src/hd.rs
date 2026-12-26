//! BIP-32 hierarchical deterministic key derivation (secp256k1 + ed25519 SLIP-0010).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use hmac::{Hmac, Mac};
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::elliptic_curve::CurveAffine;
use k256::PublicKey;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

pub const HARDENED: u32 = 0x8000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HdError {
    InvalidSeed,
    InvalidPath,
    InvalidKey,
    InvalidXpub,
    InvalidEntropy,
    BadMnemonic,
    PointAtInfinity,
}

/// Extended private key node.
pub struct Xpriv {
    pub depth: u8,
    pub fingerprint: [u8; 4],
    pub child_number: u32,
    pub chain_code: Zeroizing<[u8; 32]>,
    /// 32-byte big-endian private scalar.
    pub private_key: Zeroizing<[u8; 32]>,
}

/// Extended public key node.
pub struct Xpub {
    pub depth: u8,
    pub fingerprint: [u8; 4],
    pub child_number: u32,
    pub chain_code: [u8; 32],
    /// SEC1 encoded public key (33 bytes compressed or 65 uncompressed).
    pub public_key: Vec<u8>,
    /// SLIP-132 version bytes used for serialization.
    pub version: [u8; 4],
}

impl core::fmt::Debug for Xpriv {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Xpriv")
            .field("depth", &self.depth)
            .field("private_key", &"<redacted>")
            .field("chain_code", &"<redacted>")
            .finish()
    }
}

/// BIP-32 master node from a 64-byte seed (BIP-39 output or combined entropy).
pub fn master_from_seed(seed: &[u8]) -> Result<Xpriv, HdError> {
    if seed.len() < 16 {
        return Err(HdError::InvalidSeed);
    }
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(b"Bitcoin seed")
        .map_err(|_| HdError::InvalidSeed)?;
    mac.update(seed);
    let i = mac.finalize().into_bytes();
    let mut privkey = Zeroizing::new([0u8; 32]);
    privkey.copy_from_slice(&i[..32]);
    let mut chain = Zeroizing::new([0u8; 32]);
    chain.copy_from_slice(&i[32..]);
    Ok(Xpriv {
        depth: 0,
        // BIP-32: master fingerprint is 0x00000000; the fingerprint field of a
        // node always holds the *parent's* pubkey hash for serialization.
        fingerprint: [0; 4],
        child_number: 0,
        chain_code: chain,
        private_key: privkey,
    })
}

/// secp256k1 group order n.
const ORDER_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C,
    0xD0, 0x36, 0x41, 0x41,
];

fn cmp32(a: &[u8; 32], b: &[u8; 32]) -> core::cmp::Ordering {
    a.iter().cmp(b.iter())
}

/// (a + b) mod n for scalars already known to be < n. Wrapping byte arithmetic:
/// when the 257th carry bit is set, subtracting n modulo 2^256 yields the
/// correct residue because a + b < 2n.
fn modn_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let s = a[i] as u16 + b[i] as u16 + carry;
        out[i] = (s & 0xff) as u8;
        carry = s >> 8;
    }
    if carry == 1 || cmp32(&out, &ORDER_N) != core::cmp::Ordering::Less {
        // out -= n (mod 2^256); borrow is intentionally discarded.
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = out[i] as i16 - ORDER_N[i] as i16 - borrow;
            if d < 0 {
                out[i] = (d + 256) as u8;
                borrow = 1;
            } else {
                out[i] = d as u8;
                borrow = 0;
            }
        }
    }
    out
}

/// Parse a 32-byte big-endian scalar, rejecting 0 and >= n.
fn scalar_from_bytes32_modn(b: &[u8]) -> Result<[u8; 32], HdError> {
    if b.len() != 32 {
        return Err(HdError::InvalidKey);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(b);
    if cmp32(&out, &ORDER_N) != core::cmp::Ordering::Less || out.iter().all(|&x| x == 0) {
        return Err(HdError::InvalidKey);
    }
    Ok(out)
}

fn hash160(data: &[u8]) -> [u8; 20] {
    use ripemd::Ripemd160;
    use sha2::Digest as _;
    let h = Sha256::digest(data);
    let mut r = Ripemd160::new();
    r.update(h);
    let out = r.finalize();
    let mut res = [0u8; 20];
    res.copy_from_slice(&out);
    res
}

fn secret_to_pubkey(secret: &[u8; 32]) -> Result<Vec<u8>, HdError> {
    use k256::elliptic_curve::PrimeField;
    let scalar = k256::Scalar::from_repr(
        k256::FieldBytes::from(*secret),
    )
    .into_option()
    .ok_or(HdError::InvalidKey)?;
    if bool::from(scalar.is_zero()) {
        return Err(HdError::InvalidKey);
    }
    let point = k256::ProjectivePoint::GENERATOR * scalar;
    let affine = point.to_affine();
    let sec1 = affine.to_sec1_point(true);
    Ok(sec1.as_bytes().to_vec())
}

/// Parse a path like `m/44'/60'/0'/0/0` or `44'/60'/0'/0/0`.
pub fn parse_path(path: &str) -> Result<Vec<u32>, HdError> {
    let trimmed = path.trim().trim_start_matches('m').trim_start_matches('/');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in trimmed.split('/') {
        if part.is_empty() {
            return Err(HdError::InvalidPath);
        }
        let (num, hardened) = match part.strip_suffix('\'') {
            Some(n) => (n, true),
            None => (part, false),
        };
        let index: u32 = num.parse().map_err(|_| HdError::InvalidPath)?;
        if index >= HARDENED {
            return Err(HdError::InvalidPath);
        }
        out.push(if hardened { index | HARDENED } else { index });
    }
    Ok(out)
}

/// Derive a child private key (BIP-32 CKDpriv).
pub fn derive_private(parent: &Xpriv, index: u32) -> Result<Xpriv, HdError> {
    let hardened = index & HARDENED != 0;
    // Parent compressed pubkey is needed for CKDpub-style data and for the
    // child's serialized fingerprint (hash160 of the *parent* key).
    let parent_pk = secret_to_pubkey(&parent.private_key)?;
    let mut data = Zeroizing::new(Vec::with_capacity(37));
    if hardened {
        data.push(0);
        data.extend_from_slice(&parent.private_key[..]);
    } else {
        data.extend_from_slice(&parent_pk);
    }
    data.extend_from_slice(&index.to_be_bytes());

    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&parent.chain_code[..])
        .map_err(|_| HdError::InvalidKey)?;
    mac.update(&data);
    let i = mac.finalize().into_bytes();

    // IL must be a valid scalar: 0 < IL < n.
    let il = scalar_from_bytes32_modn(&i[..32])?;
    // ki = (IL + kpar) mod n — group-order arithmetic, not field arithmetic.
    let parent_scalar = scalar_from_bytes32_modn(&parent.private_key[..])?;
    let child_scalar = modn_add(&il, &parent_scalar);
    if child_scalar.iter().all(|&x| x == 0) {
        return Err(HdError::InvalidKey);
    }

    let mut chain = Zeroizing::new([0u8; 32]);
    chain.copy_from_slice(&i[32..]);
    // Serialized fingerprint = first 4 bytes of hash160(parent compressed pubkey).
    let id = hash160(&parent_pk);
    let mut fp = [0u8; 4];
    fp.copy_from_slice(&id[..4]);

    Ok(Xpriv {
        depth: parent.depth.saturating_add(1),
        fingerprint: fp,
        child_number: index,
        chain_code: chain,
        private_key: Zeroizing::new(child_scalar),
    })
}

fn scalar_from_bytes(bytes: &[u8]) -> Result<k256::Scalar, HdError> {
    use k256::elliptic_curve::PrimeField;
    k256::Scalar::from_repr(
        k256::FieldBytes::from(<[u8;32]>::try_from(bytes).map_err(|_| HdError::InvalidKey)?),
    )
    .into_option()
    .ok_or(HdError::InvalidKey)
}

/// Derive along a full path from a master node.
pub fn derive_path(master: &Xpriv, path: &str) -> Result<Xpriv, HdError> {
    let indices = parse_path(path)?;
    let mut node = Xpriv {
        depth: master.depth,
        fingerprint: master.fingerprint,
        child_number: master.child_number,
        chain_code: Zeroizing::new(*master.chain_code),
        private_key: Zeroizing::new(*master.private_key),
    };
    for i in indices {
        node = derive_private(&node, i)?;
    }
    Ok(node)
}

/// Serialize an extended key (xpub/xprv/ypub/zpub/...) with the given version.
pub fn serialize_xkey(
    depth: u8,
    fingerprint: &[u8; 4],
    child_number: u32,
    chain_code: &[u8; 32],
    key_data: &[u8],
    version: [u8; 4],
) -> Result<String, HdError> {
        let mut payload = Vec::with_capacity(78);
    payload.extend_from_slice(&version);
    payload.push(depth);
    payload.extend_from_slice(fingerprint);
    payload.extend_from_slice(&child_number.to_be_bytes());
    payload.extend_from_slice(chain_code);
    payload.extend_from_slice(key_data);
    payload.extend_from_slice(&Sha256::digest(Sha256::digest(&payload))[..4]);
    Ok(bs58::encode(&payload).into_string())
}

pub const XPRV_VERSION: [u8; 4] = [0x04, 0x88, 0xAD, 0xE4];
pub const XPUB_VERSION: [u8; 4] = [0x04, 0x88, 0xB2, 0x1E];
pub const YPRIV_VERSION: [u8; 4] = [0x04, 0x49, 0x4B, 0x43];
pub const YPUB_VERSION: [u8; 4] = [0x04, 0x49, 0x4B, 0x07];
pub const ZPRIV_VERSION: [u8; 4] = [0x04, 0xB2, 0x43, 0x0C];
pub const ZPUB_VERSION: [u8; 4] = [0x04, 0xB2, 0x47, 0x46];
pub const VPRIV_VERSION: [u8; 4] = [0x04, 0x57, 0x92, 0x48];
pub const VPUB_VERSION: [u8; 4] = [0x04, 0x57, 0x92, 0x21];

/// Serialize an Xpriv as xprv (or SLIP-132 variant via `version`).
pub fn serialize_xpriv(x: &Xpriv, version: [u8; 4]) -> Result<String, HdError> {
    let mut key = Zeroizing::new(Vec::with_capacity(33));
    key.push(0);
    key.extend_from_slice(&x.private_key[..]);
    serialize_xkey(
        x.depth,
        &x.fingerprint,
        x.child_number,
        &x.chain_code,
        &key,
        version,
    )
}

/// Serialize an Xpriv's public half as xpub (or SLIP-132 variant).
pub fn serialize_xpub_from_private(
    x: &Xpriv,
    version: [u8; 4],
) -> Result<(String, Xpub), HdError> {
    let pk = secret_to_pubkey(&x.private_key)?;
    // The serialized fingerprint is the parent's pubkey hash, already stored
    // in `x.fingerprint` by CKDpriv.
    let xpub = Xpub {
        depth: x.depth,
        fingerprint: x.fingerprint,
        child_number: x.child_number,
        chain_code: x.chain_code[..].try_into().unwrap_or([0; 32]),
        public_key: pk.clone(),
        version,
    };
    let s = serialize_xkey(
        xpub.depth,
        &xpub.fingerprint,
        xpub.child_number,
        &xpub.chain_code,
        &xpub.public_key,
        version,
    )?;
    Ok((s, xpub))
}

/// Serialize a standalone Xpub.
pub fn serialize_standalone_xpub(x: &Xpub) -> Result<String, HdError> {
    serialize_xkey(
        x.depth,
        &x.fingerprint,
        x.child_number,
        &x.chain_code,
        &x.public_key,
        x.version,
    )
}

/// BIP-32 public child derivation (CKDpub, non-hardened only).
pub fn derive_public(parent: &Xpub, index: u32) -> Result<Xpub, HdError> {
    if index & HARDENED != 0 {
        return Err(HdError::InvalidPath);
    }
    let mut data = Vec::with_capacity(37);
    data.extend_from_slice(&parent.public_key);
    data.extend_from_slice(&index.to_be_bytes());
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&parent.chain_code)
        .map_err(|_| HdError::InvalidKey)?;
    mac.update(&data);
    let i = mac.finalize().into_bytes();

    let il = scalar_from_bytes32_modn(&i[..32])?;
    let il_arr: [u8; 32] = il;
    let child_scalar = scalar_from_bytes(&il_arr)?;
    let parent_point = PublicKey::from_sec1_bytes(&parent.public_key)
        .map_err(|_| HdError::InvalidKey)?
        .to_projective();
    let child_point = (k256::ProjectivePoint::GENERATOR * child_scalar + parent_point)
        .to_affine();
    if bool::from(child_point.is_identity()) {
        return Err(HdError::PointAtInfinity);
    }
    let child_sec1 = child_point.to_sec1_point(true);
    let child_pk = child_sec1.as_bytes().to_vec();
    // Serialized fingerprint = hash160 of the *parent* pubkey.
    let id = hash160(&parent.public_key);
    let mut fp = [0u8; 4];
    fp.copy_from_slice(&id[..4]);

    let mut chain = [0u8; 32];
    chain.copy_from_slice(&i[32..]);
    Ok(Xpub {
        depth: parent.depth.saturating_add(1),
        fingerprint: fp,
        child_number: index,
        chain_code: chain,
        public_key: child_pk,
        version: parent.version,
    })
}

/// SLIP-0010 ed25519 child derivation (used for Solana `m/44'/501'/...`).
/// Returns the 32-byte ed25519 seed for the derived node.
pub fn slip10_ed25519_master(seed: &[u8]) -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), HdError> {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(b"ed25519 seed")
        .map_err(|_| HdError::InvalidSeed)?;
    mac.update(seed);
    let i = mac.finalize().into_bytes();
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&i[..32]);
    let mut chain = [0u8; 32];
    chain.copy_from_slice(&i[32..]);
    Ok((key, chain))
}

/// Derive an ed25519 child key (non-hardened or hardened) per SLIP-0010.
pub fn slip10_ed25519_derive(
    key: &[u8; 32],
    chain_code: &[u8; 32],
    index: u32,
) -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), HdError> {
    let hardened = index & HARDENED != 0;
    let mut data = Zeroizing::new(Vec::with_capacity(37));
    if hardened {
        data.push(0);
        data.extend_from_slice(key);
    } else {
        let pk = ed25519_pubkey(key)?;
        data.extend_from_slice(&pk);
    }
    data.extend_from_slice(&index.to_be_bytes());
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(chain_code)
        .map_err(|_| HdError::InvalidKey)?;
    mac.update(&data);
    let i = mac.finalize().into_bytes();
    let mut child = Zeroizing::new([0u8; 32]);
    child.copy_from_slice(&i[..32]);
    let mut cchain = [0u8; 32];
    cchain.copy_from_slice(&i[32..]);
    Ok((child, cchain))
}

pub fn ed25519_pubkey(seed: &[u8; 32]) -> Result<[u8; 32], HdError> {
    use ed25519_dalek::SigningKey;
    let sk = SigningKey::from_bytes(seed);
    Ok(sk.verifying_key().to_bytes())
}

/// Derive a Solana-style key along `m/44'/501'/0'/0'` using SLIP-0010.
pub fn derive_solana_key(seed: &[u8]) -> Result<([u8; 32], [u8; 32]), HdError> {
    let (k, cc) = slip10_ed25519_master(seed)?;
    let indices = [44 | HARDENED, 501 | HARDENED, HARDENED, 0];
    let mut key = k;
    let mut chain = cc;
    for &i in &indices {
        let (nk, nc) = slip10_ed25519_derive(&key, &chain, i)?;
        key = nk;
        chain = nc;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&key[..]);
    Ok((out, chain))
}

/// Convenience: derive the standard Ethereum address key
/// `m/44'/60'/0'/0/0` and return (address, compressed pubkey).
pub fn derive_evm_address(seed: &[u8]) -> Result<(String, [u8; 33]), HdError> {
    let master = master_from_seed(seed)?;
    let node = derive_path(&master, "m/44'/60'/0'/0/0")?;
    let pk = secret_to_pubkey(&node.private_key)?;
    let mut arr = [0u8; 33];
    arr.copy_from_slice(&pk[..33]);
    let addr = crate::evm::address_from_pubkey(&arr)?;
    Ok((addr, arr))
}

/// Convenience: derive the standard Bitcoin native-segwit key
/// `m/84'/0'/0'/0/0` and return (xprv string, xpub string, compressed pubkey).
pub fn derive_btc_keys(seed: &[u8]) -> Result<(String, String, [u8; 33]), HdError> {
    let master = master_from_seed(seed)?;
    let node = derive_path(&master, "m/84'/0'/0'/0/0")?;
    let (xpub, _) = serialize_xpub_from_private(&node, XPUB_VERSION)?;
    let xprv = serialize_xpriv(&node, XPRV_VERSION)?;
    let pk = secret_to_pubkey(&node.private_key)?;
    let mut arr = [0u8; 33];
    arr.copy_from_slice(&pk[..33]);
    Ok((xprv, xpub, arr))
}

/// Convenience: derive the standard Solana key `m/44'/501'/0'/0'`.
pub fn derive_solana_address(seed: &[u8]) -> Result<String, HdError> {
    let (key, _) = derive_solana_key(seed)?;
    let addr = crate::solana::address_from_seed(&key)?;
    Ok(addr.to_string())
}
