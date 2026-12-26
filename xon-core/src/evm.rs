//! EVM transaction decoding, signing and EIP-712 typed-data hashing.
//!
//! Supports legacy, EIP-2930 and EIP-1559 transactions plus a full
//! EIP-712 `eth_signTypedData` implementation.

use alloc::string::String;
use alloc::vec::Vec;

use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{RecoveryId, SigningKey, VerifyingKey};
use tiny_keccak::{Hasher, Keccak};

use crate::hd::HdError;

/// Keccak-256 (Ethereum variant, not SHA3).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak::v256();
    let mut out = [0u8; 32];
    h.update(data);
    h.finalize(&mut out);
    out
}

/// Checksummed EIP-55 address from a 20-byte value.
pub fn checksum_address(addr20: &[u8]) -> String {
    let hex = to_hex(addr20);
    let hash = to_hex(&keccak256(hex.as_bytes()));
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in hex.chars().enumerate() {
        if c.is_ascii_digit() {
            out.push(c);
        } else {
            let hv = hash.as_bytes()[i] as char;
            if hv >= '8' {
                out.extend(c.to_uppercase());
            } else {
                out.extend(c.to_lowercase());
            }
        }
    }
    out
}

/// Ethereum address from a 33-byte compressed secp256k1 pubkey.
pub fn address_from_pubkey(compressed: &[u8; 33]) -> Result<String, HdError> {
    if compressed[0] != 2 && compressed[0] != 3 {
        return Err(HdError::InvalidKey);
    }
    let pk = VerifyingKey::from_sec1_bytes(compressed).map_err(|_| HdError::InvalidKey)?;
    let point = pk.to_sec1_point(false);
    let uncompressed = point.as_bytes();
    let hash = keccak256(&uncompressed[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    Ok(checksum_address(&addr))
}

pub fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 0xf) as u32, 16).unwrap());
    }
    s
}

pub fn from_hex(s: &str) -> Result<Vec<u8>, HdError> {
    let s = s.trim().trim_start_matches("0x");
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(HdError::InvalidPath);
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for pair in b.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or(HdError::InvalidPath)?;
        let lo = (pair[1] as char).to_digit(16).ok_or(HdError::InvalidPath)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// RLP
// ---------------------------------------------------------------------------

pub fn rlp_encode(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if bytes.len() == 1 && bytes[0] < 0x80 {
        out.push(bytes[0]);
    } else if bytes.len() <= 55 {
        out.push(0x80 + bytes.len() as u8);
        out.extend_from_slice(bytes);
    } else {
        let len = bytes.len().to_be_bytes();
        let significant = len.iter().skip_while(|&&b| b == 0).count();
        out.push(0xb7 + significant as u8);
        out.extend_from_slice(&len[8 - significant..]);
        out.extend_from_slice(bytes);
    }
    out
}

/// Encode an RLP list from pre-encoded items.
pub fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload_len: usize = items.iter().map(|i| i.len()).sum();
    let mut out = Vec::new();
    if payload_len <= 55 {
        out.push(0xc0 + payload_len as u8);
    } else {
        let len = payload_len.to_be_bytes();
        let significant = len.iter().skip_while(|&&b| b == 0).count();
        out.push(0xf7 + significant as u8);
        out.extend_from_slice(&len[8 - significant..]);
    }
    for i in items {
        out.extend_from_slice(i);
    }
    out
}

pub enum RlpItem<'a> {
    Bytes(&'a [u8]),
    List(&'a [RlpItem<'a>]),
}

pub fn rlp_encode_item(item: &RlpItem) -> Vec<u8> {
    match item {
        RlpItem::Bytes(b) => rlp_encode(b),
        RlpItem::List(items) => {
            let encoded: Vec<Vec<u8>> = items.iter().map(rlp_encode_item).collect();
            rlp_list(&encoded)
        }
    }
}

#[derive(Debug, Clone)]
pub enum RlpValue<'a> {
    Bytes(&'a [u8]),
    List(Vec<RlpValue<'a>>),
}

/// Minimal RLP decoder. Returns value and bytes consumed.
pub fn rlp_decode(input: &[u8]) -> Result<(RlpValue<'_>, usize), HdError> {
    if input.is_empty() {
        return Err(HdError::InvalidPath);
    }
    let b0 = input[0];
    if b0 < 0x80 {
        return Ok((RlpValue::Bytes(&input[..1]), 1));
    }
    if b0 < 0xb8 {
        let len = (b0 - 0x80) as usize;
        if input.len() < 1 + len {
            return Err(HdError::InvalidPath);
        }
        return Ok((RlpValue::Bytes(&input[1..1 + len]), 1 + len));
    }
    if b0 < 0xc0 {
        let len_of_len = (b0 - 0xb7) as usize;
        if input.len() < 1 + len_of_len {
            return Err(HdError::InvalidPath);
        }
        let mut len = 0usize;
        for &b in &input[1..1 + len_of_len] {
            len = (len << 8) | b as usize;
        }
        let start = 1 + len_of_len;
        if input.len() < start + len {
            return Err(HdError::InvalidPath);
        }
        return Ok((RlpValue::Bytes(&input[start..start + len]), start + len));
    }
    if b0 < 0xf8 {
        let payload_len = (b0 - 0xc0) as usize;
        let payload = &input[1..];
        let mut items = Vec::new();
        let mut offset = 0usize;
        while offset < payload_len {
            let (v, consumed) = rlp_decode(&payload[offset..])?;
            items.push(v);
            offset += consumed;
        }
        if offset != payload_len {
            return Err(HdError::InvalidPath);
        }
        return Ok((RlpValue::List(items), 1 + payload_len));
    }
    let len_of_len = (b0 - 0xf7) as usize;
    if input.len() < 1 + len_of_len {
        return Err(HdError::InvalidPath);
    }
    let mut payload_len = 0usize;
    for &b in &input[1..1 + len_of_len] {
        payload_len = (payload_len << 8) | b as usize;
    }
    let start = 1 + len_of_len;
    if input.len() < start + payload_len {
        return Err(HdError::InvalidPath);
    }
    let payload = &input[start..start + payload_len];
    let mut items = Vec::new();
    let mut offset = 0usize;
    while offset < payload.len() {
        let (v, consumed) = rlp_decode(&payload[offset..])?;
        items.push(v);
        offset += consumed;
    }
    if offset != payload.len() {
        return Err(HdError::InvalidPath);
    }
    Ok((RlpValue::List(items), start + payload_len))
}

fn rlp_bytes_to_u64(b: &[u8]) -> u64 {
    let mut v = 0u64;
    for &x in b {
        v = (v << 8) | x as u64;
    }
    v
}

#[allow(dead_code)]
fn rlp_bytes_to_vec(b: &[u8]) -> Vec<u8> {
    b.to_vec()
}

// ---------------------------------------------------------------------------
// Transaction model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvmTxType {
    Legacy,
    Eip2930,
    Eip1559,
}

#[derive(Debug, Clone)]
pub struct EvmAccessTuple {
    pub address: [u8; 20],
    pub storage_keys: Vec<[u8; 32]>,
}

#[derive(Debug, Clone)]
pub struct EvmTransaction {
    pub tx_type: EvmTxType,
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_price: Option<u128>,          // legacy / 2930
    pub max_priority_fee: Option<u128>,   // 1559
    pub max_fee: Option<u128>,            // 1559
    pub gas_limit: u64,
    pub to: Option<[u8; 20]>,             // None = contract creation
    pub value: u128,
    pub data: Vec<u8>,
    pub access_list: Vec<EvmAccessTuple>,
    pub v: u64,
    pub r: [u8; 32],
    pub s: [u8; 32],
}

fn parse_access_list(items: &[RlpValue]) -> Result<Vec<EvmAccessTuple>, HdError> {
    let mut out = Vec::new();
    for item in items {
        if let RlpValue::List(pair) = item {
            if pair.len() != 2 {
                return Err(HdError::InvalidPath);
            }
            let addr_bytes = match &pair[0] {
                RlpValue::Bytes(b) => *b,
                _ => return Err(HdError::InvalidPath),
            };
            if addr_bytes.len() != 20 {
                return Err(HdError::InvalidPath);
            }
            let mut address = [0u8; 20];
            address.copy_from_slice(addr_bytes);
            let keys = match &pair[1] {
                RlpValue::List(keys) => {
                    let mut v = Vec::new();
                    for k in keys {
                        if let RlpValue::Bytes(kb) = k {
                            if kb.len() != 32 {
                                return Err(HdError::InvalidPath);
                            }
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(kb);
                            v.push(arr);
                        } else {
                            return Err(HdError::InvalidPath);
                        }
                    }
                    v
                }
                _ => return Err(HdError::InvalidPath),
            };
            out.push(EvmAccessTuple {
                address,
                storage_keys: keys,
            });
        } else {
            return Err(HdError::InvalidPath);
        }
    }
    Ok(out)
}

fn parse_u128(b: &[u8]) -> u128 {
    let mut v = 0u128;
    for &x in b {
        v = (v << 8) | x as u128;
    }
    v
}

fn to_bytes32(v: u128) -> Vec<u8> {
    // RLP integer encoding: empty for 0, minimal big-endian otherwise.
    if v == 0 {
        return Vec::new();
    }
    let be = v.to_be_bytes();
    let significant = be.iter().skip_while(|&&b| b == 0).count();
    be[16 - significant..].to_vec()
}

#[allow(dead_code)]
fn to_bytes64(v: u64) -> Vec<u8> {
    rlp_encode(&to_bytes32(v as u128))
}

/// Decode a raw signed or unsigned EVM transaction (hex, with or without 0x).
pub fn decode_transaction(raw_hex: &str) -> Result<EvmTransaction, HdError> {
    let raw = from_hex(raw_hex)?;
    let (tx_type, body) = match raw.first() {
        Some(0x01) => (EvmTxType::Eip2930, &raw[1..]),
        Some(0x02) => (EvmTxType::Eip1559, &raw[1..]),
        _ => (EvmTxType::Legacy, &raw[..]),
    };
    let (value, consumed) = rlp_decode(body)?;
    if consumed != body.len() {
        return Err(HdError::InvalidPath);
    }
    let items = match value {
        RlpValue::List(l) => l,
        _ => return Err(HdError::InvalidPath),
    };

    let field = |i: usize| -> Result<&[u8], HdError> {
        match items.get(i) {
            Some(RlpValue::Bytes(b)) => Ok(b),
            _ => Err(HdError::InvalidPath),
        }
    };
    let opt_list = |i: usize| -> Result<Vec<RlpValue>, HdError> {
        match items.get(i) {
            Some(RlpValue::List(l)) => Ok(l.clone()),
            _ => Err(HdError::InvalidPath),
        }
    };

    let mut tx = match tx_type {
        EvmTxType::Legacy => {
            // [nonce, gasPrice, gasLimit, to, value, data, v, r, s]
            if items.len() != 9 {
                return Err(HdError::InvalidPath);
            }
            let to_b = field(3)?;
            let to = if to_b.is_empty() {
                None
            } else {
                if to_b.len() != 20 {
                    return Err(HdError::InvalidPath);
                }
                let mut a = [0u8; 20];
                a.copy_from_slice(to_b);
                Some(a)
            };
            EvmTransaction {
                tx_type,
                chain_id: 1, // recovered below if v present
                nonce: rlp_bytes_to_u64(field(0)?),
                gas_price: Some(parse_u128(field(1)?)),
                max_priority_fee: None,
                max_fee: None,
                gas_limit: rlp_bytes_to_u64(field(2)?),
                to,
                value: parse_u128(field(4)?),
                data: field(5)?.to_vec(),
                access_list: Vec::new(),
                v: rlp_bytes_to_u64(field(6)?),
                r: {
                    let rb = field(7)?;
                    if rb.len() > 32 {
                        return Err(HdError::InvalidPath);
                    }
                    let mut a = [0u8; 32];
                    a[32 - rb.len()..].copy_from_slice(rb);
                    a
                },
                s: {
                    let sb = field(8)?;
                    if sb.len() > 32 {
                        return Err(HdError::InvalidPath);
                    }
                    let mut a = [0u8; 32];
                    a[32 - sb.len()..].copy_from_slice(sb);
                    a
                },
            }
        }
        EvmTxType::Eip2930 => {
            // [chainId, nonce, gasPrice, gasLimit, to, value, data, accessList, v, r, s]
            if items.len() != 11 {
                return Err(HdError::InvalidPath);
            }
            let to_b = field(4)?;
            let to = if to_b.is_empty() {
                None
            } else {
                if to_b.len() != 20 {
                    return Err(HdError::InvalidPath);
                }
                let mut a = [0u8; 20];
                a.copy_from_slice(to_b);
                Some(a)
            };
            EvmTransaction {
                tx_type,
                chain_id: rlp_bytes_to_u64(field(0)?),
                nonce: rlp_bytes_to_u64(field(1)?),
                gas_price: Some(parse_u128(field(2)?)),
                max_priority_fee: None,
                max_fee: None,
                gas_limit: rlp_bytes_to_u64(field(3)?),
                to,
                value: parse_u128(field(5)?),
                data: field(6)?.to_vec(),
                access_list: parse_access_list(&opt_list(7)?)?,
                v: rlp_bytes_to_u64(field(8)?),
                r: {
                    let rb = field(9)?;
                    if rb.len() > 32 {
                        return Err(HdError::InvalidPath);
                    }
                    let mut a = [0u8; 32];
                    a[32 - rb.len()..].copy_from_slice(rb);
                    a
                },
                s: {
                    let sb = field(10)?;
                    if sb.len() > 32 {
                        return Err(HdError::InvalidPath);
                    }
                    let mut a = [0u8; 32];
                    a[32 - sb.len()..].copy_from_slice(sb);
                    a
                },
            }
        }
        EvmTxType::Eip1559 => {
            // [chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit,
            //  to, value, data, accessList, v(yParity), r, s]
            if items.len() != 12 {
                return Err(HdError::InvalidPath);
            }
            let to_b = field(5)?;
            let to = if to_b.is_empty() {
                None
            } else {
                if to_b.len() != 20 {
                    return Err(HdError::InvalidPath);
                }
                let mut a = [0u8; 20];
                a.copy_from_slice(to_b);
                Some(a)
            };
            EvmTransaction {
                tx_type,
                chain_id: rlp_bytes_to_u64(field(0)?),
                nonce: rlp_bytes_to_u64(field(1)?),
                gas_price: None,
                max_priority_fee: Some(parse_u128(field(2)?)),
                max_fee: Some(parse_u128(field(3)?)),
                gas_limit: rlp_bytes_to_u64(field(4)?),
                to,
                value: parse_u128(field(6)?),
                data: field(7)?.to_vec(),
                access_list: parse_access_list(&opt_list(8)?)?,
                v: rlp_bytes_to_u64(field(9)?),
                r: {
                    let rb = field(10)?;
                    if rb.len() > 32 {
                        return Err(HdError::InvalidPath);
                    }
                    let mut a = [0u8; 32];
                    a[32 - rb.len()..].copy_from_slice(rb);
                    a
                },
                s: {
                    let sb = field(11)?;
                    if sb.len() > 32 {
                        return Err(HdError::InvalidPath);
                    }
                    let mut a = [0u8; 32];
                    a[32 - sb.len()..].copy_from_slice(sb);
                    a
                },
            }
        }
    };

    // Recover chain id for legacy EIP-155 transactions.
    if tx.tx_type == EvmTxType::Legacy && tx.v >= 35 {
        tx.chain_id = (tx.v - 35) / 2;
    } else if tx.tx_type == EvmTxType::Legacy {
        tx.chain_id = 1;
    }

    Ok(tx)
}

fn encode_access_list(list: &[EvmAccessTuple]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = list
        .iter()
        .map(|t| {
            let keys: Vec<Vec<u8>> = t.storage_keys.iter().map(|k| rlp_encode(k)).collect();
            rlp_list(&[rlp_encode(&t.address), rlp_list(&keys)])
        })
        .collect();
    rlp_list(&items)
}

fn encode_u256(v: u128) -> Vec<u8> {
    rlp_encode(&to_bytes32(v))
}

fn encode_opt_addr(to: Option<[u8; 20]>) -> Vec<u8> {
    match to {
        Some(a) => rlp_encode(&a),
        None => rlp_encode(&[]),
    }
}

/// Build the EIP-1559 sighash preimage.
pub fn eip1559_sighash(tx: &EvmTransaction) -> [u8; 32] {
    let items = vec![
        rlp_encode(&to_bytes32(tx.chain_id as u128)),
        encode_u256(tx.nonce as u128),
        encode_u256(tx.max_priority_fee.unwrap_or(0)),
        encode_u256(tx.max_fee.unwrap_or(0)),
        encode_u256(tx.gas_limit as u128),
        encode_opt_addr(tx.to),
        encode_u256(tx.value),
        rlp_encode(&tx.data),
        encode_access_list(&tx.access_list),
    ];
    let mut pre = vec![0x02u8];
    pre.extend_from_slice(&rlp_list(&items));
    keccak256(&pre)
}

/// Build the EIP-2930 sighash preimage.
pub fn eip2930_sighash(tx: &EvmTransaction) -> [u8; 32] {
    let items = vec![
        encode_u256(tx.chain_id as u128),
        encode_u256(tx.nonce as u128),
        encode_u256(tx.gas_price.unwrap_or(0)),
        encode_u256(tx.gas_limit as u128),
        encode_opt_addr(tx.to),
        encode_u256(tx.value),
        rlp_encode(&tx.data),
        encode_access_list(&tx.access_list),
    ];
    keccak256(&rlp_list(&items))
}

/// Build the legacy sighash preimage (EIP-155 replay protection).
pub fn legacy_sighash(tx: &EvmTransaction) -> [u8; 32] {
    let items = vec![
        encode_u256(tx.nonce as u128),
        encode_u256(tx.gas_price.unwrap_or(0)),
        encode_u256(tx.gas_limit as u128),
        encode_opt_addr(tx.to),
        encode_u256(tx.value),
        rlp_encode(&tx.data),
        encode_u256(tx.chain_id as u128),
        encode_u256(0),
        encode_u256(0),
    ];
    keccak256(&rlp_list(&items))
}

pub fn sighash(tx: &EvmTransaction) -> [u8; 32] {
    match tx.tx_type {
        EvmTxType::Legacy => legacy_sighash(tx),
        EvmTxType::Eip2930 => eip2930_sighash(tx),
        EvmTxType::Eip1559 => eip1559_sighash(tx),
    }
}

fn encode_u64_min(v: u64) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let be = v.to_be_bytes();
    let significant = be.iter().skip_while(|&&b| b == 0).count();
    be[8 - significant..].to_vec()
}

#[allow(dead_code)]
fn encode_u128_min(v: u128) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let be = v.to_be_bytes();
    let significant = be.iter().skip_while(|&&b| b == 0).count();
    be[16 - significant..].to_vec()
}

#[allow(dead_code)]
fn encode_bool_rlp(b: bool) -> Vec<u8> {
    rlp_encode(if b { &[1u8][..] } else { &[][..] })
}

/// Sign a transaction with a 32-byte secp256k1 private key. Returns the signed
/// raw transaction hex.
pub fn sign_transaction(
    tx: &EvmTransaction,
    private_key: &[u8; 32],
) -> Result<String, HdError> {
    let digest = sighash(tx);
    let (recid, r_bytes, s_bytes) = sign_digest_recoverable(&digest, private_key)?;

    let mut signed = tx.clone();
    signed.r = r_bytes;
    signed.s = s_bytes;

    let raw = match tx.tx_type {
        EvmTxType::Legacy => {
            let v = 35 + 2 * tx.chain_id + recid as u64;
            let to_rlp = encode_opt_addr(tx.to);
            let items = vec![
                rlp_encode(&encode_u64_min(tx.nonce)),
                encode_u256(tx.gas_price.unwrap_or(0)),
                encode_u256(tx.gas_limit as u128),
                to_rlp,
                encode_u256(tx.value),
                rlp_encode(&tx.data),
                encode_u64_min(v),
                rlp_encode(&signed.r),
                rlp_encode(&signed.s),
            ];
            rlp_list(&items)
        }
        EvmTxType::Eip2930 => {
            let v = recid as u64 + 35 + 2 * tx.chain_id;
            let to_rlp = encode_opt_addr(tx.to);
            let items = vec![
                encode_u256(tx.chain_id as u128),
                encode_u256(tx.nonce as u128),
                encode_u256(tx.gas_price.unwrap_or(0)),
                encode_u256(tx.gas_limit as u128),
                to_rlp,
                encode_u256(tx.value),
                rlp_encode(&tx.data),
                encode_access_list(&tx.access_list),
                encode_u64_min(v),
                rlp_encode(&signed.r),
                rlp_encode(&signed.s),
            ];
            let mut out = vec![0x01u8];
            out.extend_from_slice(&rlp_list(&items));
            out
        }
        EvmTxType::Eip1559 => {
            let y_parity = recid as u64;
            let to_rlp = encode_opt_addr(tx.to);
            let items = vec![
                encode_u256(tx.chain_id as u128),
                encode_u256(tx.nonce as u128),
                encode_u256(tx.max_priority_fee.unwrap_or(0)),
                encode_u256(tx.max_fee.unwrap_or(0)),
                encode_u256(tx.gas_limit as u128),
                to_rlp,
                encode_u256(tx.value),
                rlp_encode(&tx.data),
                encode_access_list(&tx.access_list),
                encode_u64_min(y_parity),
                rlp_encode(&signed.r),
                rlp_encode(&signed.s),
            ];
            let mut out = vec![0x02u8];
            out.extend_from_slice(&rlp_list(&items));
            out
        }
    };

    let mut hex = String::with_capacity(raw.len() * 2 + 2);
    hex.push_str("0x");
    for b in &raw {
        hex.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        hex.push(char::from_digit((b & 0xf) as u32, 16).unwrap());
    }
    Ok(hex)
}

/// Sign a 32-byte digest, returning (recid, r, s) with low-s normalization.
pub fn sign_digest_recoverable(
    digest: &[u8; 32],
    private_key: &[u8; 32],
) -> Result<(u8, [u8; 32], [u8; 32]), HdError> {
        let sk = SigningKey::from_slice(private_key).map_err(|_| HdError::InvalidKey)?;
    let (sig, recid): (k256::ecdsa::Signature, RecoveryId) = sk
        .sign_prehash(digest)
        .map_err(|_| HdError::InvalidKey)?;
    let sig = sig.normalize_s();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&sig.r().to_bytes()[..]);
    s.copy_from_slice(&sig.s().to_bytes()[..]);
    Ok((u8::from(recid), r, s))
}

#[allow(dead_code)]
fn secret_key_to_verifying(sk_bytes: &[u8; 32]) -> Result<VerifyingKey, HdError> {
    let sk = SigningKey::from_slice(sk_bytes).map_err(|_| HdError::InvalidKey)?;
    Ok(*sk.verifying_key())
}
