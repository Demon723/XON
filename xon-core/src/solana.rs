//! Solana: ed25519 transaction signing with Durable Nonce awareness.

use alloc::string::String;
use alloc::vec::Vec;

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use sha2::Digest;

use crate::hd::HdError;

/// System program id index within a transaction's account keys is resolved by
/// comparing against this well-known address.
pub const SYSTEM_PROGRAM: &str = "11111111111111111111111111111111";
/// SPL Token program.
pub const TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
/// Token-2022 program.
pub const TOKEN_2022_PROGRAM: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
/// Associated Token program.
pub const ATA_PROGRAM: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

pub fn address_from_seed(seed32: &[u8; 32]) -> Result<String, HdError> {
    let sk = SigningKey::from_bytes(seed32);
    let pk = sk.verifying_key().to_bytes();
    Ok(bs58::encode(pk).into_string())
}

pub fn pubkey_from_seed(seed32: &[u8; 32]) -> [u8; 32] {
    let sk = SigningKey::from_bytes(seed32);
    sk.verifying_key().to_bytes()
}

pub fn sign_message(seed32: &[u8; 32], msg: &[u8]) -> Result<[u8; 64], HdError> {
    let sk = SigningKey::from_bytes(seed32);
    Ok(sk.sign(msg).to_bytes())
}

fn read_compact_u16(b: &[u8], pos: &mut usize) -> Result<usize, HdError> {
    if *pos >= b.len() {
        return Err(HdError::InvalidPath);
    }
    let first = b[*pos];
    *pos += 1;
    match first {
        0..=0x7f => Ok(first as usize),
        0x80..=0xbf => {
            if *pos + 1 > b.len() { return Err(HdError::InvalidPath); }
            let v = ((first & 0x3f) as usize) << 8 | b[*pos] as usize;
            *pos += 1;
            Ok(v)
        }
        0xc0..=0xff => {
            if *pos + 2 > b.len() { return Err(HdError::InvalidPath); }
            let v = ((first & 0x1f) as usize) << 16
                | (b[*pos] as usize) << 8
                | b[*pos + 1] as usize;
            *pos += 2;
            Ok(v)
        }
    }
}

fn write_compact_u16(n: usize) -> Vec<u8> {
    if n <= 0x7f {
        vec![n as u8]
    } else if n <= 0x3fff {
        vec![0x80 | ((n >> 8) as u8), (n & 0xff) as u8]
    } else {
        vec![
            0xc0 | ((n >> 16) as u8),
            ((n >> 8) & 0xff) as u8,
            (n & 0xff) as u8,
        ]
    }
}

#[derive(Debug, Clone)]
pub struct SolanaInstruction {
    pub program_id_index: u8,
    pub accounts: Vec<u8>,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SolanaMessage {
    pub header: [u8; 3],
    pub account_keys: Vec<[u8; 32]>,
    pub recent_blockhash: [u8; 32],
    pub instructions: Vec<SolanaInstruction>,
}

#[derive(Debug, Clone)]
pub struct SolanaTx {
    pub signatures: Vec<[u8; 64]>,
    pub message: SolanaMessage,
    pub raw_message: Vec<u8>,
}

pub fn parse_transaction(raw: &[u8]) -> Result<SolanaTx, HdError> {
    let mut pos = 0usize;
    let nsigs = read_compact_u16(raw, &mut pos)?;
    if nsigs > 16 {
        return Err(HdError::InvalidPath);
    }
    let mut signatures = Vec::with_capacity(nsigs);
    for _ in 0..nsigs {
        if pos + 64 > raw.len() { return Err(HdError::InvalidPath); }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&raw[pos..pos + 64]);
        pos += 64;
        signatures.push(sig);
    }
    if pos >= raw.len() { return Err(HdError::InvalidPath); }
    let message_start = pos;
    let message = parse_message(&raw[pos..])?;
    let raw_message = raw[message_start..].to_vec();
    Ok(SolanaTx {
        signatures,
        message,
        raw_message,
    })
}

pub fn parse_message(b: &[u8]) -> Result<SolanaMessage, HdError> {
    if b.len() < 3 { return Err(HdError::InvalidPath); }
    let header = [b[0], b[1], b[2]];
    let mut pos = 3usize;
    let nkeys = read_compact_u16(b, &mut pos)?;
    if nkeys > 64 { return Err(HdError::InvalidPath); }
    let mut account_keys = Vec::with_capacity(nkeys);
    for _ in 0..nkeys {
        if pos + 32 > b.len() { return Err(HdError::InvalidPath); }
        let mut k = [0u8; 32];
        k.copy_from_slice(&b[pos..pos + 32]);
        pos += 32;
        account_keys.push(k);
    }
    if pos + 32 > b.len() { return Err(HdError::InvalidPath); }
    let mut recent_blockhash = [0u8; 32];
    recent_blockhash.copy_from_slice(&b[pos..pos + 32]);
    pos += 32;
    let ninstr = read_compact_u16(b, &mut pos)?;
    if ninstr > 64 { return Err(HdError::InvalidPath); }
    let mut instructions = Vec::with_capacity(ninstr);
    for _ in 0..ninstr {
        if pos >= b.len() { return Err(HdError::InvalidPath); }
        let program_id_index = b[pos];
        pos += 1;
        let nacc = read_compact_u16(b, &mut pos)?;
        if nacc > 64 { return Err(HdError::InvalidPath); }
        if pos + nacc > b.len() { return Err(HdError::InvalidPath); }
        let accounts = b[pos..pos + nacc].to_vec();
        pos += nacc;
        let dlen = read_compact_u16(b, &mut pos)?;
        if pos + dlen > b.len() { return Err(HdError::InvalidPath); }
        let data = b[pos..pos + dlen].to_vec();
        pos += dlen;
        instructions.push(SolanaInstruction {
            program_id_index,
            accounts,
            data,
        });
    }
    Ok(SolanaMessage {
        header,
        account_keys,
        recent_blockhash,
        instructions,
    })
}

fn key_to_base58(k: &[u8; 32]) -> String {
    bs58::encode(k).into_string()
}

/// Detect Solana Durable Nonce usage.
///
/// A durable-nonce transaction contains a SystemProgram
/// `AdvanceNonceAccount` instruction (instruction data = u32 LE 4 followed by
/// the nonce account pubkey and the durable nonce blockhash). The recent
/// blockhash slot is then populated by that nonce account, so the tx never
/// expires after ~60s.
#[derive(Debug, Clone)]
pub struct NonceInfo {
    /// Account key index of the nonce account.
    pub nonce_account_index: usize,
    /// The durable nonce value (base58).
    pub nonce_value: String,
}

pub fn detect_durable_nonce(tx: &SolanaTx) -> Option<NonceInfo> {
    let system_id = bs58::decode(SYSTEM_PROGRAM).into_vec().ok()?;
    let system_id_arr: [u8; 32] = system_id.as_slice().try_into().ok()?;
    for ix in &tx.message.instructions {
        let pidx = ix.program_id_index as usize;
        if pidx >= tx.message.account_keys.len() {
            continue;
        }
        if tx.message.account_keys[pidx] != system_id_arr {
            continue;
        }
        // SystemProgram instruction data starts with u32 LE discriminator.
        if ix.data.len() >= 4 {
            let disc = u32::from_le_bytes([ix.data[0], ix.data[1], ix.data[2], ix.data[3]]);
            // AdvanceNonceAccount = 4
            if disc == 4 {
                // data = [4-byte ix][32-byte nonce account][32-byte nonce blockhash]
                if ix.data.len() >= 4 + 32 + 32 {
                    let mut nonce_acct = [0u8; 32];
                    nonce_acct.copy_from_slice(&ix.data[4..36]);
                    // find index in account_keys
                    let idx = tx
                        .message
                        .account_keys
                        .iter()
                        .position(|k| k == &nonce_acct)
                        .unwrap_or(usize::MAX);
                    let mut nonce_val = [0u8; 32];
                    nonce_val.copy_from_slice(&ix.data[36..68]);
                    return Some(NonceInfo {
                        nonce_account_index: idx,
                        nonce_value: key_to_base58(&nonce_val),
                    });
                }
            }
        }
    }
    None
}

/// Sign a Solana transaction message with an ed25519 seed.
/// Places the signature in the first required-signature slot whose account
/// key matches the derived pubkey. Returns the full signed transaction.
pub fn sign_transaction(
    tx: &SolanaTx,
    seed32: &[u8; 32],
) -> Result<Vec<u8>, HdError> {
    let sk = SigningKey::from_bytes(seed32);
    let vk = sk.verifying_key();
    let pk_bytes = vk.to_bytes();

    let nreq = tx.message.header[0] as usize;
    let mut sig_slot = None;
    for i in 0..nreq.min(tx.message.account_keys.len()) {
        if tx.message.account_keys[i] == pk_bytes {
            sig_slot = Some(i);
            break;
        }
    }
    let slot = sig_slot.ok_or(HdError::InvalidKey)?;
    // The signature vector order corresponds to account_keys[0..nreq].
    // slot is the account-key index which equals signature index for the
    // first nreq signers (fee payer first).
    let sig = sk.sign(&tx.raw_message).to_bytes();

    let mut out = Vec::with_capacity(tx.raw_message.len() + 64);
    // Re-serialize: signatures compactvec then raw message bytes.
    let total_sigs = tx.signatures.len();
    out.extend_from_slice(&write_compact_u16(total_sigs));
    for (i, s) in tx.signatures.iter().enumerate() {
        if i == slot {
            out.extend_from_slice(&sig);
        } else {
            out.extend_from_slice(s);
        }
    }
    out.extend_from_slice(&tx.raw_message);
    Ok(out)
}

/// Build a minimal Solana transfer instruction message for testing /
/// watch-only flows (SystemProgram transfer).
pub fn system_transfer_message(
    from: &[u8; 32],
    to: &[u8; 32],
    lamports: u64,
    blockhash: &[u8; 32],
) -> SolanaMessage {
    // SystemProgram transfer instruction data: u32 LE 2 || lamports u64 LE
    let mut data = Vec::with_capacity(12);
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&lamports.to_le_bytes());
    SolanaMessage {
        header: [1, 0, 1], // 1 required sig, 0 readonly signed, 1 readonly unsigned
        account_keys: vec![*from, *to, system_program_key()],
        recent_blockhash: *blockhash,
        instructions: vec![SolanaInstruction {
            program_id_index: 2,
            accounts: vec![0, 1],
            data,
        }],
    }
}

fn system_program_key() -> [u8; 32] {
    bs58::decode(SYSTEM_PROGRAM).into_vec().unwrap().as_slice().try_into().unwrap()
}

/// Serialize a SolanaMessage into the raw message bytes (without signatures).
pub fn serialize_message(m: &SolanaMessage) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&m.header);
    out.extend_from_slice(&write_compact_u16(m.account_keys.len()));
    for k in &m.account_keys {
        out.extend_from_slice(k);
    }
    out.extend_from_slice(&m.recent_blockhash);
    out.extend_from_slice(&write_compact_u16(m.instructions.len()));
    for ix in &m.instructions {
        out.push(ix.program_id_index);
        out.extend_from_slice(&write_compact_u16(ix.accounts.len()));
        out.extend_from_slice(&ix.accounts);
        out.extend_from_slice(&write_compact_u16(ix.data.len()));
        out.extend_from_slice(&ix.data);
    }
    out
}

/// Convenience: parse transaction from base64 (common QR encoding).
pub fn parse_transaction_base64(b64: &str) -> Result<SolanaTx, HdError> {
    use base64::Engine;
    let data = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| HdError::InvalidPath)?;
    parse_transaction(&data)
}

pub fn verifying_key_bytes(seed32: &[u8; 32]) -> [u8; 32] {
    pubkey_from_seed(seed32)
}

pub fn verify_signature(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let vk = match VerifyingKey::from_bytes(pk) {
        Ok(v) => v,
        Err(_) => return false,
    };
    use ed25519_dalek::Verifier;
    vk.verify(msg, &ed25519_dalek::Signature::from_bytes(sig))
        .is_ok()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let h = sha2::Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h);
    out
}
