//! Offline transaction decoder and risk analyzer.
//!
//! Translates raw transaction bytes into human-readable summaries and
//! `XonRiskLevel` warnings *before* biometric unlock. Also verifies signed
//! offline registry updates carrying the `XON-ABI-V1` header.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::evm::{self, EvmTransaction, RlpValue};
use crate::solana::{self, SolanaTx};
use crate::seed::ABI_HEADER;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum XonRiskLevel {
    Safe = 0,
    Caution = 1,
    Warning = 2,
    Critical = 3,
}

impl XonRiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            XonRiskLevel::Safe => "safe",
            XonRiskLevel::Caution => "caution",
            XonRiskLevel::Warning => "warning",
            XonRiskLevel::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone)]
pub struct XonRisk {
    pub level: XonRiskLevel,
    /// Short machine-ish codes, e.g. "unlimited_approval".
    pub code: String,
    /// Human readable explanation for the verification card.
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct DecodedAction {
    /// "transfer" | "approve" | "contract_call" | "contract_creation" | ...
    pub kind: String,
    pub description: String,
    /// Destination address (checksummed) if applicable.
    pub to_address: Option<String>,
    /// Amount in human units when known (wei/sat/lamports handled by caller).
    pub amount_raw: Option<String>,
    /// Token symbol when decoded from registry, e.g. "USDC".
    pub token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DecodedTransaction {
    pub chain: String,
    pub actions: Vec<DecodedAction>,
    pub risks: Vec<XonRisk>,
    pub level: XonRiskLevel,
    /// Whether the tx uses a Solana durable nonce (never expires).
    pub durable_nonce: bool,
}

// ---------------------------------------------------------------------------
// Address-poisoning guard
// ---------------------------------------------------------------------------

/// Format an address for the verification card: first 6 + "…" + last 6.
pub fn poison_format_address(addr: &str) -> String {
    let clean = addr.trim_start_matches("0x");
    if clean.len() <= 12 {
        return addr.to_string();
    }
    let head: String = clean.chars().take(6).collect();
    let tail: String = clean.chars().rev().take(6).collect::<String>().chars().rev().collect();
    alloc::format!("{}…{}", head, tail)
}

/// Check whether `candidate` matches any known address under
/// case-insensitive / prefix-tolerant comparison. Returns true on match.
pub fn is_known_address(candidate: &str, known: &[String]) -> bool {
    let c = candidate.trim_start_matches("0x").to_lowercase();
    known.iter().any(|k| {
        let kk = k.trim_start_matches("0x").to_lowercase();
        kk == c || c.starts_with(&kk) || kk.starts_with(&c)
    })
}

// ---------------------------------------------------------------------------
// EVM calldata decoding
// ---------------------------------------------------------------------------

#[allow(dead_code)]
struct SelectorInfo {
    selector: [u8; 4],
    name: &'static str,
    signature: &'static str,
    risk: Option<&'static str>,
}

const SELECTORS: &[SelectorInfo] = &[
    SelectorInfo { selector: [0xa9, 0x05, 0x9c, 0xbb], name: "transfer", signature: "transfer(address,uint256)", risk: None },
    SelectorInfo { selector: [0x09, 0x5e, 0xa7, 0xb3], name: "approve", signature: "approve(address,uint256)", risk: Some("approval") },
    SelectorInfo { selector: [0x23, 0xb8, 0x72, 0xdd], name: "transferFrom", signature: "transferFrom(address,address,uint256)", risk: None },
    SelectorInfo { selector: [0xa2, 0x2c, 0xb4, 0x65], name: "setApprovalForAll", signature: "setApprovalForAll(address,bool)", risk: Some("nft_approval") },
    SelectorInfo { selector: [0xd5, 0x05, 0xac, 0xcf], name: "permit", signature: "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)", risk: Some("permit") },
    SelectorInfo { selector: [0x38, 0xed, 0x17, 0x39], name: "swapExactETHForTokens", signature: "swapExactETHForTokens(uint256,address[],address,uint256)", risk: None },
    SelectorInfo { selector: [0x7f, 0xf3, 0x6a, 0xb5], name: "swapExactETHForTokensSupportingFee", signature: "swapExactETHForTokens(uint256,address[],address,uint256)", risk: None },
    SelectorInfo { selector: [0x18, 0xcb, 0xaf, 0xe5], name: "swapExactTokensForETH", signature: "swapExactTokensForETH(uint256,uint256,address[],address,uint256)", risk: None },
    SelectorInfo { selector: [0xfb, 0x3b, 0xdb, 0x41], name: "swapETHForExactTokens", signature: "swapETHForExactTokens(uint256,address[],address,uint256)", risk: None },
    SelectorInfo { selector: [0x5c, 0x11, 0xd7, 0x95], name: "swapExactTokensForTokens", signature: "swapExactTokensForTokens(uint256,uint256,address[],address[],address,uint256)", risk: None },
    SelectorInfo { selector: [0x41, 0xff, 0xf8, 0x70], name: "exactInputSingle", signature: "exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))", risk: None },
    SelectorInfo { selector: [0x04, 0xe4, 0x5a, 0xaf], name: "exactOutputSingle", signature: "exactOutputSingle((address,address,uint24,address,uint256,uint256,uint160))", risk: None },
    SelectorInfo { selector: [0x12, 0x25, 0xf3, 0xa9], name: "supply", signature: "supply(address,uint256)", risk: None },
    SelectorInfo { selector: [0xdb, 0x00, 0x6a, 0x75], name: "redeem", signature: "redeem(uint256)", risk: None },
    SelectorInfo { selector: [0x6e, 0x55, 0x36, 0x94], name: "deposit", signature: "deposit()", risk: None },
    SelectorInfo { selector: [0x2e, 0x1a, 0x7d, 0x4d], name: "withdraw", signature: "withdraw(uint256)", risk: None },
    SelectorInfo { selector: [0x01, 0xff, 0x40, 0x9e], name: "uniswapV3SwapCallback", signature: "uniswapV3SwapCallback(int256,int256,bytes)", risk: None },
    SelectorInfo { selector: [0xfa, 0x46, 0x1e, 0x33], name: "uniswapV3Swap", signature: "swap((address,bool,int256,uint160,bytes))", risk: None },
    SelectorInfo { selector: [0x04, 0x82, 0x52, 0xf6], name: "liquidationCall", signature: "liquidationCall(address,address,address,uint256,bool)", risk: Some("liquidation") },
    SelectorInfo { selector: [0x9d, 0x8e, 0x94, 0x1e], name: "flashLoan", signature: "flashLoan(address,address[],uint256[],uint256[],address,bytes,uint16)", risk: Some("flashloan") },
];

const MAX_UINT256: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

fn decode_u256_word(data: &[u8], offset: usize) -> Option<(String, String)> {
    // 32-byte word at offset -> hex + decimal-ish trimmed
    if offset + 32 > data.len() {
        return None;
    }
    let word = &data[offset..offset + 32];
    let hex = evm::to_hex(word);
    let trimmed = hex.trim_start_matches('0');
    let dec = if trimmed.is_empty() {
        "0".to_string()
    } else {
        // parse as u128 if fits else return hex
        match u128::from_str_radix(trimmed, 16) {
            Ok(v) => v.to_string(),
            Err(_) => hex.clone(),
        }
    };
    Some((dec, hex))
}

fn decode_address_word(data: &[u8], offset: usize) -> Option<String> {
    if offset + 32 > data.len() {
        return None;
    }
    let word = &data[offset..offset + 32];
    if word[..12].iter().any(|&b| b != 0) {
        return None;
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&word[12..]);
    Some(evm::checksum_address(&addr))
}

/// Decode EVM calldata into actions + risks.
pub fn analyze_evm_calldata(
    tx: &EvmTransaction,
    known_addresses: &[String],
) -> (Vec<DecodedAction>, Vec<XonRisk>) {
    let mut actions = Vec::new();
    let mut risks = Vec::new();
    let data = &tx.data;

    if data.len() >= 4 {
        let sel = [data[0], data[1], data[2], data[3]];
        if let Some(info) = SELECTORS.iter().find(|s| s.selector == sel) {
            let args = &data[4..];
            match info.name {
                "transfer" => {
                    let to = decode_address_word(args, 0);
                    let amount = decode_u256_word(args, 32);
                    actions.push(DecodedAction {
                        kind: "token_transfer".into(),
                        description: alloc::format!("Transfer {} tokens to {}", amount.as_ref().map(|a| a.0.clone()).unwrap_or_default(), to.clone().unwrap_or_default()),
                        to_address: to.clone(),
                        amount_raw: amount.map(|a| a.0),
                        token: None,
                    });
                    poison_check(to.as_deref(), known_addresses, &mut risks);
                }
                "transferFrom" => {
                    let to = decode_address_word(args, 32);
                    let amount = decode_u256_word(args, 64);
                    actions.push(DecodedAction {
                        kind: "token_transfer_from".into(),
                        description: alloc::format!("TransferFrom tokens to {}", to.clone().unwrap_or_default()),
                        to_address: to.clone(),
                        amount_raw: amount.map(|a| a.0),
                        token: None,
                    });
                    poison_check(to.as_deref(), known_addresses, &mut risks);
                }
                "approve" => {
                    let spender = decode_address_word(args, 0);
                    let amount = decode_u256_word(args, 32);
                    let unlimited = amount
                        .as_ref()
                        .map(|(_, hex)| hex.eq_ignore_ascii_case(MAX_UINT256))
                        .unwrap_or(false);
                    actions.push(DecodedAction {
                        kind: "token_approve".into(),
                        description: alloc::format!(
                            "Approve {} to spend {}",
                            spender.clone().unwrap_or_default(),
                            if unlimited { "UNLIMITED".into() } else { amount.as_ref().map(|a| a.0.clone()).unwrap_or_default() }
                        ),
                        to_address: spender.clone(),
                        amount_raw: amount.map(|a| a.0),
                        token: None,
                    });
                    if unlimited {
                        risks.push(XonRisk {
                            level: XonRiskLevel::Critical,
                            code: "unlimited_approval".into(),
                            message: "Unlimited token approval — spender can drain your entire balance of this token.".into(),
                        });
                    } else {
                        risks.push(XonRisk {
                            level: XonRiskLevel::Caution,
                            code: "approval".into(),
                            message: "Token approval granted. Verify the spender address.".into(),
                        });
                    }
                }
                "setApprovalForAll" => {
                    let operator = decode_address_word(args, 0);
                    // ABI bool is a right-aligned 32-byte word.
                    let approved = args
                        .get(32..64)
                        .map(|w| w.iter().any(|&b| b != 0))
                        .unwrap_or(false);
                    actions.push(DecodedAction {
                        kind: "nft_set_approval_for_all".into(),
                        description: alloc::format!(
                            "NFT setApprovalForAll({}) for {}",
                            if approved { "true" } else { "false" },
                            operator.clone().unwrap_or_default()
                        ),
                        to_address: operator.clone(),
                        amount_raw: None,
                        token: None,
                    });
                    if approved {
                        risks.push(XonRisk {
                            level: XonRiskLevel::Critical,
                            code: "nft_approval_for_all".into(),
                            message: "Approving ALL your NFTs to an operator — they can transfer every NFT you own.".into(),
                        });
                    }
                }
                "permit" => {
                    actions.push(DecodedAction {
                        kind: "permit".into(),
                        description: "ERC-2612 permit signature authorization".into(),
                        to_address: None,
                        amount_raw: None,
                        token: None,
                    });
                    risks.push(XonRisk {
                        level: XonRiskLevel::Warning,
                        code: "permit".into(),
                        message: "Permit grants an allowance without a transaction — verify owner, spender and deadline.".into(),
                    });
                }
                _ => {
                    actions.push(DecodedAction {
                        kind: info.name.into(),
                        description: alloc::format!("Contract call: {}", info.signature),
                        to_address: tx.to.map(|a| evm::checksum_address(&a)),
                        amount_raw: None,
                        token: None,
                    });
                }
            }
        } else {
            actions.push(DecodedAction {
                kind: "unknown_call".into(),
                description: alloc::format!("Unknown contract call (selector 0x{})", evm::to_hex(&data[..4])),
                to_address: tx.to.map(|a| evm::checksum_address(&a)),
                amount_raw: None,
                token: None,
            });
            risks.push(XonRisk {
                level: XonRiskLevel::Caution,
                code: "unknown_selector".into(),
                message: "Unrecognized function selector — decode offline via registry update.".into(),
            });
        }
    } else {
        actions.push(DecodedAction {
            kind: if tx.to.is_some() { "transfer".into() } else { "contract_creation".into() },
            description: if tx.to.is_some() {
                alloc::format!("Send {} wei to {}", tx.value, tx.to.map(|a| evm::checksum_address(&a)).unwrap_or_default())
            } else {
                "Deploy contract".into()
            },
            to_address: tx.to.map(|a| evm::checksum_address(&a)),
            amount_raw: Some(tx.value.to_string()),
            token: None,
        });
    }

    // Poisoning guard on the tx destination itself.
    if let Some(to) = tx.to {
        poison_check(Some(&evm::checksum_address(&to)), known_addresses, &mut risks);
    }
    // Contract creation is always at least a caution.
    if tx.to.is_none() && !tx.data.is_empty() {
        risks.push(XonRisk {
            level: XonRiskLevel::Warning,
            code: "contract_creation".into(),
            message: "Contract creation — bytecode cannot be fully verified offline.".into(),
        });
    }

    (actions, risks)
}

fn poison_check(addr: Option<&str>, known: &[String], risks: &mut Vec<XonRisk>) {
    if let Some(a) = addr {
        if !is_known_address(a, known) {
            risks.push(XonRisk {
                level: XonRiskLevel::Warning,
                code: "unknown_address".into(),
                message: alloc::format!(
                    "Destination {} is not in your address book — check for address poisoning (first/last characters).",
                    poison_format_address(a)
                ),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Solana instruction decoding
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SolInstructionSummary {
    pub program: String,
    pub kind: String,
    pub description: String,
}

pub fn analyze_solana(tx: &SolanaTx, known_addresses: &[String]) -> (Vec<DecodedAction>, Vec<XonRisk>, bool) {
    let mut actions = Vec::new();
    let mut risks = Vec::new();
    let durable = solana::detect_durable_nonce(tx).is_some();

    for ix in &tx.message.instructions {
        let pidx = ix.program_id_index as usize;
        let program_id = tx
            .message
            .account_keys
            .get(pidx)
            .map(key_to_base58_str)
            .unwrap_or_default();
        let summary = match program_id.as_str() {
            solana::SYSTEM_PROGRAM => decode_system_ix(&ix.data, &program_id, tx),
            solana::TOKEN_PROGRAM | solana::TOKEN_2022_PROGRAM => decode_token_ix(&ix.data, &program_id, tx),
            solana::ATA_PROGRAM => SolInstructionSummary {
                program: program_id.clone(),
                kind: "create_associated_token_account".into(),
                description: "Create Associated Token Account".into(),
            },
            _ => SolInstructionSummary {
                program: program_id.clone(),
                kind: "unknown_program".into(),
                description: alloc::format!("Instruction to program {}", program_id),
            },
        };
        actions.push(DecodedAction {
            kind: summary.kind.clone(),
            description: summary.description.clone(),
            to_address: ix.accounts.first().map(|&i| {
                tx.message.account_keys.get(i as usize).map(key_to_base58_str).unwrap_or_default()
            }),
            amount_raw: token_amount_hint(&ix.data),
            token: None,
        });
        if summary.kind == "set_authority" {
            risks.push(XonRisk {
                level: XonRiskLevel::Critical,
                code: "set_authority".into(),
                message: "SetAuthority transfers control of the token account — verify the new authority carefully.".into(),
            });
        }
        if summary.kind == "approve" {
            risks.push(XonRisk {
                level: XonRiskLevel::Warning,
                code: "spl_approve".into(),
                message: "Delegation approval granted on SPL token account.".into(),
            });
        }
    }

    // Poison check on first non-signer destination account.
    let nreq = tx.message.header[0] as usize;
    for k in tx.message.account_keys.iter().skip(nreq) {
        let addr = key_to_base58_str(k);
        if !is_known_address(&addr, known_addresses) {
            risks.push(XonRisk {
                level: XonRiskLevel::Caution,
                code: "unknown_recipient".into(),
                message: alloc::format!(
                    "Recipient {}… is not in your address book.",
                    poison_format_address(&addr)
                ),
            });
            break;
        }
    }

    if durable {
        actions.insert(0, DecodedAction {
            kind: "durable_nonce".into(),
            description: "Durable nonce transaction — will not expire".into(),
            to_address: None,
            amount_raw: None,
            token: None,
        });
    }

    (actions, risks, durable)
}

fn key_to_base58_str(k: &[u8; 32]) -> String {
    bs58::encode(k).into_string()
}

fn token_amount_hint(data: &[u8]) -> Option<String> {
    // SPL Transfer/TransferChecked: amount is u64 LE at offset 1 or 9.
    if data.len() >= 9 {
        let n = u64::from_le_bytes(data[1..9].try_into().ok()?);
        if n > 0 {
            return Some(n.to_string());
        }
    }
    if data.len() >= 17 {
        let n = u64::from_le_bytes(data[9..17].try_into().ok()?);
        if n > 0 {
            return Some(n.to_string());
        }
    }
    None
}

fn decode_system_ix(data: &[u8], program: &str, _tx: &SolanaTx) -> SolInstructionSummary {
    let kind = if data.len() >= 4 {
        match u32::from_le_bytes([data[0], data[1], data[2], data[3]]) {
            0 => "create_account",
            1 => "assign",
            2 => "transfer",
            3 => "create_account_with_seed",
            4 => "advance_nonce",
            8 => "withdraw_nonce",
            9 => "initialize_nonce",
            10 => "authorize_nonce",
            _ => "system_instruction",
        }
    } else {
        "system_instruction"
    };
    let description = match kind {
        "transfer" => "System transfer (SOL)",
        "advance_nonce" => "Advance durable nonce account",
        "create_account" => "Create new account",
        _ => "System program instruction",
    };
    SolInstructionSummary {
        program: program.into(),
        kind: kind.into(),
        description: description.into(),
    }
}

// SPL Token instruction discriminators (u8):
// 0 InitializeMint, 1 InitializeAccount, 2 InitializeMultisig, 3 Transfer,
// 4 Approve, 5 Revoke, 6 SetAuthority, 7 MintTo, 8 Burn, 9 CloseAccount,
// 10 FreezeAccount, 11 ThawAccount, 12 TransferChecked, 13 ApproveChecked,
// 14 MintToChecked, 15 BurnChecked, 16 InitializeAccount2, 17 SyncNative,
// 18 InitializeAccount3, 19 InitializeMultisig2, 20 InitializeMint2,
// 21 GetAccountDataSize, 22 InitializeImmutableOwner, 23 AmountToUiAmount,
// 24 UiAmountToAmount, 25 InitializeMintCloseAuthority, 26 TransferFeeExtension...
fn decode_token_ix(data: &[u8], program: &str, _tx: &SolanaTx) -> SolInstructionSummary {
    let disc = data.first().copied().unwrap_or(0xff);
    let (kind, desc) = match disc {
        3 => ("transfer", "SPL Token transfer"),
        12 => ("transfer_checked", "SPL Token transfer (checked decimals)"),
        4 => ("approve", "SPL Token approve delegate"),
        13 => ("approve_checked", "SPL Token approve delegate (checked)"),
        6 => ("set_authority", "SPL Token SetAuthority — changes account owner/delegate/mint/freeze authority"),
        7 => ("mint_to", "SPL Token mintTo"),
        14 => ("mint_to_checked", "SPL Token mintTo (checked)"),
        8 => ("burn", "SPL Token burn"),
        15 => ("burn_checked", "SPL Token burn (checked)"),
        9 => ("close_account", "SPL Token close account"),
        10 => ("freeze_account", "SPL Token freeze account"),
        11 => ("thaw_account", "SPL Token thaw account"),
        16 => ("initialize_account", "SPL Token initialize account"),
        17 => ("sync_native", "SPL Token sync native (wrap SOL)"),
        18 => ("initialize_account3", "SPL Token initialize account"),
        19 => ("initialize_multisig", "SPL Token initialize multisig"),
        20 => ("initialize_mint", "SPL Token initialize mint"),
        25 => ("initialize_mint_close_authority", "SPL Token initialize mint close authority"),
        26 => ("transfer_fee_extension", "Token-2022 transfer fee extension"),
        31 => ("confidential_transfer", "Token-2022 confidential transfer"),
        35 => ("withdraw_extracted_account", "Token-2022 withdraw extracted"),
        _ => ("token_instruction", "SPL Token / Token-2022 instruction"),
    };
    SolInstructionSummary {
        program: program.into(),
        kind: kind.into(),
        description: desc.into(),
    }
}

// ---------------------------------------------------------------------------
// Top-level analysis
// ---------------------------------------------------------------------------

pub fn analyze_evm(tx: &EvmTransaction, known: &[String]) -> DecodedTransaction {
    let (actions, risks) = analyze_evm_calldata(tx, known);
    let level = risks.iter().map(|r| r.level).max().unwrap_or(XonRiskLevel::Safe);
    DecodedTransaction {
        chain: "ethereum".into(),
        actions,
        risks,
        level,
        durable_nonce: false,
    }
}

pub fn analyze_solana_tx(tx: &SolanaTx, known: &[String]) -> DecodedTransaction {
    let (actions, risks, durable) = analyze_solana(tx, known);
    let level = risks.iter().map(|r| r.level).max().unwrap_or(XonRiskLevel::Safe);
    DecodedTransaction {
        chain: "solana".into(),
        actions,
        risks,
        level,
        durable_nonce: durable,
    }
}

// ---------------------------------------------------------------------------
// Signed offline registry updates (XON-ABI-V1)
// ---------------------------------------------------------------------------

/// Ed25519 public key of the XON developer release key.
/// This MUST be pinned at build time; registry updates are only accepted when
/// signed by this key.
pub const XON_REGISTRY_PUBKEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x0f, 0x3c, 0x5c, 0xc8, 0x0f,
    0x1f, 0x1b, 0x72, 0xb5, 0x0a, 0x3e, 0x2c, 0xb1,
    0x0f, 0x08, 0x86, 0xe3, 0xe9, 0x5e, 0xef, 0xf1,
    0x27, 0x27, 0x50, 0x04, 0xf8, 0xaf, 0x64, 0x5e,
];

/// Verify a registry update payload.
///
/// `payload` must begin with the ASCII `XON-ABI-V1` header followed by the
/// CBOR/JSON registry body. `signature` is a 64-byte Ed25519 signature over
/// the ENTIRE payload (header included). Verification uses the pinned
/// developer key — this is what keeps registry updates safe across the air gap.
pub fn verify_registry_update(payload: &[u8], signature: &[u8; 64]) -> bool {
    if !payload.starts_with(ABI_HEADER.as_bytes()) {
        return false;
    }
    let vk = match VerifyingKey::from_bytes(&XON_REGISTRY_PUBKEY) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let sig = Signature::from_bytes(signature);
    vk.verify(payload, &sig).is_ok()
}

/// Encode a registry update for signing (developer side / tests).
/// Returns (payload_with_header, signature) given a secret key.
/// Test/helper for producing signed registry payloads.
#[doc(hidden)]
pub fn sign_registry_update_for_test(
    secret: &[u8; 32],
    body: &[u8],
) -> (Vec<u8>, [u8; 64]) {
    use ed25519_dalek::Signer;
    let mut payload = ABI_HEADER.as_bytes().to_vec();
    payload.extend_from_slice(body);
    let sk = ed25519_dalek::SigningKey::from_bytes(secret);
    let sig = sk.sign(&payload);
    (payload, sig.to_bytes())
}

// silence unused import warnings for items used only in tests/ffi
#[allow(dead_code)]
fn _touch(_: &RlpValue) {}
