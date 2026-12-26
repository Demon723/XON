//! Clear-Signing 2.0 asset-flow analysis.
//!
//! Classifies a decoded transaction into a directional asset flow
//! (send / swap / approval / NFT / contract call / authority change) with
//! structured asset amounts, protocol attribution and network fee — the data
//! behind the visual verification card.

use alloc::string::{String, ToString};

use crate::bitcoin::Psbt;
use crate::evm::EvmTransaction;
use crate::solana::SolanaTx;
use crate::{evm, solana};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowKind {
    Send,
    Swap,
    TokenApproval,
    NftTransfer,
    ContractCall,
    AuthorityChange,
}

impl FlowKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FlowKind::Send => "send",
            FlowKind::Swap => "swap",
            FlowKind::TokenApproval => "token_approval",
            FlowKind::NftTransfer => "nft_transfer",
            FlowKind::ContractCall => "contract_call",
            FlowKind::AuthorityChange => "authority_change",
        }
    }
}

/// One side of the flow (what leaves / what arrives).
#[derive(Debug, Clone)]
pub struct AssetAmount {
    pub symbol: String,
    /// Raw integer amount (wei / lamports / satoshis) as decimal string.
    pub amount_raw: String,
    /// Human-formatted amount, e.g. "1.50". Empty when raw is "0"/unknown.
    pub formatted: String,
    /// Contract/mint address when the asset is a token.
    pub contract: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AssetFlow {
    pub kind: FlowKind,
    pub outgoing: Option<AssetAmount>,
    pub incoming: Option<AssetAmount>,
    /// e.g. "Uniswap V3", "Jupiter", "Aave", "OpenSea".
    pub protocol_name: Option<String>,
    /// e.g. "Ethereum", "Bitcoin", "Solana".
    pub network_badge: String,
    /// Network fee in native units, e.g. "0.0012 ETH".
    pub network_fee: Option<String>,
}

// ---------------------------------------------------------------------------
// Token / protocol metadata
// ---------------------------------------------------------------------------

/// (symbol, decimals) for well-known contracts, keyed by lowercase address.
fn token_meta(contract: &str) -> Option<(&'static str, u8)> {
    let c = contract.trim_start_matches("0x").to_lowercase();
    Some(match c.as_str() {
        // Ethereum mainnet
        "a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48" => ("USDC", 6),
        "dac17f958d2ee523a2206206994597c13d831ec7" => ("USDT", 6),
        "c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2" => ("WETH", 18),
        "2260fac5e5542a773aa44fbcfedf7c193bc2c599" => ("WBTC", 8),
        "6b175474e89094c44da98b954eedeac495271d0f" => ("DAI", 18),
        "514910771af9ca656af840dff83e8264ecf986ca" => ("LINK", 18),
        "1f9840a85d5af5bf1d1762f925bdaddc4201f984" => ("UNI", 18),
        "7fc66500c84a76ad7e9c93437bfc5ac33e2ddae9" => ("AAVE", 18),
        "95ad61b0a150d79219dcf64e1e6cc01f0b64c4ce" => ("SHIB", 18),
        "6982508145454ce325ddbe47a25d4ec3d2311933" => ("PEPE", 18),
        // Arbitrum
        "af88d065e77c8cc2239327c5edb3a432268e5831" => ("USDC.e", 6),
        "fd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9" => ("USDT", 6),
        "82af49447d8a07e3bd95bd0d56f35241523fbab1" => ("WETH", 18),
        // Base
        "833589fcd6edb6e08f4c7c32d4f71b54bda02913" => ("USDC", 6),
        // Polygon
        "3c499c542cef5e3811e1192ce70d8cc03d5c3359" => ("USDC.e", 6),
        "2791bca1f2de4661ed88a30c99a7a9449aa84174" => ("USDC", 6),
        "7ceb23fd6bc0add59e62ac25578270cff1b9f619" => ("WETH", 18),
        _ => return None,
    })
}

fn token_asset(contract: &str, raw: Option<String>) -> Option<AssetAmount> {
    let (sym, dec) = token_meta(contract)?;
    let raw = raw.unwrap_or_else(|| "0".into());
    Some(AssetAmount {
        symbol: sym.into(),
        formatted: format_units(&raw, dec as u32),
        amount_raw: raw,
        contract: Some(contract.to_string()),
    })
}

fn native_asset(symbol: &str, decimals: u32, raw: &str, contract: Option<String>) -> AssetAmount {
    AssetAmount {
        symbol: symbol.into(),
        formatted: format_units(raw, decimals),
        amount_raw: raw.to_string(),
        contract,
    }
}

/// Format a raw integer string with `decimals` decimal places, trimming
/// trailing zeros. No floating point — string math only.
pub fn format_units(raw: &str, decimals: u32) -> String {
    let digits = raw.trim_start_matches('0');
    if digits.is_empty() {
        return "0".into();
    }
    let padded = if digits.len() <= decimals as usize {
        let mut s = alloc::string::String::with_capacity(decimals as usize + 1);
        for _ in 0..(decimals as usize - digits.len()) {
            s.push('0');
        }
        s.push_str(digits);
        s
    } else {
        digits.to_string()
    };
    let (int_part, frac_part) = padded.split_at(padded.len() - decimals as usize);
    let int_part = if int_part.is_empty() { "0" } else { int_part };
    let frac = frac_part.trim_end_matches('0');
    if frac.is_empty() {
        int_part.to_string()
    } else {
        alloc::format!("{}.{}", int_part, frac)
    }
}

/// Well-known DeFi / marketplace contract → protocol display name.
fn protocol_name(addr_lower: &str) -> Option<&'static str> {
    let a = addr_lower.trim_start_matches("0x");
    Some(match a {
        // Uniswap
        "7a250d5630b4cf539739df2c5dacb4c659f2488d" => "Uniswap V2",
        "e592427a0aece92de3edee1f18e0157c05861564" => "Uniswap V3",
        "68b3465833fb72a70ecdf485e0e4c7bd8665fc45" => "Uniswap V3",
        "1a0a18ac4becddbd6389559687d1a73d8927e416" => "Uniswap V3",
        // SushiSwap
        "d9e1ce17f2641f24ae83637ab66a2cca9c378b9f" => "SushiSwap",
        // 1inch / aggregators
        "1111111254eeb25477b68fb85ed929f73a960582" => "1inch",
        "c92e8bdf79f0507f65a392b0ab4667716bfe0110" => "CoW Swap",
        "def171fe48cf0115b1d46b88dc3d62348a73d021" => "Paraswap",
        // Aave
        "87870bca3f3fd6335c3f4ce8392d69350b4fa4e2" => "Aave V3",
        "b50201558b00496a145fe76f7424749656e32635" => "Compound V3",
        // OpenSea / NFT marketplaces
        "00000000006c3852cbef3e08e8df289169ede581" => "OpenSea Seaport",
        "00000000000001ad428e4906ae43d8f9852d0dd6" => "Blur",
        // Curve
        "8301ae4fc9c624d1d396cbdaa1ed877821d7c511" => "Curve",
        "bebc44782c7db0a1a60cb6fe97d0b483032ff1c7" => "Curve",
        _ => return None,
    })
}

fn addr_lower(tx_to: Option<[u8; 20]>) -> Option<String> {
    tx_to.map(|a| evm::to_hex(&a).to_lowercase())
}

// ---------------------------------------------------------------------------
// EVM flow
// ---------------------------------------------------------------------------

const SWAP_SELECTORS: &[[u8; 4]] = &[
    [0x38, 0xed, 0x17, 0x39], // swapExactETHForTokens
    [0x7f, 0xf3, 0x6a, 0xb5], // swapExactETHForTokensSupportingFee
    [0x18, 0xcb, 0xaf, 0xe5], // swapExactTokensForETH
    [0xfb, 0x3b, 0xdb, 0x41], // swapETHForExactTokens
    [0x5c, 0x11, 0xd7, 0x95], // swapExactTokensForTokens
    [0x41, 0xff, 0xf8, 0x70], // exactInputSingle (V3)
    [0x04, 0xe4, 0x5a, 0xaf], // exactOutputSingle (V3)
    [0xdb, 0x3e, 0x21, 0x91], // exactInput (V3 multicall-ish)
];

fn evm_fee(tx: &EvmTransaction) -> Option<String> {
    let price = tx.gas_price.or(tx.max_fee)?;
    let fee = (tx.gas_limit as u128).saturating_mul(price);
    Some(alloc::format!("{} ETH", format_units(&fee.to_string(), 18)))
}

pub fn evm_flow(tx: &EvmTransaction) -> AssetFlow {
    let to_lower = addr_lower(tx.to);
    let protocol = to_lower.as_deref().and_then(protocol_name).map(String::from);
    let fee = evm_fee(tx);
    let mut flow = AssetFlow {
        kind: FlowKind::ContractCall,
        outgoing: None,
        incoming: None,
        protocol_name: protocol.clone(),
        network_badge: "Ethereum".into(),
        network_fee: fee,
    };

    let data = &tx.data;
    let has_value = tx.value > 0;

    if data.len() < 4 {
        if has_value {
            flow.kind = FlowKind::Send;
            flow.outgoing = Some(native_asset("ETH", 18, &tx.value.to_string(), None));
        } else if tx.to.is_some() {
            flow.kind = FlowKind::Send;
            flow.outgoing = Some(native_asset("ETH", 18, "0", None));
        }
        return flow;
    }

    let sel = [data[0], data[1], data[2], data[3]];
    let is_swap = SWAP_SELECTORS.contains(&sel);

    if is_swap {
        flow.kind = FlowKind::Swap;
        if has_value {
            flow.outgoing = Some(native_asset("ETH", 18, &tx.value.to_string(), None));
        }
        return flow;
    }

    // Known ERC-20 selectors (match decoder.rs SELECTORS order).
    match sel {
        [0xa9, 0x05, 0x9c, 0xbb] => {
            // transfer(address,uint256)
            flow.kind = FlowKind::Send;
            if let Some(to) = to_lower.clone() {
                let amt = decoder_amount_word(&data[4..], 32);
                let contract = tx.to.map(|a| evm::checksum_address(&a)).unwrap_or(to.clone());
                flow.outgoing = token_asset(&contract, amt.clone());
                if flow.outgoing.is_none() {
                    flow.outgoing = Some(AssetAmount {
                        symbol: "TOKEN".into(),
                        formatted: String::new(),
                        amount_raw: amt.unwrap_or_else(|| "0".into()),
                        contract: Some(contract.clone()),
                    });
                }
            }
        }
        [0x09, 0x5e, 0xa7, 0xb3] | [0xd5, 0x05, 0xac, 0xcf] => {
            // approve / permit → token approval
            flow.kind = FlowKind::TokenApproval;
            if let Some(to) = to_lower.clone() {
                let amt = decoder_amount_word(&data[4..], 32);
                let contract = tx.to.map(|a| evm::checksum_address(&a)).unwrap_or(to.clone());
                flow.outgoing = token_asset(&contract, amt.clone()).or_else(|| {
                    Some(AssetAmount {
                        symbol: "TOKEN".into(),
                        formatted: String::new(),
                        amount_raw: amt.unwrap_or_else(|| "0".into()),
                        contract: Some(contract.clone()),
                    })
                });
            }
        }
        [0xa2, 0x2c, 0xb4, 0x65] => {
            // setApprovalForAll → NFT control grant
            flow.kind = FlowKind::NftTransfer;
        }
        [0x48, 0x2f, 0xd4, 0x30] => {
            // mint(...) style calls on NFT contracts — leave contract call
        }
        _ => {}
    }

    if flow.kind == FlowKind::ContractCall {
        // Plain value transfer to a contract/EOA with calldata = contract call.
        if has_value && tx.to.is_some() {
            flow.outgoing = Some(native_asset("ETH", 18, &tx.value.to_string(), None));
        }
    }
    flow
}

fn decoder_amount_word(args: &[u8], offset: usize) -> Option<String> {
    if offset + 32 > args.len() {
        return None;
    }
    let word = &args[offset..offset + 32];
    let trimmed = evm::to_hex(word).trim_start_matches('0').to_string();
    Some(if trimmed.is_empty() { "0".into() } else { trimmed })
}

// ---------------------------------------------------------------------------
// Solana flow
// ---------------------------------------------------------------------------

const JUPITER_PROGRAM: &str = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4";
const RAYDIUM_AMM: &str = "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8";
const ORCA_WHIRLPOOL: &str = "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc";
const LIFINITY: &str = "EewxydAPCCVuNEyrWN68n7v7p4W3VbFk7p9a4nMcpE";
const METEORA_DLMM: &str = "LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo";

fn sol_program_name(id: &str) -> Option<&'static str> {
    Some(match id {
        JUPITER_PROGRAM => "Jupiter",
        RAYDIUM_AMM => "Raydium",
        ORCA_WHIRLPOOL => "Orca Whirlpool",
        LIFINITY => "Lifinity",
        METEORA_DLMM => "Meteora DLMM",
        _ => return None,
    })
}

fn solana_fee(tx: &SolanaTx) -> Option<String> {
    // Base fee: 5000 lamports per required signature.
    let n = tx.message.header[0] as u64; // num_required_signatures
    let lamports = 5000u64.saturating_mul(n);
    Some(alloc::format!("{} SOL", format_units(&lamports.to_string(), 9)))
}

fn u64_le(data: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(off..off + 8)?.try_into().ok()?))
}

pub fn solana_flow(tx: &SolanaTx) -> AssetFlow {
    let mut flow = AssetFlow {
        kind: FlowKind::ContractCall,
        outgoing: None,
        incoming: None,
        protocol_name: None,
        network_badge: "Solana".into(),
        network_fee: solana_fee(tx),
    };

    for ix in &tx.message.instructions {
        let pidx = ix.program_id_index as usize;
        let pid = tx
            .message
            .account_keys
            .get(pidx)
            .map(|k| bs58::encode(k).into_string())
            .unwrap_or_default();

        // DEX program → swap (highest priority classification).
        if let Some(name) = sol_program_name(&pid) {
            flow.kind = FlowKind::Swap;
            flow.protocol_name = Some(name.into());
            continue;
        }

        match pid.as_str() {
            solana::SYSTEM_PROGRAM => {
                // SystemInstruction::Transfer = u32 LE 2, then u64 lamports.
                if ix.data.len() >= 12
                    && u32::from_le_bytes(ix.data[..4].try_into().unwrap_or([0; 4])) == 2
                {
                    let lamports = u64_le(&ix.data, 4).unwrap_or(0);
                    if lamports > 0 && flow.outgoing.is_none() {
                        flow.kind = FlowKind::Send;
                        flow.outgoing = Some(native_asset(
                            "SOL",
                            9,
                            &lamports.to_string(),
                            None,
                        ));
                    }
                }
            }
            solana::TOKEN_PROGRAM | solana::TOKEN_2022_PROGRAM => {
                let disc = ix.data.first().copied().unwrap_or(0xff);
                match disc {
                    3 | 12 => {
                        // Transfer / TransferChecked
                        if flow.outgoing.is_none() {
                            flow.kind = FlowKind::Send;
                            let amt = if disc == 12 {
                                u64_le(&ix.data, 1).map(|v| v.to_string())
                            } else {
                                u64_le(&ix.data, 1).map(|v| v.to_string())
                            };
                            flow.outgoing = Some(AssetAmount {
                                symbol: "SPL".into(),
                                formatted: String::new(),
                                amount_raw: amt.unwrap_or_else(|| "0".into()),
                                contract: None,
                            });
                        }
                    }
                    4 | 13 => {
                        if flow.kind == FlowKind::ContractCall {
                            flow.kind = FlowKind::TokenApproval;
                        }
                    }
                    6 => {
                        flow.kind = FlowKind::AuthorityChange;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    // If only approvals/authority changes were seen keep that classification.
    flow
}

// ---------------------------------------------------------------------------
// PSBT flow
// ---------------------------------------------------------------------------

pub fn psbt_flow(psbt: &Psbt) -> AssetFlow {
    let (out_total, fee) = crate::bitcoin::psbt_value_summary(psbt).unwrap_or((0, 0));
    AssetFlow {
        kind: FlowKind::Send,
        outgoing: Some(native_asset("BTC", 8, &out_total.to_string(), None)),
        incoming: None,
        protocol_name: None,
        network_badge: "Bitcoin".into(),
        network_fee: Some(alloc::format!("{} BTC", format_units(&fee.to_string(), 8))),
    }
}

// ---------------------------------------------------------------------------
// Identicon seed
// ---------------------------------------------------------------------------

/// Deterministic identicon seed: SHA-256 of the canonical address string.
/// The SwiftUI layer turns this into a mirrored 8x8 blockie pattern.
pub fn identicon_seed(address: &str) -> [u8; 32] {
    use sha2::Digest;
    let mut out = [0u8; 32];
    out.copy_from_slice(&sha2::Sha256::digest(address.as_bytes()));
    out
}
