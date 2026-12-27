//! UniFFI FFI surface for the XON iOS app.
//!
//! Thin wrappers over the `no_std` core. All functions are synchronous and
//! pure — randomness always arrives as caller-supplied bytes (OS CSPRNG via
//! `SecRandomCopyBytes` in Swift) to preserve the air-gap contract.

use std::sync::Mutex;

use crate::decoder::{self, DecodedAction, DecodedTransaction, XonRisk, XonRiskLevel};
use crate::evm;
use crate::hd::{self, HdError};
use crate::keys;
use crate::seed::{self, SeedError, XonSeed};

// ---------------------------------------------------------------- errors --

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum XonError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("key derivation failed")]
    Derivation,
    #[error("signing failed")]
    Signing,
    #[error("decode failed: {0}")]
    Decode(String),
    #[error("entropy too weak")]
    WeakEntropy,
}

impl From<HdError> for XonError {
    fn from(_: HdError) -> Self {
        XonError::Derivation
    }
}

impl From<SeedError> for XonError {
    fn from(e: SeedError) -> Self {
        match e {
            SeedError::WeakEntropy => XonError::WeakEntropy,
            _ => XonError::InvalidInput(format!("{:?}", e)),
        }
    }
}

fn invalid<T>(e: impl core::fmt::Debug) -> Result<T, XonError> {
    Err(XonError::InvalidInput(format!("{:?}", e)))
}

// ------------------------------------------------------------- FFI types --

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, uniffi::Enum)]
pub enum FfiRiskLevel {
    Safe,
    Caution,
    Warning,
    Critical,
}

impl From<XonRiskLevel> for FfiRiskLevel {
    fn from(l: XonRiskLevel) -> Self {
        match l {
            XonRiskLevel::Safe => FfiRiskLevel::Safe,
            XonRiskLevel::Caution => FfiRiskLevel::Caution,
            XonRiskLevel::Warning => FfiRiskLevel::Warning,
            XonRiskLevel::Critical => FfiRiskLevel::Critical,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiRisk {
    pub level: FfiRiskLevel,
    pub code: String,
    pub message: String,
}

impl From<XonRisk> for FfiRisk {
    fn from(r: XonRisk) -> Self {
        FfiRisk {
            level: r.level.into(),
            code: r.code,
            message: r.message,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAction {
    pub kind: String,
    pub description: String,
    pub to_address: Option<String>,
    pub amount_raw: Option<String>,
    pub token: Option<String>,
}

impl From<DecodedAction> for FfiAction {
    fn from(a: DecodedAction) -> Self {
        FfiAction {
            kind: a.kind,
            description: a.description,
            to_address: a.to_address,
            amount_raw: a.amount_raw,
            token: a.token,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiDecodedTx {
    pub chain: String,
    pub level: FfiRiskLevel,
    pub durable_nonce: bool,
    pub actions: Vec<FfiAction>,
    pub risks: Vec<FfiRisk>,
}

impl From<DecodedTransaction> for FfiDecodedTx {
    fn from(d: DecodedTransaction) -> Self {
        FfiDecodedTx {
            chain: d.chain,
            level: d.level.into(),
            durable_nonce: d.durable_nonce,
            actions: d.actions.into_iter().map(Into::into).collect(),
            risks: d.risks.into_iter().map(Into::into).collect(),
        }
    }
}

// -------------------------------------------------- Clear-Signing flows --

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiFlowKind {
    Send,
    Swap,
    TokenApproval,
    NftTransfer,
    ContractCall,
    AuthorityChange,
}

impl From<crate::assetflow::FlowKind> for FfiFlowKind {
    fn from(k: crate::assetflow::FlowKind) -> Self {
        use crate::assetflow::FlowKind as K;
        match k {
            K::Send => FfiFlowKind::Send,
            K::Swap => FfiFlowKind::Swap,
            K::TokenApproval => FfiFlowKind::TokenApproval,
            K::NftTransfer => FfiFlowKind::NftTransfer,
            K::ContractCall => FfiFlowKind::ContractCall,
            K::AuthorityChange => FfiFlowKind::AuthorityChange,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAsset {
    pub symbol: String,
    pub amount_raw: String,
    pub formatted: String,
    pub contract: Option<String>,
}

impl From<crate::assetflow::AssetAmount> for FfiAsset {
    fn from(a: crate::assetflow::AssetAmount) -> Self {
        FfiAsset {
            symbol: a.symbol,
            amount_raw: a.amount_raw,
            formatted: a.formatted,
            contract: a.contract,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAssetFlow {
    pub kind: FfiFlowKind,
    pub outgoing: Option<FfiAsset>,
    pub incoming: Option<FfiAsset>,
    pub protocol_name: Option<String>,
    pub network_badge: String,
    pub network_fee: Option<String>,
}

impl From<crate::assetflow::AssetFlow> for FfiAssetFlow {
    fn from(f: crate::assetflow::AssetFlow) -> Self {
        FfiAssetFlow {
            kind: f.kind.into(),
            outgoing: f.outgoing.map(Into::into),
            incoming: f.incoming.map(Into::into),
            protocol_name: f.protocol_name,
            network_badge: f.network_badge,
            network_fee: f.network_fee,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiBtcAddresses {
    pub p2wpkh: String,
    pub p2tr: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiEip712Sig {
    pub v: u64,
    pub r: Vec<u8>,
    pub s: Vec<u8>,
    pub digest: Vec<u8>,
}

#[derive(Debug, Clone, Copy, uniffi::Enum)]
pub enum FfiPubKeyType {
    /// BIP-32 xpub — legacy P2PKH/P2SH-compatible serialization.
    Xpub,
    /// SLIP-132 ypub — nested SegWit P2WPKH (BIP-49).
    Ypub,
    /// SLIP-132 zpub — native SegWit P2WPKH (BIP-84).
    Zpub,
    /// SLIP-132 vpub — Taproot P2TR (BIP-86).
    Vpub,
}

impl FfiPubKeyType {
    fn version(self) -> [u8; 4] {
        match self {
            FfiPubKeyType::Xpub => hd::XPUB_VERSION,
            FfiPubKeyType::Ypub => hd::YPUB_VERSION,
            FfiPubKeyType::Zpub => hd::ZPUB_VERSION,
            FfiPubKeyType::Vpub => hd::VPUB_VERSION,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiGroupSpec {
    /// Members required within this group.
    pub member_threshold: u32,
    /// Total members in this group.
    pub count: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiDecodedUr {
    /// e.g. "bytes", "crypto-hdkey", "crypto-psbt", "xon-registry".
    pub ur_type: String,
    /// Raw payload bytes (CBOR body for structured types).
    pub payload: Vec<u8>,
    pub multipart: bool,
}

// ------------------------------------------------------------- vault -----

/// An unlocked XON vault. Holds the master seed in RAM only; every derived
/// scalar is zeroized after use. Drop (or `wipe()`) destroys key material.
#[derive(uniffi::Object)]
pub struct XonVault {
    seed: Mutex<XonSeed>,
}

impl XonVault {
    fn new(seed: XonSeed) -> std::sync::Arc<Self> {
        std::sync::Arc::new(XonVault {
            seed: Mutex::new(seed),
        })
    }

    fn with_seed<R>(&self, f: impl FnOnce(&XonSeed) -> Result<R, XonError>) -> Result<R, XonError> {
        let guard = self.seed.lock().map_err(|_| XonError::Signing)?;
        f(&guard)
    }

    fn signer<R>(&self, f: impl FnOnce(&mut keys::XonSigner) -> Result<R, XonError>) -> Result<R, XonError> {
        self.with_seed(|s| {
            let mut signer = keys::XonSigner::new(s);
            f(&mut signer)
        })
    }
}

#[uniffi::export]
impl XonVault {
    /// Create a vault from a BIP-39 mnemonic (12/24 words).
    #[uniffi::constructor]
    pub fn from_mnemonic(
        mnemonic: String,
        passphrase: String,
        ephemeral: bool,
    ) -> Result<std::sync::Arc<Self>, XonError> {
        let s = crate::bip39::seed_from_mnemonic(&mnemonic, &passphrase, ephemeral)?;
        Ok(XonVault::new(s))
    }

    /// Create a vault from combined OS + user entropy (dice rolls, camera
    /// noise). `os_random` must be >= 16 bytes of `SecRandomCopyBytes` output.
    #[uniffi::constructor]
    pub fn from_entropy(
        os_random: Vec<u8>,
        camera_noise: Vec<u8>,
        dice_rolls_hex: String,
        ephemeral: bool,
    ) -> Result<std::sync::Arc<Self>, XonError> {
        let stretched = seed::combine_entropy(&os_random, &camera_noise, &dice_rolls_hex)?;
        // Generate BIP-39 mnemonic from the first 16 bytes of stretched seed
        let mnemonic = crate::bip39::mnemonic_from_entropy(&stretched[..16])?;
        Ok(XonVault::new(XonSeed {
            seed: stretched,
            mnemonic,
            passphrase: String::new(),
            ephemeral,
            is_decoy: false,
        }))
    }

    /// Create a vault from a SLIP-39 master secret (output of
    /// `slip39_combine`). The secret is stretched to 64 bytes with the XON
    /// key-stretching construction.
    #[uniffi::constructor]
    pub fn from_slip39_master(
        master_secret: Vec<u8>,
        passphrase: String,
        ephemeral: bool,
    ) -> Result<std::sync::Arc<Self>, XonError> {
        if master_secret.len() < 16 || master_secret.len() > 64 {
            return invalid("SLIP-39 master secret must be 16-64 bytes");
        }
        let stretched = seed::combine_entropy(&master_secret, &[], "")?;
        Ok(XonVault::new(XonSeed {
            seed: stretched,
            mnemonic: String::new(),
            passphrase,
            ephemeral,
            is_decoy: false,
        }))
    }

    /// Derive the deterministic decoy vault for the duress PIN.
    pub fn duress_vault(&self, duress_pin: String) -> Result<std::sync::Arc<Self>, XonError> {
        let decoy = self.with_seed(|s| seed::derive_decoy_seed(s, &duress_pin).map_err(Into::into))?;
        Ok(XonVault::new(decoy))
    }

    /// The BIP-39 mnemonic backing this vault (empty for raw-seed imports).
    /// Needed for the backup-quiz UX; treat as sensitive.
    pub fn mnemonic(&self) -> String {
        self.seed
            .lock()
            .map(|g| g.mnemonic.clone())
            .unwrap_or_default()
    }

    /// Explicitly wipe key material from RAM.
    pub fn wipe(&self) {
        if let Ok(mut guard) = self.seed.lock() {
            zeroize::Zeroize::zeroize(&mut *guard.seed);
        }
    }

    // ------------------------------------------------------- watch-only ----

    pub fn evm_address(&self, path: Option<String>) -> Result<String, XonError> {
        self.signer(|s| s.evm_address(path.as_deref()).map_err(Into::into))
    }

    pub fn btc_addresses(&self) -> Result<FfiBtcAddresses, XonError> {
        self.signer(|s| {
            let (p2wpkh, p2tr) = s.btc_addresses()?;
            Ok(FfiBtcAddresses { p2wpkh, p2tr })
        })
    }

    pub fn solana_address(&self) -> Result<String, XonError> {
        self.signer(|s| s.solana_address().map_err(Into::into))
    }

    /// Serialize an extended public key at `path` (default
    /// m/84'/0'/0' for BTC-style paths; pass an explicit BIP-44/49/84/86 path
    /// for other coins). Never exposes private material.
    pub fn extended_pubkey(
        &self,
        path: String,
        key_type: FfiPubKeyType,
    ) -> Result<String, XonError> {
        self.with_seed(|s| {
            let master = hd::master_from_seed(&s.seed[..])?;
            let node = hd::derive_path(&master, &path)?;
            let (xpub, _) = hd::serialize_xpub_from_private(&node, key_type.version())?;
            Ok(xpub)
        })
    }

    // --------------------------------------------------------- signing ----

    /// Sign an EIP-1559/2930/legacy EVM transaction (RLP hex in, typed hex out).
    pub fn sign_evm_tx(&self, tx_hex: String, path: Option<String>) -> Result<String, XonError> {
        self.signer(|s| s.sign_evm_tx(&tx_hex, path.as_deref()).map_err(Into::into))
    }

    /// Sign EIP-712 typed data JSON. Returns (v, r, s, digest).
    pub fn sign_eip712(&self, typed_data_json: String) -> Result<FfiEip712Sig, XonError> {
        self.signer(|s| {
            let (v, r, s_) = s
                .sign_eip712(&typed_data_json, None)
                .map_err(|_| XonError::Signing)?;
            // Recompute digest for display purposes.
            let (types, domain, primary, message) =
                crate::eip712::parse_typed_data(&typed_data_json)
                    .map_err(|_| XonError::Signing)?;
            let digest = crate::eip712::digest_typed_data(&types, &domain, &primary, &message)
                .map_err(|_| XonError::Signing)?;
            Ok(FfiEip712Sig {
                v,
                r: r.to_vec(),
                s: s_.to_vec(),
                digest: digest.to_vec(),
            })
        })
    }

    /// Sign a serialized Solana transaction (raw bytes in, raw bytes out).
    pub fn sign_solana_tx(&self, tx_bytes: Vec<u8>, path: Option<String>) -> Result<Vec<u8>, XonError> {
        self.signer(|s| s.sign_solana_tx(&tx_bytes, path.as_deref()).map_err(Into::into))
    }

    /// Sign a PSBT (base64 in). `key_paths` lists BIP-32 paths whose keys
    /// should be tried against every input; pass an empty list to use the
    /// default m/84'/0'/0'/0/0 key. Returns the finalized signed transaction
    /// as raw bytes for P2WPKH inputs.
    pub fn sign_psbt(&self, psbt_base64: String, key_paths: Vec<String>) -> Result<Vec<u8>, XonError> {
        self.with_seed(|seed| {
            let psbt = crate::bitcoin::parse_psbt_base64(&psbt_base64)?;
            let paths: Vec<String> = if key_paths.is_empty() {
                vec!["m/84'/0'/0'/0/0".to_string()]
            } else {
                key_paths
            };
            let mut keys: Vec<(Vec<u8>, [u8; 32])> = Vec::new();
            let master = hd::master_from_seed(&seed.seed[..])?;
            for p in &paths {
                let node = hd::derive_path(&master, p)?;
                let pk = keys::secret_pubkey(&node.private_key)?;
                keys.push((pk.to_vec(), *node.private_key));
            }
            let aux = [0xA5u8; 32]; // deterministic aux rand for offline signing
            crate::bitcoin::sign_psbt(&psbt, &keys, &aux).map_err(Into::into)
        })
    }

    // --------------------------------------------------------- decoding ---

    pub fn decode_evm_tx(&self, tx_hex: String) -> Result<FfiDecodedTx, XonError> {
        let tx = evm::decode_transaction(&tx_hex).map_err(|e| XonError::Decode(format!("{:?}", e)))?;
        Ok(decoder::analyze_evm(&tx, &[]).into())
    }

    pub fn decode_solana_tx(&self, tx_bytes: Vec<u8>) -> Result<FfiDecodedTx, XonError> {
        let tx = crate::solana::parse_transaction(&tx_bytes)
            .map_err(|e| XonError::Decode(format!("{:?}", e)))?;
        Ok(decoder::analyze_solana_tx(&tx, &[]).into())
    }

    /// Decode a PSBT and return a best-effort summary (inputs/outputs count,
    /// derivation paths present). Full risk analysis for PSBTs happens in the
    /// app layer which can inspect the returned hex fields.
    pub fn decode_psbt(&self, psbt_base64: String) -> Result<FfiDecodedTx, XonError> {
        let psbt = crate::bitcoin::parse_psbt_base64(&psbt_base64)?;
        let mut actions = Vec::new();
        let mut risks = Vec::new();
        for (i, inp) in psbt.inputs.iter().enumerate() {
            actions.push(FfiAction {
                kind: "psbt_input".into(),
                description: format!("PSBT input {} — {}", i, if inp.witness_utxo.is_some() { "witness UTXO present" } else { "non-witness or missing UTXO" }),
                to_address: None,
                amount_raw: inp.witness_utxo.as_ref().map(|(_, a)| a.to_string()),
                token: None,
            });
            for (pk, _path, _indices) in &inp.bip32_derivation {
                actions.push(FfiAction {
                    kind: "bip32_derivation".into(),
                    description: format!("Input {} key originates from a BIP-32 path", i),
                    to_address: Some(evm::to_hex(pk)),
                    amount_raw: None,
                    token: None,
                });
            }
        }
        if psbt.inputs.iter().any(|i| i.tap_key_sig.is_some()) {
            risks.push(FfiRisk {
                level: FfiRiskLevel::Caution,
                code: "already_signed".into(),
                message: "PSBT already contains Taproot signatures.".into(),
            });
        }
        Ok(FfiDecodedTx {
            chain: "bitcoin".into(),
            level: risks.iter().map(|r| r.level).max().unwrap_or(FfiRiskLevel::Safe),
            durable_nonce: false,
            actions,
            risks,
        })
    }

    // --------------------------------------------------- asset flows -----

    /// Clear-Signing 2.0 flow analysis for a raw EVM tx (hex).
    pub fn evm_flow(&self, tx_hex: String) -> Result<FfiAssetFlow, XonError> {
        let tx = evm::decode_transaction(&tx_hex).map_err(|e| XonError::Decode(format!("{:?}", e)))?;
        Ok(crate::assetflow::evm_flow(&tx).into())
    }

    /// Clear-Signing 2.0 flow analysis for raw Solana tx bytes.
    pub fn solana_flow(&self, tx_bytes: Vec<u8>) -> Result<FfiAssetFlow, XonError> {
        let tx = crate::solana::parse_transaction(&tx_bytes)
            .map_err(|e| XonError::Decode(format!("{:?}", e)))?;
        Ok(crate::assetflow::solana_flow(&tx).into())
    }

    /// Clear-Signing 2.0 flow analysis for a base64 PSBT.
    pub fn psbt_flow(&self, psbt_base64: String) -> Result<FfiAssetFlow, XonError> {
        let psbt = crate::bitcoin::parse_psbt_base64(&psbt_base64)?;
        Ok(crate::assetflow::psbt_flow(&psbt).into())
    }
}

// ------------------------------------------------------- free functions --

/// BIP-39 mnemonic from raw entropy (16/20/24/28/32 bytes).
#[uniffi::export]
pub fn bip39_from_entropy(entropy: Vec<u8>) -> Result<String, XonError> {
    crate::bip39::mnemonic_from_entropy(&entropy).map_err(Into::into)
}

/// Validate a mnemonic; returns word count (12 or 24).
#[uniffi::export]
pub fn bip39_validate(mnemonic: String) -> Result<u32, XonError> {
    crate::bip39::validate_mnemonic(&mnemonic)
        .map(|n| n as u32)
        .map_err(Into::into)
}

/// Split a master secret into SLIP-39 mnemonic shares.
/// `os_random` must supply >= 32 bytes of CSPRNG output.
#[uniffi::export]
pub fn slip39_generate(
    group_threshold: u32,
    groups: Vec<FfiGroupSpec>,
    master_secret: Vec<u8>,
    passphrase: String,
    extendable: bool,
    iteration_exponent: u32,
    os_random: Vec<u8>,
) -> Result<Vec<Vec<String>>, XonError> {
    use slip39_core::GroupSpec;
    let specs: Vec<GroupSpec> = groups
        .iter()
        .map(|g| GroupSpec::new(g.member_threshold as u8, g.count as u8))
        .collect();
    let mut rng = crate::slip39::SliceRandom::new(&os_random);
    crate::slip39::generate_shares(
        group_threshold as u8,
        &specs,
        &master_secret,
        passphrase.as_bytes(),
        extendable,
        iteration_exponent as u8,
        &mut rng,
    )
    .map_err(Into::into)
}

/// Combine SLIP-39 mnemonic shares into the master secret bytes.
#[uniffi::export]
pub fn slip39_combine(shares: Vec<String>, passphrase: String) -> Result<Vec<u8>, XonError> {
    let refs: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
    crate::slip39::combine_shares(&refs, passphrase.as_bytes())
        .map(|v| v.to_vec())
        .map_err(Into::into)
}

/// Encode bytes as `ur:bytes` QR fragments (BC-UR 2.0 fountain codes).
#[uniffi::export]
pub fn ur_encode_bytes(data: Vec<u8>, fragment_len: u32) -> Result<Vec<String>, XonError> {
    crate::ur::encode_bytes(&data, fragment_len as usize)
        .map_err(|e| XonError::Decode(format!("{:?}", e)))
}

/// Encode an extended public key as `ur:crypto-hdkey` QR fragments so
/// watch-only wallets (MetaMask QR, Rabby, Sparrow, BlueWallet) can import it.
/// `ed25519` selects the keyType (true for SLIP-0010 ed25519 keys).
#[uniffi::export]
pub fn ur_encode_hdkey(
    xpub: String,
    ed25519: bool,
    fragment_len: u32,
) -> Result<Vec<String>, XonError> {
    crate::ur::encode_hdkey(&xpub, ed25519, fragment_len as usize)
        .map_err(|e| XonError::Decode(format!("{:?}", e)))
}

/// Decode scanned UR strings (single or fountain fragments, any order).
#[uniffi::export]
pub fn ur_decode_parts(parts: Vec<String>) -> Result<FfiDecodedUr, XonError> {
    let d = crate::ur::decode_parts(&parts)
        .map_err(|e| XonError::Decode(format!("{:?}", e)))?;
    Ok(FfiDecodedUr {
        ur_type: d.ur_type,
        payload: d.payload,
        multipart: d.multipart,
    })
}

/// Deterministic identicon seed for an address — SHA-256 of the canonical
/// string. The app renders a mirrored 8x8 blockie from these 32 bytes.
#[uniffi::export]
pub fn identicon_seed(address: String) -> Vec<u8> {
    crate::assetflow::identicon_seed(&address).to_vec()
}

/// Verify a signed `XON-ABI-V1` registry update payload (Ed25519, pinned key).
#[uniffi::export]
pub fn registry_verify_update(payload: Vec<u8>, signature: Vec<u8>) -> Result<bool, XonError> {
    if signature.len() != 64 {
        return invalid("signature must be 64 bytes");
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&signature);
    Ok(decoder::verify_registry_update(&payload, &sig))
}
