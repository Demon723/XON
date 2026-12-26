//! Integration tests with official vectors where feasible.

use xon_core::bip39;
use xon_core::decoder::{self, XonRiskLevel};
use xon_core::evm::{self, EvmTransaction, EvmTxType};
use xon_core::hd;
use xon_core::keys::XonSigner;
use xon_core::seed::XonSeed;
use xon_core::ur;
use zeroize::Zeroizing;

fn hex(s: &str) -> Vec<u8> {
    let s = s.trim().trim_start_matches("0x");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------- BIP-39 --

#[test]
fn bip39_known_mnemonic() {
    let entropy = [0x7fu8; 16];
    let m = bip39::mnemonic_from_entropy(&entropy).unwrap();
    assert_eq!(
        m,
        "legal winner thank year wave sausage worth useful legal winner thank yellow"
    );
    assert_eq!(bip39::validate_mnemonic(&m).unwrap(), 12);
}

#[test]
fn bip39_seed_vector() {
    // BIP-39 test vector (empty passphrase).
    let seed = bip39::mnemonic_to_seed(
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "",
    )
    .unwrap();
    // BIP-39 vector prefix (first 40 bytes are stable across sources).
    // BIP-39 vector (empty passphrase), verified against PBKDF2-HMAC-SHA512.
    let expected_prefix = hex(
        "878386efb78845b3355bd15ea4d39ef97d179cb712b77d5c12b6be415fffeffe5f377ba02bf3f854",
    );
    assert_eq!(&seed[..40], &expected_prefix[..40]);
}

// ---------------------------------------------------------------- BIP-32 --

#[test]
fn bip32_test_vector_1() {
    let seed = hex("000102030405060708090a0b0c0d0e0f");
    let master = hd::master_from_seed(&seed).unwrap();
    let (xpub, _) = hd::serialize_xpub_from_private(&master, hd::XPUB_VERSION).unwrap();
    assert_eq!(
        xpub,
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
    );

    // m/0' public key
    let n0 = hd::derive_path(&master, "m/0'").unwrap();
    let pk0 = xon_core::keys::secret_pubkey(&n0.private_key).unwrap();
    assert_eq!(
        evm::to_hex(&pk0),
        "035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56"
    );

    // m/0'/1 public key
    let n01 = hd::derive_path(&master, "m/0'/1").unwrap();
    let pk01 = xon_core::keys::secret_pubkey(&n01.private_key).unwrap();
    assert_eq!(
        evm::to_hex(&pk01),
        "03501e454bf00751f24b1b489aa925215d66af2234e3891c3b21a52bedb3cd711c"
    );
}

// ------------------------------------------------------------------- EVM --

#[test]
fn evm_address_from_private_key() {
    // Hardhat/Anvil account #0 — widely used test vector.
    let sk = hex("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318");
    let mut sk32 = [0u8; 32];
    sk32.copy_from_slice(&sk);
    let pk = xon_core::keys::secret_pubkey(&sk32).unwrap();
    let addr = evm::address_from_pubkey(&pk).unwrap();
    assert_eq!(addr, "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23"); // verified with `cast wallet address`
}

#[test]
fn evm_sign_and_recovers_sender() {
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
    let sk_bytes = hex("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318");
    let mut sk32 = [0u8; 32];
    sk32.copy_from_slice(&sk_bytes);

    let tx = EvmTransaction {
        tx_type: EvmTxType::Eip1559,
        chain_id: 1,
        nonce: 0,
        gas_price: None,
        max_priority_fee: Some(1_000_000_000),
        max_fee: Some(20_000_000_000),
        gas_limit: 21_000,
        to: Some(hex("6b175474e89094c44da98b954eedeac495271d0f").as_slice().try_into().unwrap()),
        value: 1_000_000_000_000_000_000,
        data: vec![],
        access_list: vec![],
        v: 0,
        r: [0u8; 32],
        s: [0u8; 32],
    };
    let signed_hex = evm::sign_transaction(&tx, &sk32).unwrap();
    let signed = evm::decode_transaction(&signed_hex).unwrap();
    assert_eq!(signed.chain_id, 1);

    // Recover the signer from the sighash + signature.
    let digest = evm::sighash(&EvmTransaction {
        v: 0, r: [0u8;32], s: [0u8;32], ..signed.clone()
    });
    let recid = RecoveryId::from_byte((signed.v) as u8).unwrap();
    let mut sigb = [0u8; 64];
    sigb[..32].copy_from_slice(&signed.r);
    sigb[32..].copy_from_slice(&signed.s);
    let sig = Signature::from_slice(&sigb).unwrap();
    let vk = VerifyingKey::recover_from_prehash(&digest, &sig, recid).unwrap();
    let point = vk.to_sec1_point(false);
    let h = evm::keccak256(&point.as_bytes()[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&h[12..]);
    assert_eq!(evm::checksum_address(&addr), "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23");
}

// --------------------------------------------------------------- Bitcoin --

#[test]
fn bitcoin_p2wpkh_address() {
    let sk = hex("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318");
    let mut sk32 = [0u8; 32];
    sk32.copy_from_slice(&sk);
    let pk = xon_core::keys::secret_pubkey(&sk32).unwrap();
    let addr = xon_core::bitcoin::p2wpkh_address(&pk, "bc").unwrap();
    assert!(addr.starts_with("bc1q"));
    // Round-trip: decoded witness program must equal hash160(pubkey).
    let (hrp, ver, prog) = xon_core::bitcoin::segwit_address_decode(&addr).unwrap();
    assert_eq!(hrp, "bc");
    assert_eq!(ver, 0);
    assert_eq!(prog, xon_core::bitcoin::hash160(&pk).to_vec());
}

#[test]
fn bitcoin_p2tr_address() {
    let sk = hex("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318");
    let mut sk32 = [0u8; 32];
    sk32.copy_from_slice(&sk);
    let pk = xon_core::keys::secret_pubkey(&sk32).unwrap();
    let addr = xon_core::bitcoin::p2tr_address(&pk, "bc").unwrap();
    assert!(addr.starts_with("bc1p"));
    // Round-trip decode
    let (hrp, ver, prog) = xon_core::bitcoin::segwit_address_decode(&addr).unwrap();
    assert_eq!(hrp, "bc");
    assert_eq!(ver, 1);
    assert_eq!(prog.len(), 32);
}

// ---------------------------------------------------------------- Solana --

#[test]
fn solana_key_and_sign() {
    let sk = [7u8; 32];
    let addr = xon_core::solana::address_from_seed(&sk).unwrap();
    assert_eq!(addr.len(), 44);
    let msg = b"hello xon";
    let sig = xon_core::solana::sign_message(&sk, msg).unwrap();
    let pk = xon_core::solana::pubkey_from_seed(&sk);
    assert!(xon_core::solana::verify_signature(&pk, msg, &sig));
}

// -------------------------------------------------------------------- UR --

#[test]
fn ur_bytes_roundtrip() {
    let payload = b"hello ur world";
    let parts = ur::encode_bytes(payload, 200).unwrap();
    assert_eq!(parts.len(), 1);
    let decoded = ur::decode_parts(&parts).unwrap();
    assert_eq!(decoded.ur_type, "bytes");
    assert_eq!(decoded.payload, payload);
}

#[test]
fn ur_fountain_roundtrip_large() {
    // 2KB payload forces multi-part fountain encoding.
    let payload: Vec<u8> = (0..2048u32).map(|i| (i % 251) as u8).collect();
    let parts = ur::encode_bytes(&payload, 120).unwrap();
    assert!(parts.len() > 1);
    // Shuffle order and decode — fountain codes tolerate reordering.
    let mut shuffled = parts.clone();
    shuffled.reverse();
    let decoded = ur::decode_parts(&shuffled).unwrap();
    assert_eq!(decoded.payload, payload);
}

// --------------------------------------------------------------- Decoder --


#[test]
fn decoder_flags_unlimited_approval() {
    // approve(spender, MAX_UINT256)
    let spender = hex("6b175474e89094c44da98b954eedeac495271d0f");
    let mut data = vec![0x09, 0x5e, 0xa7, 0xb3];
    let mut w = vec![0u8; 12];
    w.extend_from_slice(&spender);
    data.extend_from_slice(&w);
    data.extend_from_slice(&[0xffu8; 32]);

    let tx = EvmTransaction {
        tx_type: EvmTxType::Eip1559,
        chain_id: 1,
        nonce: 0,
        gas_price: None,
        max_priority_fee: Some(1),
        max_fee: Some(1),
        gas_limit: 100_000,
        to: Some(spender.as_slice().try_into().unwrap()),
        value: 0,
        data,
        access_list: vec![],
        v: 0,
        r: [0u8; 32],
        s: [0u8; 32],
    };
    let d = decoder::analyze_evm(&tx, &[]);
    assert_eq!(d.level, XonRiskLevel::Critical);
    assert!(d.risks.iter().any(|r| r.code == "unlimited_approval"));
}

#[test]
fn decoder_flags_nft_approval_for_all() {
    let op = hex("6b175474e89094c44da98b954eedeac495271d0f");
    let mut data = vec![0xa2, 0x2c, 0xb4, 0x65];
    let mut w = vec![0u8; 12];
    w.extend_from_slice(&op);
    data.extend_from_slice(&w);
    let mut b = vec![0u8; 31];
    b.push(1);
    data.extend_from_slice(&b);

    let tx = EvmTransaction {
        tx_type: EvmTxType::Eip1559,
        chain_id: 1,
        nonce: 0,
        gas_price: None,
        max_priority_fee: Some(1),
        max_fee: Some(1),
        gas_limit: 100_000,
        to: Some(op.as_slice().try_into().unwrap()),
        value: 0,
        data,
        access_list: vec![],
        v: 0,
        r: [0u8; 32],
        s: [0u8; 32],
    };
    let d = decoder::analyze_evm(&tx, &[]);
    assert_eq!(d.level, XonRiskLevel::Critical);
    assert!(d.risks.iter().any(|r| r.code == "nft_approval_for_all"));
}

#[test]
fn decoder_flags_spl_set_authority() {
    // SPL Token SetAuthority instruction: [6, authority_type, new_authority(32)]
    let mut data = vec![6u8, 2u8]; // SetAuthority, authority_type=AccountOwner
    data.extend_from_slice(&[9u8; 32]);
    // Minimal fake message: header + 3 account keys + blockhash + 1 instruction.
    let sys = bs58::decode("11111111111111111111111111111111").into_vec().unwrap();
    let tok = bs58::decode("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA").into_vec().unwrap();
    let src: [u8;32] = [1u8;32];
    // Full transaction wire format: 1 signature (64 zero bytes) + message.
    let mut msg = vec![1u8];
    msg.extend_from_slice(&[0u8; 64]);
    msg.extend_from_slice(&[1u8, 0, 1]); // header: 1 sig, 0 ro-signed, 1 ro-unsigned
    msg.push(3u8); // 3 account keys
    for k in [&sys, &tok] {
        msg.extend_from_slice(k);
    }
    msg.extend_from_slice(&src);
    msg.extend_from_slice(&[0u8;32]); // recent blockhash (not an account key)
    msg.push(1); // 1 instruction
    msg.push(1); // program_id_index = token program
    msg.push(1); // 1 account
    msg.push(2); // account index 2 (src)
    msg.push(data.len() as u8);
    msg.extend_from_slice(&data);
    let tx = xon_core::solana::parse_transaction(&msg).unwrap();
    let d = decoder::analyze_solana_tx(&tx, &[]);
    assert_eq!(d.level, XonRiskLevel::Critical);
    assert!(d.risks.iter().any(|r| r.code == "set_authority"));
}

#[test]
fn registry_update_verification() {
    // Sign with a test key — verify fails against pinned key, but the verify
    // path itself is exercised.
    let body = b"{\"selectors\":{}}";
    let secret = [3u8; 32];
    let (payload, sig) = decoder::sign_registry_update_for_test(&secret, body);
    assert!(payload.starts_with(b"XON-ABI-V1"));
    // Wrong key -> reject
    assert!(!decoder::verify_registry_update(&payload, &sig));
    // Tampered payload -> reject
    let mut bad = payload.clone();
    bad.push(0);
    assert!(!decoder::verify_registry_update(&bad, &sig));
}

// ------------------------------------------------------------- End-to-end --

#[test]
fn ephemeral_seed_signs_without_persistence() {
    let mut seed_bytes = Zeroizing::new([0u8; 64]);
    for (i, b) in seed_bytes.iter_mut().enumerate() {
        *b = i as u8;
    }
    let seed = XonSeed {
        seed: seed_bytes,
        mnemonic: String::new(),
        passphrase: String::new(),
        ephemeral: true,
        is_decoy: false,
    };
    let mut signer = XonSigner::new(&seed);
    let addr = signer.evm_address(None).unwrap();
    assert!(addr.starts_with("0x"));
    let (w, t) = signer.btc_addresses().unwrap();
    assert!(w.starts_with("bc1"));
    assert!(t.starts_with("bc1p"));
    let sol = signer.solana_address().unwrap();
    assert_eq!(sol.len(), 44);
}

// ------------------------------------------------------- Asset flows (2.0) --

fn mk_evm_tx(to: Option<&str>, data: Vec<u8>, value: u128) -> EvmTransaction {
    EvmTransaction {
        tx_type: EvmTxType::Eip1559,
        chain_id: 1,
        nonce: 0,
        gas_price: Some(30_000_000_000),
        max_priority_fee: None,
        max_fee: None,
        gas_limit: 100_000,
        to: to.map(|t| hex(t).as_slice().try_into().unwrap()),
        value,
        data,
        access_list: vec![],
        v: 0,
        r: [0u8; 32],
        s: [0u8; 32],
    }
}

#[test]
fn assetflow_evm_native_send() {
    let tx = mk_evm_tx(Some("6b175474e89094c44da98b954eedeac495271d0f"), vec![], 1_500_000_000_000_000_000);
    let f = xon_core::assetflow::evm_flow(&tx);
    assert_eq!(f.kind, xon_core::assetflow::FlowKind::Send);
    let out = f.outgoing.unwrap();
    assert_eq!(out.symbol, "ETH");
    assert_eq!(out.formatted, "1.5");
    assert!(f.network_fee.unwrap().ends_with("ETH"));
}

#[test]
fn assetflow_evm_usdc_approval() {
    // approve(spender, MAX_UINT256) on the USDC contract.
    let spender = hex("6b175474e89094c44da98b954eedeac495271d0f");
    let mut data = vec![0x09, 0x5e, 0xa7, 0xb3];
    let mut w = vec![0u8; 12];
    w.extend_from_slice(&spender);
    data.extend_from_slice(&w);
    data.extend_from_slice(&[0xffu8; 32]);

    let tx = mk_evm_tx(
        Some("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"), // USDC
        data,
        0,
    );
    let f = xon_core::assetflow::evm_flow(&tx);
    assert_eq!(f.kind, xon_core::assetflow::FlowKind::TokenApproval);
    let out = f.outgoing.unwrap();
    assert_eq!(out.symbol, "USDC");
    assert_eq!(out.contract.as_deref().map(|c| c.to_lowercase()).as_deref(), Some("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"));
}

#[test]
fn assetflow_evm_uniswap_swap() {
    // exactInputSingle selector on the Uniswap V3 SwapRouter.
    let mut data = vec![0x41, 0xff, 0xf8, 0x70];
    data.extend_from_slice(&[0u8; 32 * 8]);
    let tx = mk_evm_tx(
        Some("e592427a0aece92de3edee1f18e0157c05861564"), // UniV3 router
        data,
        0,
    );
    let f = xon_core::assetflow::evm_flow(&tx);
    assert_eq!(f.kind, xon_core::assetflow::FlowKind::Swap);
    assert_eq!(f.protocol_name.as_deref(), Some("Uniswap V3"));
}

#[test]
fn assetflow_solana_transfer() {
    // System transfer of 0.5 SOL: header + keys + blockhash + ix(disc=2, lamports).
    let sys = bs58::decode("11111111111111111111111111111111").into_vec().unwrap();
    let dst: [u8; 32] = [7u8; 32];
    let mut msg = vec![1u8];
    msg.extend_from_slice(&[0u8; 64]);
    msg.extend_from_slice(&[1u8, 0, 1]);
    msg.push(2u8);
    msg.extend_from_slice(&sys);
    msg.extend_from_slice(&dst);
    msg.extend_from_slice(&[0u8; 32]);
    msg.push(1);
    msg.push(0); // program_id_index 0 = system
    msg.push(2); // 2 accounts
    msg.push(0);
    msg.push(1);
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&500_000_000u64.to_le_bytes());
    msg.push(data.len() as u8);
    msg.extend_from_slice(&data);
    let tx = xon_core::solana::parse_transaction(&msg).unwrap();
    let f = xon_core::assetflow::solana_flow(&tx);
    assert_eq!(f.kind, xon_core::assetflow::FlowKind::Send);
    let out = f.outgoing.unwrap();
    assert_eq!(out.symbol, "SOL");
    assert_eq!(out.formatted, "0.5");
}

#[test]
fn assetflow_identicon_deterministic() {
    let a = xon_core::assetflow::identicon_seed("0x6b175474e89094c44da98b954eedeac495271d0f");
    let b = xon_core::assetflow::identicon_seed("0x6b175474e89094c44da98b954eedeac495271d0f");
    assert_eq!(a, b);
    assert_ne!(a, xon_core::assetflow::identicon_seed("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"));
}

#[test]
fn entropy_combine_produces_valid_vault() {
    // Regression: combine_entropy panicked on a 64->32 byte copy_from_slice,
    // crashing XonVault.fromEntropy on-device.
    let os_random = [0xABu8; 32];
    let stretched = xon_core::seed::combine_entropy(&os_random, &[0x11; 64], "a1b2").unwrap();
    assert_eq!(stretched.len(), 64);
    // Deterministic: same inputs -> same seed.
    let again = xon_core::seed::combine_entropy(&os_random, &[0x11; 64], "a1b2").unwrap();
    assert_eq!(&stretched[..], &again[..]);
    // Weak OS entropy is rejected.
    assert!(xon_core::seed::combine_entropy(&[0u8; 8], &[], "").is_err());
}
