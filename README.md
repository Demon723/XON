# XON — Air-Gapped iOS Hardware Wallet Signer

XON (`io.xonsigner.app`) turns a spare iPhone into a 100% offline cold-storage
signing device. A zero-dependency `no_std`-style Rust cryptographic core
(`xon-core`) is compiled into an `XCFramework` and driven by a native
Swift 6 / SwiftUI app (`xon-ios`). Transactions arrive and leave exclusively
as QR codes (BC-UR 2.0 fountain codes) — the device never needs a network.

## Repository layout

```
xon-signer/
├── xon-core/          Rust crypto core (UniFFI surface in src/ffi.rs)
├── xon-ios/           SwiftUI app + XONSigner.xcodeproj
│   ├── Sources/XonCoreFFI/xon_core.swift   generated Swift bindings
│   └── Vendor/XonCore.xcframework          device + simulator slices
├── uniffi-bindgen-runner/   tiny crate that generates Swift bindings
└── scripts/build-ios.sh     cross-compile + xcframework + bindings
```

## Features

- **Keys:** BIP-39 (12/24 words), BIP-32/44/49/84/86 HD derivation,
  SLIP-39 Shamir shares, SLIP-0010 ed25519. Optional dice-roll entropy mixed
  with `SecRandomCopyBytes` via SHA-256. All key material is `ZeroizeOnDrop`.
- **Chains:** EVM (legacy/EIP-2930/EIP-1559 + EIP-712 typed data), Bitcoin
  (BIP-174 PSBT v0/v2, P2WPKH, P2TR Schnorr/Taproot), Solana (ed25519, incl.
  Durable Nonce transactions).
- **Anti-blind-signing:** offline decoder produces human-readable summaries
  and risk flags (unlimited approvals, `setApprovalForAll`, Solana
  `SetAuthority`, address-poisoning guard). Signed `XON-ABI-V1` registry
  updates via Ed25519.
- **Transport:** BC-UR 2.0 Luby-transform fountain codes — compatible with
  MetaMask QR Hardware Wallet, Rabby, BlueWallet, Sparrow, Solflare/Phantom.
- **iOS hardening:** Secure Enclave–backed seed encryption
  (`.biometryCurrentSet` Face ID/Touch ID), strict air-gap watchdog
  (`NWPathMonitor` + `CBCentralManager` — locks and wipes RAM keys if any
  radio comes up), duress PIN decoy vault, app-switcher/screen-capture
  privacy shield.

## Building

Prerequisites: Rust (`rustup target add aarch64-apple-ios aarch64-apple-ios-sim`),
Xcode 15+, an Apple ID (free account works for simulator; device signing needs
a development team).

```sh
# 1. Build the XCFramework + Swift bindings
./scripts/build-ios.sh

# 2. Open the Xcode project
open xon-ios/XONSigner.xcodeproj
```

In Xcode: select the `XONSigner` scheme, pick a simulator or device, and Run.
For device installs set your **Team** under Signing & Capabilities.

### CLI build (no Xcode UI)

```sh
cd xon-ios
xcodebuild -project XONSigner.xcodeproj -scheme XONSigner \
  -destination 'generic/platform=iOS Simulator' \
  -configuration Debug build CODE_SIGNING_ALLOWED=NO
```

## Rust core development

```sh
cd xon-core
cargo test                 # 15 integration tests (BIP/EIP/PSBT vectors)
cargo clippy --all-targets -- -D warnings
cargo audit
cargo build --target aarch64-apple-ios --release
```

## Security notes

- The app requests **only** `NSCameraUsageDescription` (QR scanning) and
  `NSFaceIDUsageDescription` (signing authorization). No network entitlements
  or usage descriptions exist.
- Signing is hard-blocked unless the watchdog confirms airplane mode and
  Bluetooth off.
- The duress PIN derives a *separate functional decoy vault*; the primary
  vault is cryptographically indistinguishable from outside.
- This is security-sensitive software. Review `xon-core/src/` before use;
  the threat model assumes a hostile host device and QR-channel MITM.
