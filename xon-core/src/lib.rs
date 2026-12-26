//! # xon_core — XON air-gapped hardware wallet signer core
//!
//! Zero-dependency `no_std` cryptographic and decoding engine for the XON
//! iOS signer. All sensitive material is wrapped in `ZeroizeOnDrop` types so
//! key material is wiped immediately after use. Randomness is always supplied
//! by the caller (iOS `SecRandomCopyBytes`) — this crate never touches the OS
//! RNG directly, preserving the air-gap contract.
//!
//! Signed offline registry payloads carry the `XON-ABI-V1` header.

#![cfg_attr(not(any(test, feature = "ffi")), no_std)]
#![cfg_attr(not(feature = "ffi"), allow(unused_extern_crates))]

#[macro_use]
extern crate alloc;

#[cfg(test)]
extern crate std;

#[cfg(feature = "ffi")]
uniffi::setup_scaffolding!();

pub mod assetflow;
pub mod bip39;
pub mod bitcoin;
pub mod decoder;
pub mod eip712;
pub mod evm;
pub mod hd;
pub mod keys;
pub mod seed;
pub mod slip39;
pub mod solana;
pub mod ur;

#[cfg(feature = "ffi")]
pub mod ffi;

pub use decoder::{XonRisk, XonRiskLevel};
pub use seed::{EntropySource, XonSeed};
