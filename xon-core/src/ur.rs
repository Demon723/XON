//! BC-UR 2.0 (Uniform Resources) QR transport.
//!
//! Thin wrapper over the official Blockchain Commons `bc-ur` crate, which
//! implements UR 2.0 CBOR envelopes and Luby-transform fountain codes for
//! multi-part QR sequences. Compatible with MetaMask QR Hardware Wallet,
//! Rabby, BlueWallet, Sparrow and Solflare/Phantom scanners.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use bc_ur::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrError {
    Encode(String),
    Decode(String),
    Incomplete,
    TypeMismatch(String),
}

impl From<URError> for UrError {
    fn from(e: URError) -> Self {
        UrError::Decode(alloc::format!("{:?}", e))
    }
}

/// A decoded UR item.
#[derive(Debug, Clone)]
pub struct DecodedUr {
    /// e.g. "bytes", "crypto-hdkey", "crypto-psbt", "xon-registry"
    pub ur_type: String,
    /// Raw payload bytes extracted from the CBOR body.
    pub payload: Vec<u8>,
    /// True when the UR was reassembled from multiple fountain fragments.
    pub multipart: bool,
}

fn bytes_cbor(data: &[u8]) -> CBOR {
    let mut map = Map::new();
    map.insert(CBOR::from("bytes"), CBOR::from(ByteString::from(data.to_vec())));
    CBOR::from(map)
}

/// Encode raw bytes as a `ur:bytes` item. Returns one or more QR payload
/// strings (fountain-coded when the data exceeds `fragment_len`).
pub fn encode_bytes(data: &[u8], fragment_len: usize) -> Result<Vec<String>, UrError> {
    let ur = UR::new("bytes", bytes_cbor(data)).map_err(|e| UrError::Encode(format!("{:?}", e)))?;
    encode_ur_parts(&ur, fragment_len)
}

/// Encode an arbitrary CBOR map under a custom UR type (e.g. crypto-hdkey).
pub fn encode_cbor(ur_type: &str, cbor: CBOR, fragment_len: usize) -> Result<Vec<String>, UrError> {
    let ur = UR::new(ur_type, cbor).map_err(|e| UrError::Encode(format!("{:?}", e)))?;
    encode_ur_parts(&ur, fragment_len)
}

fn encode_ur_parts(ur: &UR, fragment_len: usize) -> Result<Vec<String>, UrError> {
    if fragment_len == 0 {
        return Err(UrError::Encode("fragment_len must be > 0".into()));
    }
    // Try single-part first: the UR string must fit in one QR comfortably.
    let single = ur.qr_string();
    if single.len() <= fragment_len * 4 {
        return Ok(alloc::vec![single]);
    }
    let mut enc = MultipartEncoder::new(ur, fragment_len).map_err(|e| UrError::Encode(format!("{:?}", e)))?;
    let mut parts = Vec::new();
    loop {
        let part = enc.next_part().map_err(|e| UrError::Encode(format!("{:?}", e)))?;
        parts.push(part.to_string());
        if enc.current_index() + 1 >= enc.parts_count() {
            // fountain encoders can produce unlimited fragments; stop after
            // emitting a reasonable window beyond the nominal part count.
            if parts.len() > enc.parts_count() + 8 {
                break;
            }
        }
        if parts.len() > 512 {
            break;
        }
    }
    Ok(parts)
}

/// Feed scanned QR strings into the decoder. Returns the decoded UR once
/// complete, or `UrError::Incomplete` while fragments are still arriving.
pub struct UrDecoder {
    inner: MultipartDecoder,
    seen_single: Option<UR>,
}

impl Default for UrDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl UrDecoder {
    pub fn new() -> Self {
        UrDecoder {
            inner: MultipartDecoder::new(),
            seen_single: None,
        }
    }

    /// Feed one scanned string. Returns Ok(true) when a complete UR is ready
    /// (retrieve via `take_result`).
    pub fn receive(&mut self, scanned: &str) -> Result<bool, UrError> {
        let s = scanned.trim();
        if s.is_empty() {
            return Ok(false);
        }
        // Try a complete single-part UR first; fountain fragments fail this
        // parse and fall through to the multipart decoder.
        if let Ok(ur) = UR::from_ur_string(s) {
            self.seen_single = Some(ur);
            return Ok(true);
        }
        self.inner.receive(s)?;
        Ok(self.inner.is_complete())
    }

    pub fn is_complete(&self) -> bool {
        self.seen_single.is_some() || self.inner.is_complete()
    }

    /// Extract the finished UR.
    pub fn take_result(&mut self) -> Result<UR, UrError> {
        if let Some(ur) = self.seen_single.take() {
            return Ok(ur);
        }
        self.inner
            .message()
            .map_err(|e| UrError::Decode(format!("{:?}", e)))?
            .ok_or(UrError::Incomplete)
    }
}

/// Extract the payload bytes from a decoded UR.
///
/// For `bytes` type returns the raw byte string. For other types returns the
/// CBOR-encoded body so callers can parse structure themselves.
pub fn extract_payload(ur: &UR) -> DecodedUr {
    let ur_type = ur.ur_type_str().to_string();
    let case = ur.cbor().into_case();
    let payload = match &case {
        CBORCase::Map(m) => {
            // Look for a "bytes" key first.
            for (k, v) in m.iter() {
                if let CBORCase::Text(s) = k.as_case() {
                    if s == "bytes" {
                        if let CBORCase::ByteString(b) = v.as_case() {
                            return DecodedUr {
                                ur_type,
                                payload: b.to_vec(),
                                multipart: false,
                            };
                        }
                    }
                }
            }
            ur.cbor().to_cbor_data()
        }
        _ => ur.cbor().to_cbor_data(),
    };
    DecodedUr {
        ur_type,
        payload,
        multipart: false,
    }
}

/// Encode an extended public key as `ur:crypto-hdkey` fragments.
///
/// `xpub` is a base58check-serialized BIP-32 key (xpub/ypub/zpub/vpub). The
/// payload follows the Blockchain Commons crypto-hdkey spec so MetaMask QR,
/// Rabby, Sparrow and BlueWallet can import it directly.
pub fn encode_hdkey(
    xpub: &str,
    is_ed25519: bool,
    fragment_len: usize,
) -> Result<Vec<String>, UrError> {
    let (_, payload) = crate::bitcoin::base58check_decode(xpub)
        .map_err(|e| UrError::Encode(alloc::format!("{:?}", e)))?;
    if payload.len() != 78 {
        return Err(UrError::Encode("xpub payload must be 78 bytes".into()));
    }
    let depth = payload[4];
    let fingerprint: [u8; 4] = payload[5..9].try_into().unwrap();
    let child_index: u32 = u32::from_be_bytes(payload[9..13].try_into().unwrap());
    let key_bytes = &payload[45..78];

    let mut component = Map::new();
    component.insert(CBOR::from("type"), CBOR::from("pub"));
    component.insert(
        CBOR::from("keyType"),
        CBOR::from(if is_ed25519 { "ed25519" } else { "secp256k1" }),
    );
    component.insert(
        CBOR::from("key"),
        CBOR::from(ByteString::from(key_bytes.to_vec())),
    );

    let mut hdkey = Map::new();
    hdkey.insert(
        CBOR::from("masterFingerprint"),
        CBOR::from(ByteString::from(fingerprint.to_vec())),
    );
    hdkey.insert(CBOR::from("depth"), CBOR::from(depth));
    hdkey.insert(CBOR::from("index"), CBOR::from(child_index));
    hdkey.insert(
        CBOR::from("components"),
        CBOR::from(alloc::vec![CBOR::from(component)]),
    );
    hdkey.insert(CBOR::from("xpub"), CBOR::from(xpub));

    let mut outer = Map::new();
    outer.insert(CBOR::from("crypto-hdkey"), CBOR::from(hdkey));
    encode_cbor("crypto-hdkey", CBOR::from(outer), fragment_len)
}

/// Convenience: decode a list of scanned parts into a DecodedUr.
pub fn decode_parts(parts: &[String]) -> Result<DecodedUr, UrError> {
    let mut dec = UrDecoder::new();
    for p in parts {
        dec.receive(p)?;
        if dec.is_complete() {
            break;
        }
    }
    if !dec.is_complete() {
        return Err(UrError::Incomplete);
    }
    let ur = dec.take_result()?;
    Ok(extract_payload(&ur))
}
