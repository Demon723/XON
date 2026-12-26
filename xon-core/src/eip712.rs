//! EIP-712 typed structured data hashing and signing.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::evm::{from_hex, keccak256, sign_digest_recoverable};
use crate::hd::HdError;

#[derive(Debug, Clone)]
pub struct Eip712Error(pub &'static str);

impl From<HdError> for Eip712Error {
    fn from(_: HdError) -> Self {
        Eip712Error("hd")
    }
}

type Types = BTreeMap<String, Vec<Eip712Member>>;

#[derive(Debug, Clone)]
pub struct Eip712Member {
    pub name: String,
    pub r#type: String,
}

#[derive(Debug, Clone)]
pub struct Eip712Domain {
    pub name: Option<String>,
    pub version: Option<String>,
    pub chain_id: Option<u64>,
    pub verifying_contract: Option<[u8; 20]>,
    pub salt: Option<[u8; 32]>,
}

/// Parse a JSON `eth_signTypedData` payload (the `typed_data` object).
pub fn parse_typed_data(json: &str) -> Result<(Types, Eip712Domain, String, Value), Eip712Error> {
    let v: Value = serde_json::from_str(json).map_err(|_| Eip712Error("bad json"))?;
    let obj = v.as_object().ok_or(Eip712Error("not object"))?;

    let mut types = Types::new();
    if let Some(Value::Object(t)) = obj.get("types") {
        for (name, members) in t {
            let arr = members.as_array().ok_or(Eip712Error("bad types"))?;
            let mut list = Vec::new();
            for m in arr {
                let mo = m.as_object().ok_or(Eip712Error("bad member"))?;
                let name_s = mo
                    .get("name")
                    .and_then(|x| x.as_str())
                    .ok_or(Eip712Error("member name"))?
                    .to_string();
                let type_s = mo
                    .get("type")
                    .and_then(|x| x.as_str())
                    .ok_or(Eip712Error("member type"))?
                    .to_string();
                list.push(Eip712Member {
                    name: name_s,
                    r#type: type_s,
                });
            }
            types.insert(name.clone(), list);
        }
    }

    let primary = obj
        .get("primaryType")
        .and_then(|x| x.as_str())
        .ok_or(Eip712Error("primaryType"))?
        .to_string();

    let domain = parse_domain(obj.get("domain"))?;
    let message = obj
        .get("message")
        .cloned()
        .ok_or(Eip712Error("message"))?;

    Ok((types, domain, primary, message))
}

fn parse_domain(v: Option<&Value>) -> Result<Eip712Domain, Eip712Error> {
    let mut d = Eip712Domain {
        name: None,
        version: None,
        chain_id: None,
        verifying_contract: None,
        salt: None,
    };
    if let Some(Value::Object(o)) = v {
        if let Some(s) = o.get("name").and_then(|x| x.as_str()) {
            d.name = Some(s.to_string());
        }
        if let Some(s) = o.get("version").and_then(|x| x.as_str()) {
            d.version = Some(s.to_string());
        }
        if let Some(n) = o.get("chainId") {
            d.chain_id = Some(match n {
                Value::Number(num) => num.as_u64().ok_or(Eip712Error("chainId"))?,
                Value::String(s) => s.parse().map_err(|_| Eip712Error("chainId"))?,
                _ => return Err(Eip712Error("chainId")),
            });
        }
        if let Some(s) = o.get("verifyingContract").and_then(|x| x.as_str()) {
            let bytes = from_hex(s).map_err(|_| Eip712Error("contract"))?;
            if bytes.len() != 20 {
                return Err(Eip712Error("contract"));
            }
            let mut a = [0u8; 20];
            a.copy_from_slice(&bytes);
            d.verifying_contract = Some(a);
        }
        if let Some(s) = o.get("salt").and_then(|x| x.as_str()) {
            let bytes = from_hex(s).map_err(|_| Eip712Error("salt"))?;
            if bytes.len() != 32 {
                return Err(Eip712Error("salt"));
            }
            let mut a = [0u8; 32];
            a.copy_from_slice(&bytes);
            d.salt = Some(a);
        }
    }
    Ok(d)
}

fn dependencies(types: &Types, primary: &str) -> Vec<String> {
    let mut deps = BTreeMap::<String, ()>::new();
    let mut stack = alloc::vec![primary.to_string()];
    while let Some(name) = stack.pop() {
        if name == "EIP712Domain" {
            continue;
        }
        if let Some(members) = types.get(&name) {
            for m in members {
                let base = strip_array(&m.r#type);
                if types.contains_key(base) && !deps.contains_key(base) {
                    deps.insert(base.to_string(), ());
                    stack.push(base.to_string());
                }
            }
        }
    }
    deps.into_keys().collect()
}

fn strip_array(t: &str) -> &str {
    t.strip_suffix(']').map_or(t, |s| s.rsplit_once('[').map_or(t, |(a, _)| a))
}

fn is_array(t: &str) -> bool {
    t.ends_with(']')
}

fn array_base(t: &str) -> &str {
    t.strip_suffix(']').and_then(|s| s.rsplit_once('[').map(|(a, _)| a)).unwrap_or(t)
}

/// encodeType per EIP-712.
pub fn encode_type(types: &Types, primary: &str) -> Result<String, Eip712Error> {
    let mut deps = dependencies(types, primary);
    deps.retain(|d| d != primary);
    deps.sort();
    let mut all = alloc::vec![primary.to_string()];
    all.extend(deps);
    let mut out = String::new();
    for name in all {
        let members = types.get(&name).ok_or(Eip712Error("unknown type"))?;
        out.push_str(&name);
        out.push('(');
        for (i, m) in members.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&m.r#type);
            out.push(' ');
            out.push_str(&m.name);
        }
        out.push(')');
    }
    Ok(out)
}

fn type_hash(types: &Types, name: &str) -> Result<[u8; 32], Eip712Error> {
    Ok(keccak256(encode_type(types, name)?.as_bytes()))
}

fn encode_atomic(value: &Value, ty: &str) -> Result<[u8; 32], Eip712Error> {
    let base = strip_array(ty);
    if base == "string" {
        let s = value.as_str().ok_or(Eip712Error("string"))?;
        return Ok(keccak256(s.as_bytes()));
    }
    if base == "bytes" {
        let s = value.as_str().ok_or(Eip712Error("bytes"))?;
        let b = from_hex(s).map_err(|_| Eip712Error("bytes"))?;
        return Ok(keccak256(&b));
    }
    if let Some(rest) = base.strip_prefix("bytes") {
        let n: usize = rest.parse().map_err(|_| Eip712Error("bytesN"))?;
        if !(1..=32).contains(&n) {
            return Err(Eip712Error("bytesN"));
        }
        let s = value.as_str().ok_or(Eip712Error("bytesN"))?;
        let b = from_hex(s).map_err(|_| Eip712Error("bytesN"))?;
        if b.len() != n {
            return Err(Eip712Error("bytesN len"));
        }
        let mut out = [0u8; 32];
        out[..n].copy_from_slice(&b);
        return Ok(out);
    }
    if base == "address" {
        let s = value.as_str().ok_or(Eip712Error("address"))?;
        let b = from_hex(s).map_err(|_| Eip712Error("address"))?;
        if b.len() != 20 {
            return Err(Eip712Error("address len"));
        }
        let mut out = [0u8; 32];
        out[12..].copy_from_slice(&b);
        return Ok(out);
    }
    if base == "bool" {
        let b = value.as_bool().ok_or(Eip712Error("bool"))?;
        let mut out = [0u8; 32];
        out[31] = b as u8;
        return Ok(out);
    }
    if base == "uint" || (base.starts_with("uint") && base.len() > 4) {
        let bits: u32 = if base == "uint" { 256 } else { base[4..].parse().map_err(|_| Eip712Error("uint"))? };
        if !bits.is_multiple_of(8) || bits == 0 || bits > 256 {
            return Err(Eip712Error("uint bits"));
        }
        let s = if let Some(n) = value.as_u64() {
            n.to_string()
        } else if let Some(n) = value.as_i64() {
            if n < 0 {
                return Err(Eip712Error("uint neg"));
            }
            n.to_string()
        } else if let Some(s) = value.as_str() {
            s.to_string()
        } else {
            return Err(Eip712Error("uint"));
        };
        let num = parse_biguint(&s)?;
        let max_bits = bits as usize;
        if num.bits() > max_bits {
            return Err(Eip712Error("uint overflow"));
        }
        return Ok(num.to_be_bytes32());
    }
    if base == "int" || (base.starts_with("int") && base.len() > 3 && base[3..].chars().all(|c| c.is_ascii_digit())) {
        let bits: u32 = if base == "int" { 256 } else { base[3..].parse().map_err(|_| Eip712Error("int"))? };
        if !bits.is_multiple_of(8) || bits == 0 || bits > 256 {
            return Err(Eip712Error("int bits"));
        }
        let s = if let Some(n) = value.as_i64() {
            n.to_string()
        } else if let Some(s) = value.as_str() {
            s.to_string()
        } else {
            return Err(Eip712Error("int"));
        };
        let num = parse_bigint(&s)?;
        return Ok(num.to_twos_complement_32());
    }
    Err(Eip712Error("unknown atomic type"))
}

/// Minimal big-unsigned-integer for uint encoding (up to 256 bits).
struct BigUint {
    limbs: [u64; 4],
}

impl BigUint {
    fn bits(&self) -> usize {
        for i in (0..4).rev() {
            if self.limbs[i] != 0 {
                return i * 64 + (64 - self.limbs[i].leading_zeros() as usize);
            }
        }
        0
    }
    fn to_be_bytes32(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.limbs[i].to_be_bytes());
        }
        out
    }
}

fn parse_biguint(s: &str) -> Result<BigUint, Eip712Error> {
    let s = s.trim();
    let (digits, radix) = if let Some(h) = s.strip_prefix("0x") {
        (h, 16u32)
    } else {
        (s, 10u32)
    };
    if digits.is_empty() {
        return Err(Eip712Error("uint empty"));
    }
    let mut limbs = [0u64; 4];
    for c in digits.chars() {
        let d = c.to_digit(radix).ok_or(Eip712Error("uint digit"))?;
        // limbs = limbs * radix + d
        let mut carry = d as u128;
        for limb in limbs.iter_mut() {
            let v = (*limb as u128) * radix as u128 + carry;
            *limb = v as u64;
            carry = v >> 64;
        }
        if carry != 0 {
            return Err(Eip712Error("uint overflow"));
        }
    }
    Ok(BigUint { limbs })
}

struct BigInt {
    neg: bool,
    mag: BigUint,
}

impl BigInt {
    fn to_twos_complement_32(&self) -> [u8; 32] {
        let mut out = self.mag.to_be_bytes32();
        if self.neg {
            // two's complement negate
            let mut carry = 1u16;
            for b in out.iter_mut().rev() {
                let v = (!*b as u16) + carry;
                *b = v as u8;
                carry = v >> 8;
            }
        }
        out
    }
}

fn parse_bigint(s: &str) -> Result<BigInt, Eip712Error> {
    let (neg, digits) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    Ok(BigInt {
        neg,
        mag: parse_biguint(digits)?,
    })
}

fn hash_struct(
    types: &Types,
    name: &str,
    data: &Value,
) -> Result<[u8; 32], Eip712Error> {
    let members = types.get(name).ok_or(Eip712Error("unknown struct"))?;
    let obj = data.as_object().ok_or(Eip712Error("struct data"))?;
    let mut enc = Zeroizing::new(Vec::with_capacity(32 * (members.len() + 1)));
    enc.extend_from_slice(&type_hash(types, name)?);
    for m in members {
        let val = obj.get(&m.name).ok_or(Eip712Error("missing field"))?;
        enc.extend_from_slice(&encode_field(types, &m.r#type, val)?);
    }
    Ok(keccak256(&enc))
}

fn encode_field(types: &Types, ty: &str, value: &Value) -> Result<[u8; 32], Eip712Error> {
    if is_array(ty) {
        let base = array_base(ty);
        let arr = value.as_array().ok_or(Eip712Error("array"))?;
        let mut parts = Zeroizing::new(Vec::with_capacity(arr.len() * 32));
        for item in arr {
            parts.extend_from_slice(&encode_single(types, base, item)?);
        }
        return Ok(keccak256(&parts));
    }
    encode_single(types, ty, value)
}

fn encode_single(types: &Types, ty: &str, value: &Value) -> Result<[u8; 32], Eip712Error> {
    let base = strip_array(ty);
    if types.contains_key(base) {
        return hash_struct(types, base, value);
    }
    encode_atomic(value, ty)
}

/// Compute the EIP-712 digest for a parsed typed-data payload.
pub fn digest_typed_data(
    types: &Types,
    domain: &Eip712Domain,
    primary: &str,
    message: &Value,
) -> Result<[u8; 32], Eip712Error> {
    // Build the EIP712Domain type dynamically from present fields.
    let mut domain_types = Types::new();
    let mut members = Vec::new();
    if domain.name.is_some() {
        members.push(Eip712Member { name: "name".into(), r#type: "string".into() });
    }
    if domain.version.is_some() {
        members.push(Eip712Member { name: "version".into(), r#type: "string".into() });
    }
    if domain.chain_id.is_some() {
        members.push(Eip712Member { name: "chainId".into(), r#type: "uint256".into() });
    }
    if domain.verifying_contract.is_some() {
        members.push(Eip712Member { name: "verifyingContract".into(), r#type: "address".into() });
    }
    if domain.salt.is_some() {
        members.push(Eip712Member { name: "salt".into(), r#type: "bytes32".into() });
    }
    domain_types.insert("EIP712Domain".to_string(), members);

    // Merge domain type into the types map for hashing.
    let mut all_types = types.clone();
    all_types.extend(domain_types);

    // Domain separator: hashStruct of the domain object built from fields.
    let mut domain_obj = serde_json::Map::new();
    if let Some(n) = &domain.name {
        domain_obj.insert("name".into(), Value::String(n.clone()));
    }
    if let Some(v) = &domain.version {
        domain_obj.insert("version".into(), Value::String(v.clone()));
    }
    if let Some(c) = domain.chain_id {
        domain_obj.insert("chainId".into(), Value::Number(c.into()));
    }
    if let Some(a) = domain.verifying_contract {
        domain_obj.insert(
            "verifyingContract".into(),
            Value::String(format!("0x{}", crate::evm::to_hex(&a))),
        );
    }
    if let Some(s) = domain.salt {
        domain_obj.insert("salt".into(), Value::String(format!("0x{}", crate::evm::to_hex(&s))));
    }
    let domain_hash = hash_struct(&all_types, "EIP712Domain", &Value::Object(domain_obj))?;
    let message_hash = hash_struct(&all_types, primary, message)?;

    let mut pre = Zeroizing::new(Vec::with_capacity(66));
    pre.extend_from_slice(&[0x19, 0x01]);
    pre.extend_from_slice(&domain_hash);
    pre.extend_from_slice(&message_hash);
    Ok(keccak256(&pre))
}

/// Sign EIP-712 typed data. Returns (v, r, s) Ethereum-style signature.
pub fn sign_typed_data(
    json: &str,
    private_key: &[u8; 32],
    chain_id: u64,
) -> Result<(u64, [u8; 32], [u8; 32]), Eip712Error> {
    let (types, domain, primary, message) = parse_typed_data(json)?;
    let digest = digest_typed_data(&types, &domain, &primary, &message)?;
    let (recid, r, s) = sign_digest_recoverable(&digest, private_key)?;
    let _ = chain_id; // EIP-712 uses the 27/28 v convention, not EIP-155
    let v = 27 + recid as u64;
    Ok((v, r, s))
}

/// Convenience: recover the signer address for verification (tests).
#[allow(dead_code)]
pub fn recover_signer(digest: &[u8; 32], v: u64, r: &[u8; 32], s: &[u8; 32]) -> Result<String, Eip712Error> {
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
    let recid = RecoveryId::from_byte((v - 27) as u8).ok_or(Eip712Error("v"))?;
    let mut sig_bytes = [0u8; 64];
    sig_bytes[..32].copy_from_slice(r);
    sig_bytes[32..].copy_from_slice(s);
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| Eip712Error("sig"))?;
    let vk = VerifyingKey::recover_from_prehash(digest, &sig, recid)
        .map_err(|_| Eip712Error("recover"))?;
    let point = vk.to_sec1_point(false);
    let hash = keccak256(&point.as_bytes()[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    Ok(crate::evm::checksum_address(&addr))
}

// Keep referenced items used.
#[allow(dead_code)]
fn _unused(_: &HdError) {}
