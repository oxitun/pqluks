//! LUKS2 token payload for type "luks-pqc".
//!
//! The token stores a wrapped LUKS2 keyslot passphrase. The "pqc" object is
//! canonically serialized (serde_json sorts object keys) and that byte string
//! is what the ML-DSA-65 signature covers.

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde_json::{Map, Value};

use crate::pqc::{KEM_ID, KEX_ID, SIG_ID, Wrapped};

pub const TOKEN_TYPE: &str = "luks-pqc";

fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

fn unb64(s: &str, what: &str) -> Result<Vec<u8>> {
    B64.decode(s).with_context(|| format!("decoding {what}"))
}

/// Build the signed "pqc" payload object.
pub fn pqc_payload(w: &Wrapped, ml_dsa_vk: &[u8]) -> Value {
    let mut m = Map::new();
    m.insert("v".into(), Value::from(crate::pqc::FORMAT_VERSION));
    m.insert("kem".into(), Value::from(KEM_ID));
    m.insert("kex".into(), Value::from(KEX_ID));
    m.insert("sig".into(), Value::from(SIG_ID));
    m.insert("kem_ct".into(), Value::from(b64(&w.kem_ct)));
    m.insert("x25519_eph_pk".into(), Value::from(b64(&w.x25519_eph_pk)));
    m.insert("aead_nonce".into(), Value::from(b64(&w.nonce)));
    m.insert("wrapped_key".into(), Value::from(b64(&w.ciphertext)));
    m.insert("ml_dsa_vk".into(), Value::from(b64(ml_dsa_vk)));
    Value::Object(m)
}

/// Canonical bytes covered by the ML-DSA-65 signature.
pub fn signed_bytes(pqc: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(pqc).context("canonicalizing pqc payload")
}

/// Assemble the full token object stored under "tokens".
pub fn build_token(pqc: Value, keyslot: u32, signature: &[u8]) -> Value {
    let mut m = Map::new();
    m.insert("type".into(), Value::from(TOKEN_TYPE));
    m.insert(
        "keyslots".into(),
        Value::Array(vec![Value::from(keyslot.to_string())]),
    );
    m.insert("pqc".into(), pqc);
    m.insert("signature".into(), Value::from(b64(signature)));
    Value::Object(m)
}

/// Extract unwrap material from a token's "pqc" object.
pub fn extract_material(
    pqc: &Value,
) -> Result<(Vec<u8>, [u8; 32], [u8; 12], Vec<u8>, Vec<u8>)> {
    let get = |k: &str| -> Result<&str> {
        pqc.get(k)
            .and_then(Value::as_str)
            .with_context(|| format!("token pqc missing field {k}"))
    };
    if pqc.get("v").and_then(Value::as_u64) != Some(crate::pqc::FORMAT_VERSION as u64) {
        bail!("unsupported token format version");
    }
    if get("kem")? != KEM_ID || get("kex")? != KEX_ID || get("sig")? != SIG_ID {
        bail!("token algorithm mismatch");
    }
    let kem_ct = unb64(get("kem_ct")?, "kem_ct")?;
    let eph_v = unb64(get("x25519_eph_pk")?, "x25519_eph_pk")?;
    let eph_pk: [u8; 32] = eph_v
        .try_into()
        .map_err(|_| anyhow::anyhow!("x25519_eph_pk must be 32 bytes"))?;
    let nonce_v = unb64(get("aead_nonce")?, "aead_nonce")?;
    let nonce: [u8; 12] = nonce_v
        .try_into()
        .map_err(|_| anyhow::anyhow!("aead_nonce must be 12 bytes"))?;
    let wrapped = unb64(get("wrapped_key")?, "wrapped_key")?;
    let vk = unb64(get("ml_dsa_vk")?, "ml_dsa_vk")?;
    Ok((kem_ct, eph_pk, nonce, wrapped, vk))
}

pub fn token_signature(token: &Value) -> Result<Vec<u8>> {
    let s = token
        .get("signature")
        .and_then(Value::as_str)
        .context("token missing signature")?;
    unb64(s, "signature")
}
