//! Cryptographic primitives: hybrid key encapsulation (X25519 + ML-KEM-768)
//! and ML-DSA-65 signatures, used to wrap a LUKS2 keyslot passphrase.
//!
//! The hybrid shared secret is bound to the full transcript
//! (ephemeral public keys, ML-KEM ciphertext, format version, algorithm IDs)
//! through the HKDF salt, preventing key-combination attacks.

use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use anyhow::{Context, Result, bail};
use hkdf::Hkdf;
use ml_dsa::{KeyExport, Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ml_kem::{DecapsulationKey, Encapsulate, EncapsulationKey, MlKem768, kem::Decapsulate};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use zeroize::Zeroize;
use x25519_dalek::{PublicKey, StaticSecret};

pub const FORMAT_VERSION: u32 = 1;
pub const KEM_ID: &str = "ML-KEM-768";
pub const KEX_ID: &str = "X25519";
pub const SIG_ID: &str = "ML-DSA-65";
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;

/// Secret decapsulation material stored (encrypted) in the identity file.
pub struct Secrets {
    pub x25519_sk: StaticSecret,
    pub kem_dk: DecapsulationKey<MlKem768>,
}

/// Public material needed to wrap a keyslot passphrase.
pub struct WrapKeys {
    pub x25519_pk: PublicKey,
    pub kem_ek: EncapsulationKey<MlKem768>,
}

/// Output of a wrap operation (before ML-DSA signing, done by caller).
pub struct Wrapped {
    pub kem_ct: Vec<u8>,
    pub x25519_eph_pk: [u8; 32],
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

fn hkdf_transcript_salt(eph_pk: &[u8; 32], kem_ct: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"luks-pqc/v");
    h.update(FORMAT_VERSION.to_be_bytes());
    h.update(b"\0kem=");
    h.update(KEM_ID);
    h.update(b"\0kex=");
    h.update(KEX_ID);
    h.update(b"\0sig=");
    h.update(SIG_ID);
    h.update(b"\0eph_pk=");
    h.update(eph_pk);
    h.update(b"\0kem_ct=");
    h.update(kem_ct);
    h.finalize().into()
}

fn derive_wrap_key(ss_x: &[u8; 32], ss_kem: &[u8; 32], salt: &[u8; 32]) -> [u8; KEY_LEN] {
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(ss_x);
    ikm.extend_from_slice(ss_kem);
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut out = [0u8; KEY_LEN];
    hk.expand(b"luks-pqc-v1 wrap key", &mut out)
        .expect("HKDF expand cannot fail for 32-byte output");
    out
}

pub fn keys_from_secrets(sec: &Secrets) -> WrapKeys {
    WrapKeys {
        x25519_pk: PublicKey::from(&sec.x25519_sk),
        kem_ek: sec.kem_dk.encapsulation_key().clone(),
    }
}

/// Wrap `key` (a LUKS2 keyslot passphrase) to the recipient.
pub fn wrap_key(rec: &WrapKeys, key: &[u8]) -> Result<Wrapped> {
    if key.is_empty() || key.len() > 4096 {
        bail!("key length {} out of range", key.len());
    }

    let eph_sk = StaticSecret::random_from_rng(OsRng);
    let eph_pk = PublicKey::from(&eph_sk);
    let ss_x = eph_sk.diffie_hellman(&rec.x25519_pk).to_bytes();

    let (kem_ct, ss_kem) = rec.kem_ek.encapsulate();
    let kem_ct_bytes = kem_ct.as_slice();
    let ss_kem_bytes: [u8; 32] = ss_kem.as_slice().try_into().context("ML-KEM shared key size")?;

    let salt = hkdf_transcript_salt(eph_pk.as_bytes(), kem_ct_bytes);
    let mut wrap_key = derive_wrap_key(&ss_x, &ss_kem_bytes, &salt);

    let cipher = Aes256Gcm::new_from_slice(&wrap_key).context("AES-256-GCM init")?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::RngCore::fill_bytes(&mut OsRng, &mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), key)
        .map_err(|_| anyhow::anyhow!("AES-256-GCM encrypt failed"))?;

    wrap_key.zeroize();
    Ok(Wrapped {
        kem_ct: kem_ct_bytes.to_vec(),
        x25519_eph_pk: *eph_pk.as_bytes(),
        nonce: nonce_bytes,
        ciphertext,
    })
}

/// Unwrap a keyslot passphrase.
pub fn unwrap_key(
    sec: &Secrets,
    kem_ct: &[u8],
    x25519_eph_pk: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let eph_pk = PublicKey::from(*x25519_eph_pk);
    let ss_x = sec.x25519_sk.diffie_hellman(&eph_pk).to_bytes();

    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(kem_ct)
        .map_err(|_| anyhow::anyhow!("invalid ML-KEM ciphertext length"))?;
    let ss_kem = sec.kem_dk.decapsulate(&ct);
    let ss_kem_bytes: [u8; 32] = ss_kem.as_slice().try_into().context("ML-KEM shared key size")?;

    let salt = hkdf_transcript_salt(x25519_eph_pk, kem_ct);
    let mut wrap_key = derive_wrap_key(&ss_x, &ss_kem_bytes, &salt);

    let cipher = Aes256Gcm::new_from_slice(&wrap_key).context("AES-256-GCM init")?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| anyhow::anyhow!("AES-256-GCM decrypt failed (wrong identity or tampered token)"))?;
    wrap_key.zeroize();
    Ok(plaintext)
}

pub fn ml_dsa_vk_bytes(sk: &SigningKey<MlDsa65>) -> Vec<u8> {
    sk.verifying_key().to_bytes().as_slice().to_vec()
}

pub fn sign(msg: &[u8], sk: &SigningKey<MlDsa65>) -> Result<Vec<u8>> {
    let sig: Signature<MlDsa65> = sk.sign(msg);
    Ok(sig.encode().as_slice().to_vec())
}

pub fn verify(vk_bytes: &[u8], msg: &[u8], sig_bytes: &[u8]) -> Result<()> {
    let enc_vk = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(vk_bytes)
        .map_err(|_| anyhow::anyhow!("invalid ML-DSA-65 verifying key length"))?;
    let vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);
    let enc = ml_dsa::EncodedSignature::<MlDsa65>::try_from(sig_bytes)
        .map_err(|_| anyhow::anyhow!("invalid ML-DSA-65 signature length"))?;
    let sig = Signature::<MlDsa65>::decode(&enc)
        .ok_or_else(|| anyhow::anyhow!("invalid ML-DSA-65 signature encoding"))?;
    vk.verify(msg, &sig)
        .map_err(|_| anyhow::anyhow!("ML-DSA-65 signature verification failed"))
}

/// Generate a fresh decapsulation secret from 64 random bytes.
pub fn gen_kem_dk() -> (ml_kem::Seed, DecapsulationKey<MlKem768>) {
    let mut seed_bytes = [0u8; 64];
    rand::RngCore::fill_bytes(&mut OsRng, &mut seed_bytes);
    let seed = ml_kem::Seed::try_from(seed_bytes.as_slice()).expect("64-byte seed");
    let dk = DecapsulationKey::<MlKem768>::from_seed(seed.clone());
    (seed, dk)
}

/// Generate a fresh ML-DSA-65 signing key from a 32-byte seed.
pub fn signing_key_from_seed(seed: &[u8; 32]) -> SigningKey<MlDsa65> {
    SigningKey::from_seed(
        &ml_dsa::Seed::try_from(seed.as_slice()).expect("32-byte seed"),
    )
}

/// Read all of stdin into a buffer (used for --passphrase-stdin).
pub fn read_stdin() -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    std::io::stdin().lock().read_to_end(&mut buf)?;
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    Ok(buf)
}

/// Write bytes to a private temp file for cryptsetup --key-file.
/// On Unix prefers /dev/shm (tmpfs); elsewhere uses the system temp dir.
pub fn tmpfs_keyfile(bytes: &[u8]) -> Result<tempfile::NamedTempFile> {
    #[cfg(unix)]
    let f = {
        let f = tempfile::Builder::new()
            .prefix("pqluks-")
            .tempfile_in("/dev/shm")
            .or_else(|_| tempfile::NamedTempFile::new())?;
        use std::os::unix::fs::PermissionsExt;
        let mut p = f.as_file().metadata()?.permissions();
        p.set_mode(0o600);
        f.as_file().set_permissions(p)?;
        f
    };
    #[cfg(not(unix))]
    let f = tempfile::Builder::new()
        .prefix("pqluks-")
        .tempfile()
        .context("creating temp keyfile")?;
    let mut file = f.reopen()?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(f)
}
