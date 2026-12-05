//! Identity, signing-seed and verifying-key file formats.
//!
//! The identity file stores the X25519 + ML-KEM-768 decapsulation secrets
//! encrypted at rest with Argon2id -> AES-256-GCM. The ML-DSA-65 signing seed
//! is kept in a separate file meant to be moved off-host; only the verifying
//! key is pinned on the machine that performs unlocks.

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

use crate::pqc::{Secrets, WrapKeys, gen_kem_dk, keys_from_secrets, signing_key_from_seed};
use ml_kem::DecapsulationKey;
use ml_kem::MlKem768;
use ml_dsa::SigningKey;
use ml_dsa::MlDsa65;
use x25519_dalek::StaticSecret;

pub fn data_dir() -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join(".local/share/luks-pqc")
}

pub fn config_dir() -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join(".config/luks-pqc")
}

pub fn default_identity_path() -> PathBuf {
    data_dir().join("identity.pqc.json")
}

pub fn default_sign_seed_path() -> PathBuf {
    data_dir().join("signing-seed.json")
}

pub fn default_vk_path() -> PathBuf {
    config_dir().join("vk.json")
}

// ---------- identity file (Argon2id + AES-256-GCM) ----------

#[derive(Serialize, Deserialize)]
struct KdfParams {
    alg: String,
    salt: String,
    time_cost: u32,
    mem_kib: u32,
    threads: u32,
}

#[derive(Serialize, Deserialize)]
struct IdentityInner {
    x25519_sk_seed: String,
    kem_dk_seed: String,
}

#[derive(Serialize, Deserialize)]
struct IdentityFile {
    kdf: KdfParams,
    nonce: String,
    ct: String,
}

const ARGON_M_KIB: u32 = 65536;
const ARGON_T: u32 = 3;
const ARGON_P: u32 = 4;

fn derive_key(passphrase: &[u8], salt: &[u8; 16]) -> Result<[u8; 32]> {
    let params = Params::new(ARGON_M_KIB, ARGON_T, ARGON_P, Some(32))
        .map_err(|e| anyhow::anyhow!("argon2 params: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(passphrase, salt, &mut out)
        .map_err(|e| anyhow::anyhow!("argon2id: {e}"))?;
    Ok(out)
}

fn ensure_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))
}

fn write_private(path: &Path, data: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    std::fs::write(path, data).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 600 {}", path.display()))?;
    }
    Ok(())
}

fn read_file(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

pub fn generate_identity(passphrase: &[u8], path: &Path) -> Result<Secrets> {
    let mut x25519_seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut OsRng, &mut x25519_seed);
    let (kem_seed, kem_dk) = gen_kem_dk();

    let inner = IdentityInner {
        x25519_sk_seed: B64.encode(x25519_seed),
        kem_dk_seed: B64.encode(kem_seed.as_slice()),
    };
    let mut inner_json = serde_json::to_vec(&inner)?;

    let mut salt = [0u8; 16];
    rand::RngCore::fill_bytes(&mut OsRng, &mut salt);
    let mut key = derive_key(passphrase, &salt)?;

    let cipher = Aes256Gcm::new_from_slice(&key)?;
    let mut nonce_bytes = [0u8; 12];
    rand::RngCore::fill_bytes(&mut OsRng, &mut nonce_bytes);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: &inner_json, aad: b"luks-pqc-identity-v1" })
        .map_err(|e| anyhow::anyhow!("identity encrypt: {e}"))?;
    key.zeroize();
    inner_json.zeroize();

    let file = IdentityFile {
        kdf: KdfParams {
            alg: "argon2id".into(),
            salt: B64.encode(salt),
            time_cost: ARGON_T,
            mem_kib: ARGON_M_KIB,
            threads: ARGON_P,
        },
        nonce: B64.encode(nonce_bytes),
        ct: B64.encode(&ct),
    };
    write_private(path, &serde_json::to_string_pretty(&file)?)?;

    Ok(Secrets {
        x25519_sk: StaticSecret::from(x25519_seed),
        kem_dk,
    })
}

pub fn load_secrets(passphrase: &[u8], path: &Path) -> Result<Secrets> {
    let file: IdentityFile =
        serde_json::from_str(&read_file(path)?).context("parsing identity file")?;
    if file.kdf.alg != "argon2id" {
        bail!("unsupported KDF {}", file.kdf.alg);
    }
    let salt = B64.decode(&file.kdf.salt).context("decoding kdf salt")?;
    let salt: &[u8; 16] = salt
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("kdf salt must be 16 bytes"))?;
    let nonce_v = B64.decode(&file.nonce).context("decoding nonce")?;
    let nonce: &[u8; 12] = nonce_v
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("nonce must be 12 bytes"))?;
    let ct = B64.decode(&file.ct).context("decoding ciphertext")?;

    let mut key = derive_key(passphrase, salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key)?;
    let mut plain = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload { msg: &ct, aad: b"luks-pqc-identity-v1" },
        )
        .map_err(|_| anyhow::anyhow!("identity decrypt failed (wrong passphrase?)"))?;
    key.zeroize();

    let inner: IdentityInner = serde_json::from_slice(&plain).context("parsing identity payload")?;
    plain.zeroize();

    let x25519_seed: [u8; 32] = B64
        .decode(&inner.x25519_sk_seed)
        .context("decoding x25519 seed")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("x25519 seed must be 32 bytes"))?;
    let kem_seed_v = B64.decode(&inner.kem_dk_seed).context("decoding kem seed")?;
    let kem_seed: [u8; 64] = kem_seed_v
        .try_into()
        .map_err(|_| anyhow::anyhow!("kem seed must be 64 bytes"))?;

    Ok(Secrets {
        x25519_sk: StaticSecret::from(x25519_seed),
        kem_dk: DecapsulationKey::<MlKem768>::from_seed(
            ml_kem::Seed::try_from(kem_seed.as_slice()).expect("64-byte seed"),
        ),
    })
}

// ---------- signing seed file (kept off-host in production) ----------

#[derive(Serialize, Deserialize)]
struct SignSeedFile {
    ml_dsa_sk_seed: String,
}

pub fn generate_sign_seed(passphrase: &[u8], path: &Path) -> Result<SigningKey<MlDsa65>> {
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut OsRng, &mut seed);
    let sk = signing_key_from_seed(&seed);
    let file = SignSeedFile {
        ml_dsa_sk_seed: B64.encode(seed),
    };
    seed.zeroize();
    let _ = passphrase; // signing seed is stored raw by design; move it off-host.
    write_private(path, &serde_json::to_string_pretty(&file)?)?;
    Ok(sk)
}

pub fn load_signing_key(path: &Path) -> Result<SigningKey<MlDsa65>> {
    let file: SignSeedFile =
        serde_json::from_str(&read_file(path)?).context("parsing signing seed file")?;
    let seed_v = B64.decode(&file.ml_dsa_sk_seed).context("decoding signing seed")?;
    let seed: [u8; 32] = seed_v
        .try_into()
        .map_err(|_| anyhow::anyhow!("signing seed must be 32 bytes"))?;
    Ok(signing_key_from_seed(&seed))
}

// ---------- verifying key file (pinned on unlock machines) ----------

#[derive(Serialize, Deserialize)]
pub struct VkFile {
    pub ml_dsa_vk: String,
    pub fingerprint: String,
}

pub fn fingerprint(vk_bytes: &[u8]) -> String {
    let d = Sha256::digest(vk_bytes);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn save_vk(vk_bytes: &[u8], path: &Path) -> Result<VkFile> {
    let f = VkFile {
        ml_dsa_vk: B64.encode(vk_bytes),
        fingerprint: fingerprint(vk_bytes),
    };
    write_private(path, &serde_json::to_string_pretty(&f)?)?;
    Ok(f)
}

pub fn load_vk(path: &Path) -> Result<(Vec<u8>, String)> {
    let f: VkFile = serde_json::from_str(&read_file(path)?).context("parsing vk file")?;
    let vk = B64.decode(&f.ml_dsa_vk).context("decoding vk")?;
    Ok((vk, f.fingerprint))
}

pub fn keys_and_signing(
    identity_path: &Path,
    sign_seed_path: &Path,
    passphrase: &[u8],
) -> Result<(WrapKeys, SigningKey<MlDsa65>)> {
    let sec = load_secrets(passphrase, identity_path)?;
    let sk = load_signing_key(sign_seed_path)?;
    Ok((keys_from_secrets(&sec), sk))
}
