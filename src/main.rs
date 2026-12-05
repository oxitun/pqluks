//! luks-pqc: PQC-protected LUKS2 keyslot passphrase via a custom LUKS2 token.
//!
//! The actual disk encryption stays with cryptsetup/dm-crypt. This tool wraps
//! a dedicated keyslot passphrase with X25519 + ML-KEM-768 (hybrid, HKDF-bound)
//! and signs the token metadata with ML-DSA-65.

mod luks2;
mod pqc;
mod store;
mod token;

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use clap::{Parser, Subcommand};
use rand::RngCore;
use rand::rngs::OsRng;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use zeroize::Zeroize;

#[derive(Parser)]
#[command(name = "luks-pqc", version, about = "PQC LUKS2 token tool (X25519+ML-KEM-768 wrap, ML-DSA-65 sign)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate identity (encrypted), signing seed and pinned verifying key.
    Keygen {
        #[arg(long, default_value_os_t = store::default_identity_path())]
        identity: PathBuf,
        #[arg(long, default_value_os_t = store::default_sign_seed_path())]
        sign_seed: PathBuf,
        #[arg(long, default_value_os_t = store::default_vk_path())]
        vk: PathBuf,
        /// Read identity passphrase from file instead of prompting.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Enroll a PQC token on a LUKS2 device (adds a dedicated keyslot).
    Enroll {
        device: PathBuf,
        #[arg(long, default_value_os_t = store::default_identity_path())]
        identity: PathBuf,
        #[arg(long, default_value_os_t = store::default_sign_seed_path())]
        sign_seed: PathBuf,
        /// File containing an existing credential for luksAddKey
        /// (passphrase or keyfile). If omitted, cryptsetup prompts on the tty.
        #[arg(long)]
        auth_key_file: Option<PathBuf>,
        /// Numeric LUKS2 token id (default: find by type / lowest free).
        #[arg(long)]
        token_id: Option<String>,
        /// Keyslot id to use (default: lowest free).
        #[arg(long)]
        slot: Option<u32>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Unlock a LUKS2 device via the PQC token.
    Unlock {
        device: PathBuf,
        /// cryptsetup mapper name.
        name: String,
        #[arg(long, default_value_os_t = store::default_identity_path())]
        identity: PathBuf,
        #[arg(long, default_value_os_t = store::default_vk_path())]
        vk: PathBuf,
        /// Numeric LUKS2 token id (default: find by type / lowest free).
        #[arg(long)]
        token_id: Option<String>,
        /// Print the unwrapped passphrase to stdout instead of opening.
        #[arg(long)]
        print_key: bool,
        /// Read identity passphrase from file/stdin ("-") instead of prompting.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Show token status: signature validity and keyslot binding.
    Status {
        device: PathBuf,
        #[arg(long, default_value_os_t = store::default_vk_path())]
        vk: PathBuf,
        /// Numeric LUKS2 token id (default: find by type / lowest free).
        #[arg(long)]
        token_id: Option<String>,
    },
}

fn read_passphrase(file: &Option<PathBuf>) -> Result<Vec<u8>> {
    match file {
        Some(p) if p.as_os_str() == "-" => pqc::read_stdin(),
        Some(p) => {
            let mut b = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
            if b.last() == Some(&b'\n') {
                b.pop();
                if b.last() == Some(&b'\r') {
                    b.pop();
                }
            }
            Ok(b)
        }
        None => {
            let pw = rpassword::prompt_password("identity passphrase: ")?;
            Ok(pw.into_bytes())
        }
    }
}

struct EnrollArgs {
    device: PathBuf,
    identity: PathBuf,
    sign_seed: PathBuf,
    auth_key_file: Option<PathBuf>,
    token_id: Option<String>,
    slot: Option<u32>,
    passphrase_file: Option<PathBuf>,
}

fn cmd_enroll(args: EnrollArgs) -> Result<()> {
    #[cfg(target_os = "linux")]
    return enroll_linux(args);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        bail!("enroll requires Linux (cryptsetup luksAddKey)")
    }
}

#[cfg(target_os = "linux")]
fn enroll_linux(args: EnrollArgs) -> Result<()> {
    let EnrollArgs { device, identity, sign_seed, auth_key_file, token_id, slot, passphrase_file } = args;

    let luks = luks2::Luks2::open(&device)?;
    let used = luks.keyslot_ids()?;
    let slot = match slot {
        Some(s) => {
            if used.contains(&s) {
                bail!("keyslot {s} already in use");
            }
            if s >= 32 {
                bail!("keyslot {s} out of range (max 32)");
            }
            s
        }
        None => (0..32u32).find(|s| !used.contains(s)).context("no free keyslot")?,
    };
    let token_id = match token_id {
        Some(t) => {
            t.parse::<u64>().map_err(|_| anyhow::anyhow!("--token-id must be numeric"))?;
            t
        }
        None => {
            let used_tokens = luks.token_ids()?;
            (0..).find(|i| !used_tokens.contains(i)).context("no free token id")?.to_string()
        }
    };
    drop(luks);

    // Random keyslot passphrase (the secret actually protected by PQC).
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let kf = pqc::tmpfs_keyfile(&key)?;

    let mut cs = Command::new("cryptsetup");
    cs.arg("luksAddKey").arg("--type").arg("luks2").arg(&device)
        .arg(kf.path())
        .arg("-S").arg(slot.to_string());
    if let Some(auth) = &auth_key_file {
        cs.arg("--batch-mode").arg("--key-file").arg(auth);
    }
    let status = cs.status().context("running cryptsetup luksAddKey")?;
    drop(kf);
    if !status.success() {
        key.zeroize();
        bail!("cryptsetup luksAddKey failed (exit {status})");
    }

    // Build + sign the token, then patch both LUKS2 headers.
    let mut pw = read_passphrase(&passphrase_file)?;
    let (wrap_keys, sk) = store::keys_and_signing(&identity, &sign_seed, &pw)?;
    pw.zeroize();

    let wrapped = pqc::wrap_key(&wrap_keys, &key)?;
    key.zeroize();

    let vk_bytes = pqc::ml_dsa_vk_bytes(&sk);
    let pqc_obj = token::pqc_payload(&wrapped, &vk_bytes);
    let signed = token::signed_bytes(&pqc_obj)?;
    let sig = pqc::sign(&signed, &sk)?;
    let tok = token::build_token(pqc_obj, slot, &sig);

    let mut luks = luks2::Luks2::open(&device)?;
    luks.put_token(&token_id, tok)?;

    println!("enrolled: token '{token_id}' -> keyslot {slot} on {}", device.display());
    Ok(())
}

fn verify_token(token: &serde_json::Value, vk_path: &PathBuf) -> Result<()> {
    let pqc_obj = token.get("pqc").context("token missing pqc object")?;
    let (_, _, _, _, token_vk) = token::extract_material(pqc_obj)?;
    let (pinned_vk, fp) = store::load_vk(vk_path)?;
    if token_vk != pinned_vk {
        bail!("token ml_dsa_vk does not match pinned vk (fingerprint {fp})");
    }
    let sig = token::token_signature(token)?;
    let msg = token::signed_bytes(pqc_obj)?;
    pqc::verify(&pinned_vk, &msg, &sig)?;
    eprintln!("signature OK (vk fingerprint {fp})");
    Ok(())
}

fn cmd_unlock(args: UnlockArgs) -> Result<()> {
    let UnlockArgs { device, name, identity, vk, token_id, print_key, passphrase_file } = args;

    let luks = luks2::Luks2::open(&device)?;
    let (_, tok) = luks
        .get_token(token_id.as_deref())?
        .context("no luks-pqc token found (wrong --token-id?)")?;

    verify_token(&tok, &vk)?;
    let pqc_obj = tok.get("pqc").unwrap();
    let (kem_ct, eph_pk, nonce, wrapped_ct, _) = token::extract_material(pqc_obj)?;

    let mut pw = read_passphrase(&passphrase_file)?;
    let sec = store::load_secrets(&pw, &identity)?;
    pw.zeroize();

    let mut key = pqc::unwrap_key(&sec, &kem_ct, &eph_pk, &nonce, &wrapped_ct)?;

    if print_key {
        use std::io::Write;
        std::io::stdout().lock().write_all(&key)?;
        key.zeroize();
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        let kf = pqc::tmpfs_keyfile(&key)?;
        key.zeroize();
        let status = Command::new("cryptsetup")
            .arg("open")
            .arg("--type")
            .arg("luks2")
            .arg("--key-file")
            .arg(kf.path())
            .arg(&device)
            .arg(&name)
            .stdin(Stdio::null())
            .status()
            .context("running cryptsetup open")?;
        drop(kf);
        if !status.success() {
            bail!("cryptsetup open failed (exit {status})");
        }
        println!("{} unlocked as {}", device.display(), name);
        return Ok(());
    }
    #[cfg(not(target_os = "linux"))]
    bail!("unlock to a device requires Linux (cryptsetup/dm-crypt); use --print-key to recover the passphrase")
}

struct UnlockArgs {
    device: PathBuf,
    name: String,
    identity: PathBuf,
    vk: PathBuf,
    token_id: Option<String>,
    print_key: bool,
    passphrase_file: Option<PathBuf>,
}

fn cmd_status(args: StatusArgs) -> Result<()> {
    let StatusArgs { device, vk, token_id } = args;
    let luks = luks2::Luks2::open(&device)?;
    match luks.get_token(token_id.as_deref())? {
        None => {
            println!("no luks-pqc token on {}", device.display());
            Ok(())
        }
        Some((id, tok)) => {
            println!("token '{id}' on {}", device.display());
            if let Some(ks) = tok.get("keyslots") {
                println!("  keyslots: {ks}");
            }
            verify_token(&tok, &vk)?;
            Ok(())
        }
    }
}

struct StatusArgs {
    device: PathBuf,
    vk: PathBuf,
    token_id: Option<String>,
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Keygen { identity, sign_seed, vk, passphrase_file } => {
            keygen_impl(identity, sign_seed, vk, passphrase_file)
        }
        Cmd::Enroll { device, identity, sign_seed, auth_key_file, token_id, slot, passphrase_file } => {
            cmd_enroll(EnrollArgs { device, identity, sign_seed, auth_key_file, token_id, slot, passphrase_file })
        }
        Cmd::Unlock { device, name, identity, vk, token_id, print_key, passphrase_file } => {
            cmd_unlock(UnlockArgs { device, name, identity, vk, token_id, print_key, passphrase_file })
        }
        Cmd::Status { device, vk, token_id } => {
            cmd_status(StatusArgs { device, vk, token_id })
        }
    }
}

fn keygen_impl(
    identity: PathBuf,
    sign_seed: PathBuf,
    vk: PathBuf,
    passphrase_file: Option<PathBuf>,
) -> Result<()> {
    let pw = read_passphrase(&passphrase_file)?;
    let pw2 = if passphrase_file.is_none() {
        rpassword::prompt_password("confirm passphrase: ")?
    } else {
        String::new()
    };
    if passphrase_file.is_none() && pw.as_slice() != pw2.as_bytes() {
        bail!("passphrases do not match");
    }

    let sec = store::generate_identity(&pw, &identity)?;
    let wrap = pqc::keys_from_secrets(&sec);
    let sk = store::generate_sign_seed(&[], &sign_seed)?;
    let vk_bytes = pqc::ml_dsa_vk_bytes(&sk);
    let vkf = store::save_vk(&vk_bytes, &vk)?;

    println!("identity:      {}", identity.display());
    println!("signing seed:  {}  (MOVA para fora do host; usado só no enroll)", sign_seed.display());
    println!("verifying key: {}", vk.display());
    println!("fingerprint:   {}", vkf.fingerprint);
    println!("x25519 pk:     {}", B64.encode(wrap.x25519_pk.as_bytes()));
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}
