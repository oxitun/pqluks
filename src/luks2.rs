//! Minimal LUKS2 header reader/writer.
//!
//! Layout (verified against cryptsetup 2.7.x on-disk format):
//!   - binary header: 4096 bytes at offset 0 (primary, magic "LUKS\xba\xbe")
//!     and at offset `hdr_size` (secondary, magic "SKUL\xba\xbe")
//!   - JSON metadata area: `hdr_size - 4096` bytes right after each binary header
//!   - checksum: SHA256 over binary header (with csum field zeroed) ++ full JSON area
//!   - multi-byte header fields are big-endian
//!   - `seqid` is incremented on every header update

use anyhow::{Context, Result, bail};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::FileExt as _;
#[cfg(windows)]
use std::os::windows::fs::FileExt as _;

/// Positional read that works on Unix and Windows.
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        file.read_exact_at(buf, offset)
    }
    #[cfg(windows)]
    {
        let mut done = 0usize;
        while done < buf.len() {
            let n = file.seek_read(&mut buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read"));
            }
            done += n;
        }
        Ok(())
    }
}

/// Positional write that works on Unix and Windows.
fn write_all_at(file: &File, buf: &[u8], offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        file.write_all_at(buf, offset)
    }
    #[cfg(windows)]
    {
        let mut done = 0usize;
        while done < buf.len() {
            let n = file.seek_write(&buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "short write"));
            }
            done += n;
        }
        Ok(())
    }
}

const BIN_LEN: u64 = 4096;
const CSUM_OFF: usize = 448;
const CSUM_LEN: usize = 64;
const SEQID_OFF: usize = 16;
const HDR_SIZE_OFF: usize = 8;
const PRIMARY_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
const SECONDARY_MAGIC: &[u8; 6] = b"SKUL\xba\xbe";

pub struct Luks2 {
    file: File,
    pub hdr_size: u64,
}

pub struct HeaderView {
    pub seqid: u64,
    pub json: Value,
    bin: [u8; BIN_LEN as usize],
}

impl Luks2 {
    /// Open a LUKS2 device read-write and validate both headers.
    pub fn open(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .with_context(|| format!("opening {}", path.display()))?;
        let mut bin = [0u8; BIN_LEN as usize];
        read_exact_at(&file, &mut bin, 0).context("reading primary header")?;
        if &bin[0..6] != PRIMARY_MAGIC {
            bail!("not a LUKS2 device (bad primary magic)");
        }
        let version = u16::from_be_bytes([bin[6], bin[7]]);
        if version != 2 {
            bail!("unsupported LUKS version {version}");
        }
        let hdr_size = u64::from_be_bytes(bin[HDR_SIZE_OFF..HDR_SIZE_OFF + 8].try_into().unwrap());
        if hdr_size < BIN_LEN + 512 || hdr_size % 512 != 0 {
            bail!("implausible hdr_size {hdr_size}");
        }
        Ok(Self { file, hdr_size })
    }

    fn read_header_at(&self, offset: u64) -> Result<HeaderView> {
        let mut bin = [0u8; BIN_LEN as usize];
        read_exact_at(&self.file, &mut bin, offset)
            .with_context(|| format!("reading header at {offset}"))?;
        let magic = &bin[0..6];
        if magic != PRIMARY_MAGIC && magic != SECONDARY_MAGIC {
            bail!("bad header magic at offset {offset}");
        }
        let seqid = u64::from_be_bytes(bin[SEQID_OFF..SEQID_OFF + 8].try_into().unwrap());
        let json_len = (self.hdr_size - BIN_LEN) as usize;
        let mut json_area = vec![0u8; json_len];
        read_exact_at(&self.file, &mut json_area, offset + BIN_LEN)
            .context("reading JSON area")?;
        let json_text_len = json_area
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(json_len);
        let json: Value = serde_json::from_slice(&json_area[..json_text_len])
            .context("parsing LUKS2 JSON metadata")?;

        // Validate the header checksum (SHA-256 over binary header with the
        // csum field zeroed, plus the full JSON area) like cryptsetup does.
        let stored = &bin[CSUM_OFF..CSUM_OFF + 32];
        if stored.iter().all(|&b| b == 0) {
            bail!("header checksum field is zero at offset {offset}");
        }
        let calc = Self::checksum(&bin, &json_area);
        if calc.as_slice() != stored {
            bail!("LUKS2 header checksum mismatch at offset {offset}");
        }

        Ok(HeaderView { seqid, json, bin })
    }

    /// Read both headers; returns the one with the highest seqid.
    pub fn read_latest_header(&self) -> Result<HeaderView> {
        let p = self.read_header_at(0)?;
        let s = self.read_header_at(self.hdr_size)?;
        Ok(if s.seqid > p.seqid { s } else { p })
    }

    fn checksum(bin: &[u8; BIN_LEN as usize], json_area: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        let mut b = *bin;
        b[CSUM_OFF..CSUM_OFF + CSUM_LEN].fill(0);
        h.update(b);
        h.update(json_area);
        h.finalize().into()
    }

    /// Insert or replace a token in the JSON metadata and rewrite BOTH
    /// headers with incremented seqid and recomputed checksums.
    /// `token_id` is the key under "tokens" (e.g. "luks-pqc").
    pub fn put_token(&mut self, token_id: &str, token: Value) -> Result<()> {
        // Re-read the freshest header to avoid clobbering concurrent changes
        // (e.g. the keyslot just added by cryptsetup luksAddKey).
        let hdr = self.read_latest_header()?;
        let mut json = hdr.json.clone();
        let tokens = json
            .as_object_mut()
            .and_then(|o| o.get_mut("tokens"))
            .and_then(Value::as_object_mut)
            .context("LUKS2 JSON has no tokens object")?;
        tokens.insert(token_id.to_string(), token);

        let json_text = serde_json::to_vec(&json)?;
        let json_len = (self.hdr_size - BIN_LEN) as usize;
        if json_text.len() >= json_len {
            bail!(
                "JSON metadata too large: {} bytes, area is {}",
                json_text.len(),
                json_len
            );
        }

        // Write both headers. Each keeps its own binary header (salt, magic,
        // hdr_offset) but shares the same JSON text and new seqid.
        for offset in [0u64, self.hdr_size] {
            let mut view = self.read_header_at(offset)?;
            let mut json_area = vec![0u8; json_len];
            json_area[..json_text.len()].copy_from_slice(&json_text);

            view.bin[SEQID_OFF..SEQID_OFF + 8]
                .copy_from_slice(&(view.seqid + 1).to_be_bytes());
            let sum = Self::checksum(&view.bin, &json_area);
            view.bin[CSUM_OFF..CSUM_OFF + 32].copy_from_slice(&sum);

            write_all_at(&self.file, &view.bin, offset)
                .context("writing binary header")?;
            write_all_at(&self.file, &json_area, offset + BIN_LEN)
                .context("writing JSON area")?;
        }
        Ok(())
    }

    /// Return the token object for `token_id` (or any token of type
    /// "luks-pqc" if token_id is None), plus its map key.
    pub fn get_token(&self, token_id: Option<&str>) -> Result<Option<(String, Value)>> {
        let hdr = self.read_latest_header()?;
        let tokens = hdr
            .json
            .get("tokens")
            .and_then(Value::as_object)
            .context("LUKS2 JSON has no tokens object")?;
        if let Some(id) = token_id {
            return Ok(tokens.get(id).map(|t| (id.to_string(), t.clone())));
        }
        for (id, t) in tokens {
            if t.get("type").and_then(Value::as_str) == Some("luks-pqc") {
                return Ok(Some((id.clone(), t.clone())));
            }
        }
        Ok(None)
    }

    /// Numeric token ids currently present in the metadata.
    pub fn token_ids(&self) -> Result<Vec<u64>> {
        let hdr = self.read_latest_header()?;
        let mut ids: Vec<u64> = hdr
            .json
            .get("tokens")
            .and_then(Value::as_object)
            .map(|m| m.keys().filter_map(|k| k.parse::<u64>().ok()).collect())
            .unwrap_or_default();
        ids.sort_unstable();
        Ok(ids)
    }

    /// List keyslot ids present in the LUKS2 JSON.
    pub fn keyslot_ids(&self) -> Result<Vec<u32>> {
        let hdr = self.read_latest_header()?;
        let mut ids: Vec<u32> = hdr
            .json
            .get("keyslots")
            .and_then(Value::as_object)
            .map(|m| {
                m.keys()
                    .filter_map(|k| k.parse::<u32>().ok())
                    .collect()
            })
            .unwrap_or_default();
        ids.sort_unstable();
        Ok(ids)
    }
}
