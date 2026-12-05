# pqluks

**v0.1.1** — PQC-protected LUKS2 keyslot passphrase, cryptsetup-compatible.

Prebuilt binary: [Releases](https://github.com/oxitun/pqluks/releases) (`pqluks-v0.1.1-linux-x86_64.tar.gz`)

`pqluks` wraps a dedicated LUKS2 keyslot passphrase with a hybrid
post-quantum construction and stores it as a custom LUKS2 token. Disk
encryption itself stays with cryptsetup/dm-crypt — no changes to
cryptsetup are required to open volumes enrolled by this tool.

**No compilation needed** — use the prebuilt binary from
[Releases](https://github.com/oxitun/pqluks/releases). The only system
dependency on Linux is `cryptsetup`.

## Algorithms

- Key encapsulation: X25519 (ephemeral ECDH) + ML-KEM-768 (FIPS 203),
  shared secrets combined with HKDF-SHA256 whose salt binds the full
  transcript (format version, algorithm IDs, ephemeral public key,
  ML-KEM ciphertext).
- Symmetric wrap: AES-256-GCM.
- Token signature: ML-DSA-65 (FIPS 204) over the canonical token
  payload; the verifying key is pinned on unlock machines
  (`~/.config/luks-pqc/vk.json`), so a disk-only attacker cannot forge
  tokens.
- Identity at rest: Argon2id -> AES-256-GCM
  (`~/.local/share/luks-pqc/identity.pqc.json`, mode 0600). The ML-DSA-65
  signing seed lives in a separate file intended to be kept off-host.

## Install cryptsetup (Linux only)

`pqluks` itself is a self-contained binary — no Rust or build tools
required. You only need `cryptsetup` from your distro:

```sh
# Debian / Ubuntu / Mint / Pop!_OS
sudo apt update && sudo apt install -y cryptsetup

# Fedora / RHEL / CentOS Stream / Rocky / AlmaLinux
sudo dnf install -y cryptsetup

# Arch Linux / Manjaro / EndeavourOS
sudo pacman -S --needed cryptsetup

# openSUSE / SUSE
sudo zypper install cryptsetup

# Void / Alpine / others
# cryptsetup is in the main repos of virtually every distro:
#   apk add cryptsetup   (Alpine)
#   xbps-install -S cryptsetup   (Void)
```

On non-Linux platforms (macOS, Windows) no system package is needed for
`keygen`, `status` and `unlock --print-key` — they only touch the image
file. Opening the volume still requires Linux/cryptsetup.

## Usage

`DEVICE` can be a block device (`/dev/sdX`) or a LUKS2 image file —
`enroll`, `status` and `unlock` all accept regular files.

```sh
cargo build --release

# one-time setup
pqluks keygen

# enroll on an existing LUKS2 volume (adds keyslot + token)
# prompts for an existing credential on the tty, or use --auth-key-file
pqluks enroll /dev/sdX
pqluks enroll /dev/sdX --auth-key-file /path/to/existing/passphrase

# inspect
pqluks status /dev/sdX
pqluks status ~/vaults/myvault.img

# unlock (wraps cryptsetup open; passphrase goes via tmpfs keyfile)
pqluks unlock /dev/sdX myvolume
pqluks unlock ~/vaults/myvault.img myvolume

# or just recover the passphrase
pqluks unlock /dev/sdX myvolume --print-key | sudo cryptsetup open --type luks2 --key-file - /dev/sdX myvolume
```

Device access requires root: prefix commands that touch `/dev/...` with
`sudo env HOME="$HOME"` so `pqluks` still finds the identity under your
home directory (plain `sudo` points HOME at `/root`). For image files
you own, `sudo` may be omitted for `enroll`/`status`, but `unlock`
still needs it because it calls `cryptsetup open`.

Keep a normal passphrase keyslot on the volume as recovery: losing the
identity file means losing the PQC keyslot.

Note: a freshly created LUKS2 volume has no filesystem inside — run
`mkfs` on the unlocked mapper before the first `mount`, otherwise the
mount fails and desktop file managers report a missing
`org.freedesktop.UDisks2.Filesystem` interface.

## Complete workflow (image file, validated on Debian 13)

```sh
IMG=~/vaults/myvault.img
NAME=myvault
MNT=~/mnt/myvault
PQLUKS=./target/release/pqluks   # or the extracted release binary

# create + enroll + filesystem + first open, end to end
truncate -s 500M "$IMG" && \
sudo cryptsetup luksFormat --type luks2 "$IMG" && \
sudo env HOME="$HOME" "$PQLUKS" enroll "$IMG" && \
sudo cryptsetup open "$IMG" "$NAME" && \
sudo mkfs.ext4 -E root_owner="$UID:$GID" "/dev/mapper/$NAME" && \
sudo cryptsetup close "$NAME" && \
mkdir -p "$MNT" && \
sudo env HOME="$HOME" "$PQLUKS" unlock "$IMG" "$NAME" && \
sudo mount "/dev/mapper/$NAME" "$MNT" && \
sudo chown "$USER:$USER" "$MNT"

# daily use
sudo env HOME="$HOME" "$PQLUKS" unlock "$IMG" "$NAME"
sudo mount "/dev/mapper/$NAME" "$MNT"

# close
sudo umount "$MNT" && sudo cryptsetup close "$NAME"

# verify
sudo cryptsetup status "$NAME"
"$PQLUKS" status "$IMG"
```

Notes:

- `sudo env HOME="$HOME"` is required so `pqluks` finds the identity
  under `~/.local/share/luks-pqc/` instead of `/root`.
- `enroll` asks for an existing LUKS passphrase plus the identity
  passphrase; `unlock` asks only for the identity passphrase.
- The `chown` target is the **mountpoint**, not `/dev/mapper/...` —
  chowning the device node does not change filesystem ownership.
- `mkfs.ext4 -E root_owner` makes the vault usable by your user without
  sudo; the trailing `chown` is a harmless extra check.

## Platform support

Builds on Linux, macOS and Windows. `keygen`, `status` and
`unlock --print-key` work on all of them (they only touch the volume
image file). `enroll` and device `unlock` require Linux with
`cryptsetup`/dm-crypt, since LUKS2 volumes can only be opened there —
on other platforms use `--print-key` and open the volume elsewhere.
The binary is self-contained (no Rust needed to run it). LUKS2 header
layout follows cryptsetup 2.7.x on-disk format.

## Limitations (PoC)

- systemd-cryptsetup does not know the custom `luks-pqc` token type;
  unlock is manual or requires an initramfs hook.
- Decapsulation secrets are software keys; a TPM2/FIDO2 backend is
  future work.
