//! Encryption and integrity: device-mapper layers that decode a thin device. They sit above
//! dm-thin, so snapshots share ciphertext and tags, and below the NVMe export, so copies carry
//! them as they are. A device and its snapshots and same-format copies share one key, kept in
//! their state files; another host gets it sealed to that host's storage key.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::{base64, feed, hex, write};
use crypto_box::aead::rand_core::RngCore;
use crypto_box::aead::{AeadInPlace, OsRng};
use crypto_box::{Nonce, PublicKey, SalsaBox, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::thin::{deactivate, mapped, path};

/// How a device stores its blocks, chosen when it is made.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct Format {
    pub encrypted: bool,
    /// "", "Journal" (crash safe, written twice) or "Direct".
    pub integrity: String,
}

impl Format {
    pub fn check(&self) -> Result<(), String> {
        match self.integrity.as_str() {
            "" | "Journal" | "Direct" => Ok(()),
            _ => Err("integrity must be Journal or Direct".into()),
        }
    }

    pub fn plain(&self) -> bool {
        !self.encrypted && self.integrity.is_empty()
    }

    // Both the visible device and its raw mapping need signed byte offsets.
    // Bound GiB before shifting to sectors or adding integrity overhead.
    pub fn check_size(&self, gib: u64) -> Result<(), String> {
        if gib == 0 || gib > i64::MAX as u64 >> 30 || self.raw(gib) > i64::MAX as u64 >> 9 {
            return Err(format!("invalid device size: {gib} GiB"));
        }
        Ok(())
    }

    /// The format as one word of a state file.
    pub fn token(&self) -> String {
        let e = if self.encrypted { "E" } else { "" };
        match (e, self.integrity.get(..1).unwrap_or_default()) {
            ("", "") => "-".into(),
            (e, i) => format!("{e}{i}"),
        }
    }

    pub fn parse(token: &str) -> Format {
        let integrity = [('J', "Journal"), ('D', "Direct")]
            .into_iter()
            .find(|(c, _)| token.contains(*c))
            .map_or("", |(_, i)| i);
        Format {
            encrypted: token.contains('E'),
            integrity: integrity.into(),
        }
    }

    /// The sectors of a thin device that holds `gib` GiB, with room for tags and a journal.
    pub fn raw(&self, gib: u64) -> u64 {
        if self.integrity.is_empty() {
            gib << 21
        } else {
            (gib + gib / 32 + 1) << 21
        }
    }
}

/// A new key for a device in format `f`, as hex: 512 bits for AES-XTS, then 256 for HMAC.
pub fn key(f: &Format) -> String {
    if f.plain() {
        return "-".into();
    }
    let mut k = [0; 96];
    OsRng.fill_bytes(&mut k);
    hex(&k)
}

/// The devices, bottom up as names and tables, that decode `gib` GiB of format `f` from the
/// device at `raw`: `int`, if any, checks integrity; `top` is the result.
pub fn layers(
    f: &Format,
    key: &str,
    gib: u64,
    raw: &str,
    int: &str,
    top: &str,
) -> Vec<(String, String)> {
    let s = gib << 21;
    let mode = &f.integrity.get(..1).unwrap_or_default();
    let (xts, mac) = key.split_at(key.len().min(128));
    let dm = |n: &str, t: String| (n.to_string(), t);
    match (f.encrypted, f.integrity.is_empty()) {
        (false, true) => vec![],
        (true, true) => vec![dm(
            top,
            format!("0 {s} crypt aes-xts-plain64 {xts} 0 {raw} 0 1 sector_size:4096"),
        )],
        (false, false) => vec![
            dm(
                int,
                format!(
                    "0 {s} integrity {raw} 0 32 {mode} 2 block_size:4096 internal_hash:hmac(sha256):{mac}"
                ),
            ),
            dm(top, format!("0 {s} linear {} 0", path(int))),
        ],
        // Authenticated encryption: each block's random IV and MAC are its integrity tag.
        (true, false) => vec![
            dm(
                int,
                format!("0 {s} integrity {raw} 0 48 {mode} 1 block_size:4096"),
            ),
            dm(
                top,
                format!(
                    "0 {s} crypt capi:authenc(hmac(sha256),xts(aes))-random {key} 0 {} 0 2 integrity:48:aead sector_size:4096",
                    path(int)
                ),
            ),
        ],
    }
}

/// Activates the devices that are not, bottom up. Tables go through stdin, keeping keys off
/// command lines.
pub fn open(devs: &[(String, String)], readonly: bool) -> Result<(), String> {
    open_with(devs, readonly, |_, _| Ok(()))
}

/// Recover surviving layers in the same bottom-up pass that creates missing ones.
pub(crate) fn open_with(
    devs: &[(String, String)],
    readonly: bool,
    recover: impl Fn(usize, &str) -> Result<(), String>,
) -> Result<(), String> {
    for (i, (name, table)) in devs.iter().enumerate() {
        if mapped(name)? {
            recover(i, name)?;
        } else {
            let mut args = vec!["create", name.as_str()];
            args.extend(readonly.then_some("--readonly"));
            feed("dmsetup", &args, table)?;
        }
    }
    Ok(())
}

/// Deactivates devices, top down.
pub fn close(devs: &[(String, String)]) -> Result<(), String> {
    devs.iter().rev().try_for_each(|(name, _)| deactivate(name))
}

/// The public half of the host's storage key, made on first use, as hex.
pub fn storage(dir: &Path) -> Result<String, String> {
    Ok(hex(secret(dir)?.public_key().as_bytes()))
}

fn secret(dir: &Path) -> Result<SecretKey, String> {
    let p = dir.join("storage.key");
    let s = match fs::read_to_string(&p) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let tmp = dir.join("storage.key.tmp");
            write(&tmp, &hex(&SecretKey::generate(&mut OsRng).to_bytes()))?;
            fs::rename(&tmp, &p).map_err(|e| format!("{}: {e}", p.display()))?;
            return secret(dir);
        }
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    let k = unhex(s.trim()).and_then(|k| <[u8; 32]>::try_from(k).ok());
    Ok(SecretKey::from(
        k.ok_or(format!("{}: not a key", p.display()))?,
    ))
}

/// The `keys` of a source's status: `key` sealed to each of `hosts`, as (name, storage key),
/// keeping the entries in `have` that already are.
pub fn keys(key: &str, hosts: &[(String, String)], have: &Value) -> Value {
    if key == "-" || hosts.is_empty() {
        return Value::Null;
    }
    // Preserve the first match and emit in request order, including after a
    // host rotates its storage key. Seal each new pair at most once per pass.
    let mut by_host = HashMap::new();
    for e in have.as_array().into_iter().flatten() {
        if let (Some(host), Some(public)) = (e["host"].as_str(), e["publicKey"].as_str()) {
            by_host
                .entry((host, public))
                .or_insert(Some(Cow::Borrowed(&e["key"])));
        }
    }
    let seal = |public: &str| {
        let p = <[u8; 32]>::try_from(unhex(public)?).ok()?;
        let sealed = PublicKey::from(p).seal(&mut OsRng, key.as_bytes()).ok()?;
        Some(Cow::Owned(Value::from(hex(&sealed))))
    };
    let entries = hosts.iter().filter_map(|(host, public)| {
        let sealed = by_host
            .entry((host, public))
            .or_insert_with(|| seal(public))
            .as_deref()?;
        Some(json!({"host": host, "publicKey": public, "key": sealed}))
    });
    entries.collect()
}

/// The key sealed to this host, the one called `node`, among a source's `keys`.
pub fn unseal(dir: &Path, node: &str, keys: &Value) -> Result<Option<String>, String> {
    let public = storage(dir)?;
    let entries = keys.as_array().map(Vec::as_slice).unwrap_or_default();
    let Some(e) = entries
        .iter()
        .find(|e| e["host"] == node && e["publicKey"] == public.as_str())
    else {
        return Ok(None);
    };
    let sealed = unhex(e["key"].as_str().unwrap_or_default());
    let key = sealed.and_then(|s| secret(dir).ok()?.unseal(&s).ok());
    let key = key.and_then(|k| String::from_utf8(k).ok());
    match key {
        Some(k) if k.len() == 192 && unhex(&k).is_some() => Ok(Some(k)),
        _ => Err("the key sealed to this host does not open".into()),
    }
}

/// The NVMe DH-HMAC-CHAP secrets between this host and the one whose storage key is `public`:
/// the secret of the host that connects, and of the one it connects to. Both hosts derive the
/// same pair from their own storage key and the other's public half.
pub fn pair(dir: &Path, public: &str) -> Result<(String, String), String> {
    let p = unhex(public).and_then(|p| <[u8; 32]>::try_from(p).ok());
    let p = PublicKey::from(p.ok_or(format!("not a storage key: {public}"))?);
    let shared = SalsaBox::new(&p, &secret(dir)?);
    let derive = |role: &[u8; 24]| {
        // Keystream for a nonce of its own per role: random to anyone without either key.
        let mut k = [0u8; 32];
        let r = shared.encrypt_in_place_detached(Nonce::from_slice(role), b"", &mut k);
        r.map_err(|e| format!("deriving a secret: {e}"))?;
        let mut b = k.to_vec();
        b.extend(crc32(&k).to_le_bytes());
        Ok::<_, String>(format!("DHHC-1:00:{}:", base64(&b)))
    };
    // These 24-byte protocol constants predate the Blip rename.
    Ok((
        derive(b"biscuit nvme host secret")?,
        derive(b"biscuit nvme ctrl secret")?,
    ))
}

fn crc32(b: &[u8]) -> u32 {
    !b.iter().fold(!0u32, |c, &b| {
        (0..8).fold(c ^ b as u32, |c, _| {
            (c >> 1) ^ (0xedb8_8320 & (c & 1).wrapping_neg())
        })
    })
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| (c as char).to_digit(16);
    b.chunks(2)
        .map(|p| Some((digit(p[0])? * 16 + digit(p[1])?) as u8))
        .collect()
}

#[cfg(test)]
#[path = "../tests/unit/crypt.rs"]
mod tests;
