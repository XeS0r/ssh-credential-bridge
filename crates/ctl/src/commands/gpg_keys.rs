//! The secret keys of the local gpg, for `profile gpg key add|remove` and `check`
//! (`gpg --list-secret-keys --with-colons --with-keygrip`). gpg-agent names keys by
//! keygrip; people know fingerprints, key IDs and e-mail addresses, which are resolved
//! here into the keygrips of the (sub)keys that can do what the profile allows.

use std::process::{Command, Stdio};

use anyhow::bail;

use super::in_path;

/// One key (sub)key with its own capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GpgSubkey {
    /// The fingerprint, upper-case hex.
    pub fingerprint: String,
    /// The keygrip, upper-case hex.
    pub keygrip: String,
    /// The key's own capabilities, lower case (`s` sign, `e` encrypt, `c`, `a`).
    pub capabilities: String,
}

/// One secret key as gpg lists it: the primary key first, then the subkeys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GpgKey {
    /// The primary key and its subkeys.
    pub keys: Vec<GpgSubkey>,
    /// The user IDs.
    pub uids: Vec<String>,
}

impl GpgKey {
    /// The primary key's fingerprint.
    pub fn fingerprint(&self) -> &str {
        self.keys.first().map_or("", |key| key.fingerprint.as_str())
    }

    /// The keygrips of the (sub)keys that can sign (`sign`) or encrypt (`decrypt`).
    pub fn keygrips_for(&self, sign: bool, decrypt: bool) -> Vec<String> {
        self.keys
            .iter()
            .filter(|key| {
                (sign && key.capabilities.contains('s')) || (decrypt && key.capabilities.contains('e'))
            })
            .map(|key| key.keygrip.clone())
            .collect()
    }
}

/// The keys in gpg's `--with-colons --with-keygrip` output of secret keys.
pub(crate) fn parse_colons(text: &str) -> Vec<GpgKey> {
    let mut keys: Vec<GpgKey> = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        let field = |index: usize| fields.get(index).copied().unwrap_or("");
        match field(0) {
            "sec" | "ssb" => {
                let subkey = GpgSubkey {
                    fingerprint: String::new(),
                    keygrip: String::new(),
                    capabilities: field(11).chars().filter(char::is_ascii_lowercase).collect(),
                };
                if field(0) == "sec" {
                    keys.push(GpgKey { keys: vec![subkey], uids: Vec::new() });
                } else if let Some(key) = keys.last_mut() {
                    key.keys.push(subkey);
                }
            }
            "fpr" | "grp" => {
                let Some(subkey) = keys.last_mut().and_then(|key| key.keys.last_mut()) else { continue };
                let value = field(9).to_ascii_uppercase();
                if field(0) == "fpr" && subkey.fingerprint.is_empty() {
                    subkey.fingerprint = value;
                } else if field(0) == "grp" && subkey.keygrip.is_empty() {
                    subkey.keygrip = value;
                }
            }
            "uid" => {
                if let Some(key) = keys.last_mut() {
                    key.uids.push(unescape(field(9)));
                }
            }
            _ => {}
        }
    }
    keys
}

/// A user ID as gpg escapes it in colon listings (`\x3a` for `:`).
fn unescape(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("\\x") {
        out.push_str(&rest[..at]);
        match rest.get(at + 2..at + 4).and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
            Some(byte) => {
                out.push(char::from(byte));
                rest = &rest[at + 4..];
            }
            None => {
                out.push_str("\\x");
                rest = &rest[at + 2..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// `gpg --list-secret-keys` for `query` (every key with `None`). A query that matches
/// nothing gives no keys. Errors: gpg is missing or fails otherwise.
pub(crate) fn secret_keys(query: Option<&str>) -> anyhow::Result<Vec<GpgKey>> {
    if !in_path("gpg") {
        bail!("gpg is not installed");
    }
    let mut command = Command::new("gpg");
    command.args(["--batch", "--no-tty", "--with-colons", "--with-keygrip", "--list-secret-keys"]);
    if let Some(query) = query {
        command.args(["--", query]);
    }
    let output = command.stdin(Stdio::null()).stderr(Stdio::piped()).output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    // gpg exits with 2 when the query matches no key.
    if !output.status.success() && query.is_none() {
        bail!("gpg --list-secret-keys failed: {}", String::from_utf8_lossy(&output.stderr).trim());
    }
    Ok(parse_colons(&text))
}

/// The keygrips `entry` stands for, for a profile that allows `sign` and/or `decrypt`:
///
/// - 40 hex digits: a keygrip as it is if `all` has it; else a fingerprint (of a
///   primary key: its keygrips for the operations; of a subkey: that one); else kept as
///   a keygrip (`check` warns about it).
/// - anything else (key ID, e-mail address, name): what `query` finds, which must be
///   exactly one key with a (sub)key for the operations.
pub(crate) fn resolve(
    entry: &str,
    sign: bool,
    decrypt: bool,
    all: &[GpgKey],
    query: &mut dyn FnMut(&str) -> anyhow::Result<Vec<GpgKey>>,
) -> anyhow::Result<Vec<String>> {
    let entry = entry.trim();
    let hex = entry.len() == 40 && entry.bytes().all(|b| b.is_ascii_hexdigit());
    let upper = entry.to_ascii_uppercase();
    if hex {
        if all.iter().flat_map(|key| &key.keys).any(|key| key.keygrip == upper) {
            return Ok(vec![upper]);
        }
        if let Some(key) = all.iter().find(|key| key.fingerprint() == upper) {
            return chosen(key, entry, sign, decrypt);
        }
        if let Some(subkey) = all.iter().flat_map(|key| &key.keys).find(|key| key.fingerprint == upper) {
            return Ok(vec![subkey.keygrip.clone()]);
        }
        return Ok(vec![upper]);
    }
    let found = query(entry)?;
    match found.as_slice() {
        [] => bail!("gpg has no secret key for {entry:?} (gpg -K lists them)"),
        [key] => chosen(key, entry, sign, decrypt),
        several => {
            let list: Vec<String> = several
                .iter()
                .map(|key| format!("{} {}", key.fingerprint(), key.uids.first().map_or("", String::as_str)))
                .collect();
            bail!("{entry:?} matches {} keys; give the fingerprint: {}", several.len(), list.join("; "))
        }
    }
}

/// The keygrips of `key` for the operations, or why there are none.
fn chosen(key: &GpgKey, entry: &str, sign: bool, decrypt: bool) -> anyhow::Result<Vec<String>> {
    if !sign && !decrypt {
        bail!(
            "allow sign and/or decrypt first, so ctl knows which subkeys {entry:?} stands for: \
             credential-bridge-ctl profile gpg add PROFILE sign|decrypt"
        );
    }
    let keygrips = key.keygrips_for(sign, decrypt);
    if keygrips.is_empty() {
        let what = match (sign, decrypt) {
            (true, true) => "signing or encryption",
            (true, false) => "signing",
            _ => "encryption",
        };
        bail!("key {} ({entry:?}) has no {what} (sub)key", key.fingerprint());
    }
    Ok(keygrips)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A key as gpg 2.4 lists it: an ed25519 primary key (sign, certify), an encryption
    /// subkey and a signing subkey; and a second key. Test data only.
    pub(crate) const LISTING: &str = "\
sec:u:255:22:1111111111111111:1700000000:::u:::scESC:::+:::ed25519:::0:
fpr:::::::::AAAA000000000000000000000000000000000001:
grp:::::::::1111111111111111111111111111111111111111:
uid:u::::1700000000::HASH::Andre W \\x3cdev\\x3e <andre@example.com>::::::::::0:
ssb:u:255:18:2222222222222222:1700000000::::::e:::+:::cv25519::
fpr:::::::::AAAA000000000000000000000000000000000002:
grp:::::::::2222222222222222222222222222222222222222:
ssb:u:255:22:3333333333333333:1700000000::::::s:::+:::ed25519::
fpr:::::::::AAAA000000000000000000000000000000000003:
grp:::::::::3333333333333333333333333333333333333333:
sec:u:255:22:4444444444444444:1700000000:::u:::scESC:::+:::ed25519:::0:
fpr:::::::::BBBB000000000000000000000000000000000004:
grp:::::::::4444444444444444444444444444444444444444:
uid:u::::1700000000::HASH::Work <andre@work.example>::::::::::0:
";

    const G1: &str = "1111111111111111111111111111111111111111";
    const G2: &str = "2222222222222222222222222222222222222222";
    const G3: &str = "3333333333333333333333333333333333333333";

    #[test]
    fn parses_gpg_colon_listings() {
        let keys = parse_colons(LISTING);
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].fingerprint(), "AAAA000000000000000000000000000000000001");
        assert_eq!(keys[0].uids, ["Andre W <dev> <andre@example.com>"]);
        assert_eq!(keys[0].keys.len(), 3);
        assert_eq!(keys[0].keys[0].capabilities, "sc");
        assert_eq!(keys[0].keys[1].capabilities, "e");
        assert_eq!(keys[0].keygrips_for(true, false), [G1, G3]);
        assert_eq!(keys[0].keygrips_for(false, true), [G2]);
        assert_eq!(keys[0].keygrips_for(true, true), [G1, G2, G3]);
        assert!(parse_colons("garbage\nfpr:::::::::X:\n").is_empty());
    }

    #[test]
    fn resolves_keygrips_fingerprints_and_queries() {
        let all = parse_colons(LISTING);
        let mut asked = Vec::new();
        let mut query = |entry: &str| -> anyhow::Result<Vec<GpgKey>> {
            asked.push(entry.to_owned());
            Ok(match entry {
                "andre@example.com" | "1111111111111111" => vec![all[0].clone()],
                "andre" => all.clone(),
                _ => Vec::new(),
            })
        };
        let lower = G2.to_ascii_lowercase();
        assert_eq!(resolve(&lower, true, false, &all, &mut query).unwrap(), [G2], "a keygrip as it is");
        let primary = "aaaa000000000000000000000000000000000001";
        assert_eq!(resolve(primary, true, false, &all, &mut query).unwrap(), [G1, G3]);
        assert_eq!(resolve(primary, false, true, &all, &mut query).unwrap(), [G2]);
        let subkey = "AAAA000000000000000000000000000000000003";
        assert_eq!(
            resolve(subkey, false, true, &all, &mut query).unwrap(),
            [G3],
            "a subkey chosen on purpose"
        );
        let unknown = "CCCC000000000000000000000000000000000000";
        assert_eq!(resolve(unknown, true, false, &all, &mut query).unwrap(), [unknown], "kept; check warns");
        assert_eq!(resolve("andre@example.com", false, true, &all, &mut query).unwrap(), [G2]);
        assert_eq!(resolve("1111111111111111", true, true, &all, &mut query).unwrap(), [G1, G2, G3]);
        for (entry, sign, decrypt, hint) in [
            ("andre", true, false, "matches 2 keys"),
            ("nobody@example.com", true, false, "gpg has no secret key"),
            ("andre@example.com", false, false, "profile gpg add PROFILE sign|decrypt"),
        ] {
            let error = resolve(entry, sign, decrypt, &all, &mut query).unwrap_err().to_string();
            assert!(error.contains(hint), "{entry}: {error}");
        }
        let encrypt_only = parse_colons(
            "sec:u:255:22:5:1::::::c:::\nfpr:::::::::F5:\ngrp:::::::::G5:\nssb:u:255:18:6:1::::::e:::\nfpr:::::::::F6:\ngrp:::::::::G6:\n",
        );
        let mut only = |_: &str| Ok(encrypt_only.clone());
        let error = resolve("x@example.com", true, false, &[], &mut only).unwrap_err().to_string();
        assert!(error.contains("has no signing (sub)key"), "{error}");
        assert_eq!(asked.len(), 5, "40 hex digits never ask gpg again: {asked:?}");
    }
}
