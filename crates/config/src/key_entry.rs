//! Entries of `profile.*.ssh.keys`: upstream names and single keys.
//!
//! A single key is written as its SHA256 fingerprint (`SHA256:…`, as `ssh-add -l` and
//! `ssh-keygen -lf` print it) or as a public key line (`ssh-ed25519 AAAA… comment`); a
//! line is kept as its fingerprint. A certificate counts by the key inside it, both in the
//! configuration and among the keys an agent lists, as `ssh-add -l` shows it.

use std::fmt;

use ssh_key::{Certificate, Fingerprint, HashAlg, PublicKey};

/// One entry of a `keys` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyEntry {
    /// An upstream name: every key that upstream lists.
    Upstream(String),
    /// One key, by its SHA256 fingerprint, whichever upstream lists it.
    Key(Fingerprint),
}

impl KeyEntry {
    /// Parses one entry: `SHA256:…`, a public key line (a certificate line counts by the
    /// key inside it), or else an upstream name (not checked here: names follow
    /// `[A-Za-z0-9._-]+`, so neither `:` nor a space can be part of one).
    ///
    /// Errors: a fingerprint of another hash (`MD5:…`, `SHA512:…`) or one that does not
    /// decode, and a line with a space that is no public key.
    pub fn parse(text: &str) -> Result<KeyEntry, String> {
        let text = text.trim();
        if text.contains(char::is_whitespace) {
            if let Ok(key) = PublicKey::from_openssh(text) {
                return Ok(KeyEntry::Key(key.fingerprint(HashAlg::Sha256)));
            }
            if let Ok(certificate) = Certificate::from_openssh(text) {
                return Ok(KeyEntry::Key(certificate.public_key().fingerprint(HashAlg::Sha256)));
            }
            return Err(format!("{:?} is not a public key line (ssh-ed25519 AAAA…)", abbreviate(text)));
        }
        if let Some((hash, _)) = text.split_once(':') {
            if hash != "SHA256" {
                return Err(format!(
                    "{:?}: only SHA256 fingerprints are accepted (ssh-add -l, ssh-keygen -lf KEY.pub)",
                    abbreviate(text)
                ));
            }
            return match text.parse::<Fingerprint>() {
                Ok(fingerprint @ Fingerprint::Sha256(_)) => Ok(KeyEntry::Key(fingerprint)),
                _ => Err(format!("{:?} is not a valid SHA256 fingerprint", abbreviate(text))),
            };
        }
        Ok(KeyEntry::Upstream(text.to_owned()))
    }
}

/// The upstream name, or `SHA256:…`; what the configuration holds.
impl fmt::Display for KeyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyEntry::Upstream(name) => f.write_str(name),
            KeyEntry::Key(fingerprint) => write!(f, "{fingerprint}"),
        }
    }
}

/// The SHA256 fingerprint of a key blob as an agent lists it: of the key, or for a
/// certificate of the key inside it. `None` if the blob is neither.
pub fn key_fingerprint(key_blob: &[u8]) -> Option<Fingerprint> {
    if let Ok(key) = PublicKey::from_bytes(key_blob) {
        return Some(key.fingerprint(HashAlg::Sha256));
    }
    Certificate::from_bytes(key_blob)
        .ok()
        .map(|certificate| certificate.public_key().fingerprint(HashAlg::Sha256))
}

/// At most 60 characters of `text`, for messages.
fn abbreviate(text: &str) -> String {
    match text.char_indices().nth(60) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_key;

    fn fingerprint(seed: u8) -> Fingerprint {
        PublicKey::from_openssh(&test_key(seed)).unwrap().fingerprint(HashAlg::Sha256)
    }

    #[test]
    fn parses_names_fingerprints_and_lines() {
        assert_eq!(KeyEntry::parse("yubikey").unwrap(), KeyEntry::Upstream("yubikey".into()));
        let text = fingerprint(1).to_string();
        assert_eq!(KeyEntry::parse(&text).unwrap(), KeyEntry::Key(fingerprint(1)));
        assert_eq!(KeyEntry::parse(&format!(" {text} ")).unwrap(), KeyEntry::Key(fingerprint(1)));
        let line = format!("{} me@laptop, work", test_key(2));
        assert_eq!(KeyEntry::parse(&line).unwrap(), KeyEntry::Key(fingerprint(2)));
        assert_eq!(KeyEntry::parse(&test_key(2)).unwrap(), KeyEntry::Key(fingerprint(2)));
        assert_eq!(KeyEntry::Key(fingerprint(1)).to_string(), text);
        assert_eq!(KeyEntry::Upstream("fido".into()).to_string(), "fido");
    }

    #[test]
    fn rejects_other_hashes_and_broken_entries() {
        let sha512 = PublicKey::from_openssh(&test_key(1)).unwrap().fingerprint(HashAlg::Sha512).to_string();
        for (text, expected) in [
            ("MD5:12:34:56", "only SHA256"),
            (sha512.as_str(), "only SHA256"),
            ("SHA256:not-base64!", "not a valid SHA256 fingerprint"),
            ("SHA256:AAAA", "not a valid SHA256 fingerprint"),
            ("ssh-ed25519 AAAAbroken", "not a public key line"),
            ("my key", "not a public key line"),
        ] {
            let error = KeyEntry::parse(text).unwrap_err();
            assert!(error.contains(expected), "{text}: {error}");
        }
    }

    /// A user certificate for the key of `seed`, signed by a CA made from a fixed seed
    /// (test data only).
    fn certificate(seed: u8) -> Certificate {
        let subject = PublicKey::from_openssh(&test_key(seed)).unwrap();
        let ca = ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[9; 32]));
        let mut builder =
            ssh_key::certificate::Builder::new([0; 16], subject.key_data().clone(), 0, u64::MAX >> 1)
                .unwrap();
        builder.key_id("test").unwrap().all_principals_valid().unwrap();
        builder.sign(&ca).unwrap()
    }

    #[test]
    fn certificates_count_by_their_key() {
        let certificate = certificate(4);
        let line = certificate.to_openssh().unwrap();
        assert_eq!(KeyEntry::parse(&line).unwrap(), KeyEntry::Key(fingerprint(4)));
        assert_eq!(key_fingerprint(&certificate.to_bytes().unwrap()), Some(fingerprint(4)));
    }

    #[test]
    fn fingerprints_key_blobs() {
        let key = PublicKey::from_openssh(&test_key(3)).unwrap();
        assert_eq!(key_fingerprint(&key.to_bytes().unwrap()), Some(fingerprint(3)));
        assert_eq!(key_fingerprint(&[1, 2, 3]), None);
    }
}
