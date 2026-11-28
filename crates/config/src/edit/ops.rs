//! Typed edits of every section, for ctl.
//!
//! Each operation changes only the [`toml_edit`] document: what it touches is written in
//! the layout ctl uses (`ssh = { … }` inline tables, `[[profile.<name>.git]]` tables),
//! values it replaces keep their comments, and everything else stays as it was. An
//! operation checks what it can see locally (names, values, references it would break);
//! the whole configuration is validated by [`ConfigDocument::check`] and again by
//! [`ConfigDocument::save`] before anything is written.

use std::str::FromStr;

use credential_bridge_proto::ipc::git::{Permissions, TokenScope};
use toml_edit::{ArrayOfTables, InlineTable, Item, Table, TableLike, Value};

use super::{ConfigDocument, EditError};
use crate::UNREGISTERED_PROFILE;
use crate::duration::{MAX_DURATION, parse_duration};
use crate::key_entry::KeyEntry;
use crate::pattern::UrlPattern;
use crate::secret_ref::SecretRef;
use crate::validate::valid_name;

/// What [`ConfigDocument::add_source`] writes: one variant per kind of `[source.*]`
/// (see [`crate::SourceKind`]). Secrets are references, never values.
#[derive(Debug, Clone, PartialEq)]
pub enum NewSource {
    /// `type = "github"`, `auth = "gh"`.
    GithubGh {
        /// `host`; `None` for github.com.
        host: Option<String>,
        /// `user`: the gh account; `None` for the account active in gh.
        user: Option<String>,
    },
    /// `type = "github"`, `auth = "pat"`.
    GithubPat {
        /// `host`; `None` for github.com.
        host: Option<String>,
        /// `token`.
        token: SecretRef,
    },
    /// `type = "github"`, `auth = "app"`.
    GithubApp {
        /// `host`; `None` for github.com.
        host: Option<String>,
        /// `api_url`; `None` for the default derived from the host.
        api_url: Option<String>,
        /// `app_id`.
        app_id: u64,
        /// `private_key`.
        private_key: SecretRef,
        /// `max_permissions`.
        max_permissions: Permissions,
    },
    /// `type = "gitlab"`, `auth = "token"`.
    Gitlab {
        /// `host`.
        host: String,
        /// `token`.
        token: SecretRef,
    },
    /// `type = "forgejo"` (or `"gitea"`), `auth = "token"`.
    Forgejo {
        /// Write `type = "gitea"` instead of `"forgejo"` (an alias).
        gitea: bool,
        /// `host`.
        host: String,
        /// `token`.
        token: SecretRef,
    },
    /// `type = "helper"`.
    Helper {
        /// `helper`, as in `credential.helper`.
        helper: String,
    },
}

/// One git rule for [`ConfigDocument::add_rule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRule {
    /// `url`, a URL pattern.
    pub url: String,
    /// `source`.
    pub source: String,
    /// `permissions`; written only if not empty.
    pub permissions: Permissions,
    /// `per`; written only if given.
    pub per: Option<TokenScope>,
    /// `confirm`; written only if given.
    pub confirm: Option<ConfirmSetting>,
}

/// A token `confirm` for [`ConfigDocument::set_source_confirm`] and the rule methods,
/// checked: `"always"`, `"never"`, a duration, or a duration with `remember`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmSetting {
    /// `always`, `never` or a duration.
    confirm: String,
    /// `owner` or `rule`; `None` for the default `repo`.
    remember: Option<String>,
}

impl ConfirmSetting {
    /// `confirm` (`always`, `never` or a duration) with an optional `remember` (`repo`,
    /// `owner`, `rule`); `remember = repo` (the default) writes the short form.
    ///
    /// Errors: an unknown word or duration, and `remember` with `always` or `never`.
    pub fn parse(confirm: &str, remember: Option<&str>) -> Result<ConfirmSetting, EditError> {
        let duration = match confirm {
            "always" | "never" => false,
            text => match parse_duration(text) {
                Ok(_) => true,
                Err(_) => {
                    return Err(EditError::Value {
                        key: "confirm".to_owned(),
                        message: format!("expected {}", ProfileKey::SshConfirm.expected()),
                    });
                }
            },
        };
        let remember = match remember {
            None | Some("repo") => None,
            Some(remember @ ("owner" | "rule")) if duration => Some(remember.to_owned()),
            Some("owner" | "rule") => {
                return Err(EditError::Value {
                    key: "remember".to_owned(),
                    message: format!(
                        "confirm = {confirm} remembers nothing; remember needs a duration such as 8h"
                    ),
                });
            }
            Some(_) => {
                return Err(EditError::Value {
                    key: "remember".to_owned(),
                    message: "expected repo, owner or rule".to_owned(),
                });
            }
        };
        Ok(ConfirmSetting { confirm: confirm.to_owned(), remember })
    }

    /// The TOML value: the short form, or `{ for = …, remember = … }`.
    fn value(&self) -> Value {
        match &self.remember {
            None => self.confirm.as_str().into(),
            Some(remember) => {
                let mut table = InlineTable::new();
                table.insert("for", self.confirm.as_str().into());
                table.insert("remember", remember.as_str().into());
                table.fmt();
                Value::InlineTable(table)
            }
        }
    }
}

/// A profile field ctl can change (`profile key|gpg|hops|signing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileKey {
    /// `ssh.keys`.
    SshKeys,
    /// `ssh.confirm`.
    SshConfirm,
    /// `hops.ssh`.
    HopsSsh,
    /// `hops.git`.
    HopsGit,
    /// `hops.gpg`.
    HopsGpg,
    /// `signing`.
    Signing,
    /// `gpg` (the operations; `allow` in the table form).
    Gpg,
    /// `gpg.keys`: the keygrips; writes the table form `{ allow = […], keys = […] }`.
    GpgKeys,
    /// `gpg.confirm`: one value for both operations (table form).
    GpgConfirm,
    /// `gpg.confirm.sign`.
    GpgConfirmSign,
    /// `gpg.confirm.decrypt`.
    GpgConfirmDecrypt,
    /// `hops.confirm`.
    HopsConfirm,
    /// `ssh.confirm[ENTRY]`: the `confirm` of one entry of `ssh.keys`; the entry is in
    /// [`ProfileSetting::entry`].
    SshConfirmEntry,
}

impl ProfileKey {
    /// Every key, in the order of the documentation.
    pub const ALL: [ProfileKey; 13] = [
        ProfileKey::SshKeys,
        ProfileKey::SshConfirm,
        ProfileKey::SshConfirmEntry,
        ProfileKey::HopsSsh,
        ProfileKey::HopsGit,
        ProfileKey::HopsGpg,
        ProfileKey::Signing,
        ProfileKey::HopsConfirm,
        ProfileKey::Gpg,
        ProfileKey::GpgKeys,
        ProfileKey::GpgConfirm,
        ProfileKey::GpgConfirmSign,
        ProfileKey::GpgConfirmDecrypt,
    ];

    /// The dotted name, e.g. `ssh.keys`.
    pub fn name(self) -> &'static str {
        match self {
            ProfileKey::SshKeys => "ssh.keys",
            ProfileKey::SshConfirm => "ssh.confirm",
            ProfileKey::HopsSsh => "hops.ssh",
            ProfileKey::HopsGit => "hops.git",
            ProfileKey::HopsGpg => "hops.gpg",
            ProfileKey::Signing => "signing",
            ProfileKey::Gpg => "gpg",
            ProfileKey::GpgKeys => "gpg.keys",
            ProfileKey::GpgConfirm => "gpg.confirm",
            ProfileKey::GpgConfirmSign => "gpg.confirm.sign",
            ProfileKey::GpgConfirmDecrypt => "gpg.confirm.decrypt",
            ProfileKey::HopsConfirm => "hops.confirm",
            ProfileKey::SshConfirmEntry => "ssh.confirm[ENTRY]",
        }
    }

    /// The table key and, for nested keys, the key inside it.
    fn parts(self) -> (&'static str, Option<&'static str>) {
        match self {
            ProfileKey::SshKeys => ("ssh", Some("keys")),
            ProfileKey::SshConfirm => ("ssh", Some("confirm")),
            ProfileKey::HopsSsh => ("hops", Some("ssh")),
            ProfileKey::HopsGit => ("hops", Some("git")),
            ProfileKey::HopsGpg => ("hops", Some("gpg")),
            ProfileKey::Signing => ("signing", None),
            ProfileKey::Gpg => ("gpg", None),
            ProfileKey::GpgKeys => ("gpg", Some("keys")),
            ProfileKey::GpgConfirm => ("gpg", Some("confirm")),
            ProfileKey::GpgConfirmSign | ProfileKey::GpgConfirmDecrypt => ("gpg", Some("confirm")),
            ProfileKey::HopsConfirm => ("hops", Some("confirm")),
            ProfileKey::SshConfirmEntry => ("ssh", Some("keys")),
        }
    }

    /// Whether `profile.unregistered` may set this key: only `ssh` and `hops.ssh`.
    pub fn allowed_in_unregistered(self) -> bool {
        matches!(
            self,
            ProfileKey::SshKeys
                | ProfileKey::SshConfirm
                | ProfileKey::SshConfirmEntry
                | ProfileKey::HopsSsh
                | ProfileKey::HopsConfirm
        )
    }

    /// The accepted values, for messages.
    pub fn expected(self) -> &'static str {
        match self {
            ProfileKey::SshKeys => {
                "all, none, or upstream names and SHA256 fingerprints separated by commas \
                 (fido,SHA256:…)"
            }
            ProfileKey::SshConfirm => "always, never, or a duration such as 8h or 1h30m (at most 365d)",
            ProfileKey::HopsSsh | ProfileKey::HopsGit | ProfileKey::HopsGpg => "true or false",
            ProfileKey::Signing => "ssh",
            ProfileKey::Gpg => "sign, decrypt, sign,decrypt or none",
            ProfileKey::GpgKeys => "keygrips (40 hex digits) separated by commas",
            ProfileKey::GpgConfirm
            | ProfileKey::GpgConfirmSign
            | ProfileKey::GpgConfirmDecrypt
            | ProfileKey::SshConfirmEntry => {
                "always, never, or a duration such as 8h or 1h30m (at most 365d)"
            }
            ProfileKey::HopsConfirm => "separate or shared",
        }
    }
}

impl FromStr for ProfileKey {
    type Err = EditError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let keyed = |key: &ProfileKey| *key != ProfileKey::SshConfirmEntry && key.name() == text;
        ProfileKey::ALL.into_iter().find(keyed).ok_or_else(|| EditError::Value {
            key: text.to_owned(),
            message: format!(
                "unknown profile key; known keys: {}",
                ProfileKey::ALL.map(ProfileKey::name).join(", ")
            ),
        })
    }
}

/// `KEY=VALUE` for [`ConfigDocument::set_profile`], parsed and checked.
#[derive(Debug, Clone)]
pub struct ProfileSetting {
    key: ProfileKey,
    value: Value,
    /// For [`ProfileKey::SshConfirmEntry`]: the entry of `ssh.keys`, as the
    /// configuration writes it (an upstream name or `SHA256:…`).
    entry: Option<String>,
}

/// The entry in `ssh.confirm[ENTRY]` as the configuration writes it: an upstream name,
/// or `SHA256:…` (a public key line becomes its fingerprint).
fn confirm_entry(text: &str) -> Result<String, EditError> {
    let invalid = |message: String| EditError::Value { key: "ssh.confirm[ENTRY]".to_owned(), message };
    match KeyEntry::parse(text) {
        Ok(KeyEntry::Upstream(name)) if valid_name(&name) => Ok(name),
        Ok(KeyEntry::Upstream(name)) => {
            Err(invalid(format!("{name:?} is not an upstream name or a SHA256 fingerprint")))
        }
        Ok(entry) => Ok(entry.to_string()),
        Err(message) => Err(invalid(message)),
    }
}

/// `KEY` of `--unset KEY`: a profile key, or `ssh.confirm[ENTRY]` with its entry.
pub fn parse_unset(text: &str) -> Result<(ProfileKey, Option<String>), EditError> {
    let text = text.trim();
    if let Some(entry) = text.strip_prefix("ssh.confirm[").and_then(|rest| rest.strip_suffix(']')) {
        return Ok((ProfileKey::SshConfirmEntry, Some(confirm_entry(entry)?)));
    }
    Ok((text.parse()?, None))
}

impl ProfileSetting {
    /// The key.
    pub fn key(&self) -> ProfileKey {
        self.key
    }

    /// The entry of `ssh.confirm[ENTRY]`.
    pub fn entry(&self) -> Option<&str> {
        self.entry.as_deref()
    }

    /// Parses `KEY=VALUE`, e.g. `ssh.keys=fido,yubikey`, `ssh.confirm=8h`, `hops.ssh=false`,
    /// `signing=ssh`, `gpg=sign,decrypt`.
    pub fn parse(text: &str) -> Result<ProfileSetting, EditError> {
        let Some((key, value)) = text.split_once('=') else {
            return Err(EditError::Value {
                key: text.to_owned(),
                message: "expected KEY=VALUE, e.g. ssh.keys=all".to_owned(),
            });
        };
        // `ssh.confirm[ENTRY]=VALUE`: ENTRY may hold `=` (a public key line).
        let (key, entry, value) = match text.trim_start().strip_prefix("ssh.confirm[") {
            Some(rest) => {
                let (entry, value) = rest.rsplit_once("]=").ok_or_else(|| EditError::Value {
                    key: text.to_owned(),
                    message: "expected ssh.confirm[ENTRY]=VALUE".to_owned(),
                })?;
                (ProfileKey::SshConfirmEntry, Some(confirm_entry(entry)?), value)
            }
            None => (key.trim().parse::<ProfileKey>()?, None, value),
        };
        let value = value.trim();
        let invalid = || EditError::Value {
            key: key.name().to_owned(),
            message: format!("expected {}", key.expected()),
        };
        let value: Value = match key {
            ProfileKey::SshKeys => match value {
                "all" => "all".into(),
                "none" | "" => Value::Array(toml_edit::Array::new()),
                list => {
                    let mut entries = toml_edit::Array::new();
                    for text in list.split(',').map(str::trim) {
                        let entry = match KeyEntry::parse(text) {
                            Ok(KeyEntry::Upstream(name))
                                if !valid_name(&name) || name == "all" || name == "none" =>
                            {
                                return Err(EditError::Value {
                                    key: key.name().to_owned(),
                                    message: format!(
                                        "{name:?} is not an upstream name or a SHA256 fingerprint; \
                                         expected {}",
                                        key.expected()
                                    ),
                                });
                            }
                            // A public key line is written as its fingerprint.
                            Ok(entry) => entry.to_string(),
                            Err(message) => {
                                return Err(EditError::Value { key: key.name().to_owned(), message });
                            }
                        };
                        if !entries.iter().any(|known| known.as_str() == Some(entry.as_str())) {
                            entries.push(entry);
                        }
                    }
                    Value::Array(entries)
                }
            },
            ProfileKey::SshConfirm => match value {
                "always" | "never" => value.into(),
                duration => match parse_duration(duration) {
                    Ok(parsed) if !parsed.is_zero() && parsed <= MAX_DURATION => duration.into(),
                    _ => return Err(invalid()),
                },
            },
            ProfileKey::HopsSsh | ProfileKey::HopsGit | ProfileKey::HopsGpg => match value {
                "true" => true.into(),
                "false" => false.into(),
                _ => return Err(invalid()),
            },
            ProfileKey::Signing => match value {
                "ssh" => "ssh".into(),
                _ => return Err(invalid()),
            },
            ProfileKey::Gpg => {
                let mut operations = toml_edit::Array::new();
                if value != "none" {
                    for operation in value.split(',').map(str::trim) {
                        if !matches!(operation, "sign" | "decrypt") {
                            return Err(invalid());
                        }
                        if !operations.iter().any(|known| known.as_str() == Some(operation)) {
                            operations.push(operation);
                        }
                    }
                }
                Value::Array(operations)
            }
            ProfileKey::GpgConfirm
            | ProfileKey::GpgConfirmSign
            | ProfileKey::GpgConfirmDecrypt
            | ProfileKey::SshConfirmEntry => match value {
                "always" | "never" => value.into(),
                duration => match parse_duration(duration) {
                    Ok(_) => duration.into(),
                    Err(_) => return Err(invalid()),
                },
            },
            ProfileKey::HopsConfirm => match value {
                "separate" | "shared" => value.into(),
                _ => return Err(invalid()),
            },
            ProfileKey::GpgKeys => {
                let mut keygrips = toml_edit::Array::new();
                for text in value.split(',').map(str::trim) {
                    let Some(keygrip) = crate::load::parse_keygrip(text) else {
                        return Err(EditError::Value {
                            key: key.name().to_owned(),
                            message: format!(
                                "{text:?} is not a keygrip (40 hex digits, gpg -K --with-keygrip); expected {}",
                                key.expected()
                            ),
                        });
                    };
                    if !keygrips.iter().any(|known| known.as_str() == Some(keygrip.as_str())) {
                        keygrips.push(keygrip);
                    }
                }
                Value::Array(keygrips)
            }
        };
        Ok(ProfileSetting { key, value, entry })
    }
}

/// A `[daemon]` key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonKey {
    /// `socket`.
    Socket,
    /// `forward_socket`.
    ForwardSocket,
    /// `control_socket`.
    ControlSocket,
    /// `audit_log`.
    AuditLog,
}

impl DaemonKey {
    /// Every key.
    pub const ALL: [DaemonKey; 4] =
        [DaemonKey::Socket, DaemonKey::ForwardSocket, DaemonKey::ControlSocket, DaemonKey::AuditLog];

    /// The TOML key.
    pub fn name(self) -> &'static str {
        match self {
            DaemonKey::Socket => "socket",
            DaemonKey::ForwardSocket => "forward_socket",
            DaemonKey::ControlSocket => "control_socket",
            DaemonKey::AuditLog => "audit_log",
        }
    }
}

/// A `[vault.keepassxc]` key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepassxcKey {
    /// `database`.
    Database,
    /// `key_file`.
    KeyFile,
}

impl KeepassxcKey {
    /// The TOML key.
    pub fn name(self) -> &'static str {
        match self {
            KeepassxcKey::Database => "database",
            KeepassxcKey::KeyFile => "key_file",
        }
    }
}

/// Sets `allow` or `keys` of a profile's `gpg`. The list form `gpg = [...]` holds only
/// the operations; `keys` turns it into `gpg = { allow = [...], keys = [...] }`, and the
/// operations of the table form are set in its `allow`.
fn set_gpg(profile: &mut dyn TableLike, name: &str, part: &str, value: Value) -> Result<(), EditError> {
    let table_form = profile.get("gpg").is_some_and(|item| item.as_table_like().is_some());
    if part == "allow" && !table_form {
        set_value(profile, "gpg", value);
        return Ok(());
    }
    if !table_form {
        let mut table = InlineTable::new();
        if let Some(allow) = profile.get("gpg").and_then(Item::as_value).cloned() {
            let mut allow = allow;
            allow.decor_mut().clear();
            table.insert("allow", allow);
        }
        let mut table = Value::InlineTable(table);
        if let Some(old) = profile.get("gpg").and_then(Item::as_value) {
            *table.decor_mut() = old.decor().clone();
        }
        profile.insert("gpg", Item::Value(table));
    }
    let inline = profile.get("gpg").is_some_and(Item::is_inline_table);
    let table = profile
        .get_mut("gpg")
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| unsupported(format!("profile.{name}.gpg")))?;
    match table.get_mut(part) {
        Some(_) => set_value(table, part, value),
        None => append_value(table, part, value, inline),
    }
    Ok(())
}

/// The entry of `ssh.keys` an array element stands for: a string, or a table with `key`
/// or `upstream`.
fn key_entry_of(value: &Value) -> Option<KeyEntry> {
    match value {
        Value::String(text) => KeyEntry::parse(text.value()).ok(),
        Value::InlineTable(table) => {
            let text = table.get("key").or_else(|| table.get("upstream"))?.as_str()?;
            KeyEntry::parse(text).ok()
        }
        _ => None,
    }
}

/// `value` (a new `ssh.keys` array of strings) with every entry that the profile's
/// current `ssh.keys` writes as a table (`{ key|upstream = …, confirm = … }`) taken over
/// as that table, so `ssh.keys=` never drops a per-entry confirm of an entry that stays.
fn keep_entry_tables(profile: &dyn TableLike, value: Value) -> Value {
    let Value::Array(new) = value else { return value };
    let old: Vec<Value> = profile
        .get("ssh")
        .and_then(Item::as_table_like)
        .and_then(|ssh| ssh.get("keys"))
        .and_then(Item::as_array)
        .map(|array| array.iter().filter(|value| value.is_inline_table()).cloned().collect())
        .unwrap_or_default();
    let mut kept = toml_edit::Array::new();
    for value in new.iter() {
        let entry = key_entry_of(value);
        let table = old.iter().find(|old| entry.is_some() && key_entry_of(old) == entry);
        let mut value = table.cloned().unwrap_or_else(|| value.clone());
        value.decor_mut().clear();
        kept.push_formatted(value);
    }
    kept.fmt();
    Value::Array(kept)
}

/// Sets `outer.inner` of a profile (`ssh.keys`, …) as [`ConfigDocument::set_profile`]
/// does for nested keys.
fn set_nested(
    profile: &mut dyn TableLike,
    name: &str,
    outer: &str,
    inner: &str,
    value: Value,
) -> Result<(), EditError> {
    if profile.get(outer).is_none() {
        profile.insert(outer, Item::Value(Value::InlineTable(InlineTable::new())));
    }
    let inline = profile.get(outer).is_some_and(Item::is_inline_table);
    let table = profile
        .get_mut(outer)
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| unsupported(format!("profile.{name}.{outer}")))?;
    match table.get_mut(inner) {
        Some(_) => set_value(table, inner, value),
        None => append_value(table, inner, value, inline),
    }
    Ok(())
}

/// Sets `sign` or `decrypt` of a profile's `gpg.confirm`. A single `confirm = "…"`
/// becomes `{ sign = …, decrypt = … }` with the other operation keeping its value.
fn set_gpg_confirm(
    profile: &mut dyn TableLike,
    name: &str,
    part: &str,
    value: Value,
) -> Result<(), EditError> {
    let current = profile
        .get("gpg")
        .and_then(Item::as_table_like)
        .and_then(|gpg| gpg.get("confirm"))
        .and_then(Item::as_value)
        .cloned();
    let mut table = match current {
        Some(Value::InlineTable(table)) => table,
        Some(Value::String(both)) => {
            let mut table = InlineTable::new();
            let both = both.value().clone();
            table.insert("sign", both.as_str().into());
            table.insert("decrypt", both.as_str().into());
            table
        }
        Some(_) => return Err(unsupported(format!("profile.{name}.gpg.confirm"))),
        None => InlineTable::new(),
    };
    let mut value = value;
    value.decor_mut().clear();
    match table.get_mut(part) {
        Some(old) => *old = value,
        None => {
            table.insert(part, value);
        }
    }
    table.fmt();
    set_gpg(profile, name, "confirm", Value::InlineTable(table))
}

/// Removes `sign` or `decrypt` from a profile's `gpg.confirm` (that operation: no
/// dialog); a `confirm` left empty goes, and so does a table form left with `allow`.
fn unset_gpg_confirm(profile: &mut dyn TableLike, name: &str, part: &str) -> Result<(), EditError> {
    let current = profile
        .get("gpg")
        .and_then(Item::as_table_like)
        .and_then(|gpg| gpg.get("confirm"))
        .and_then(Item::as_value)
        .cloned();
    match current {
        None => Ok(()),
        Some(Value::String(both)) => {
            // The other operation keeps the value.
            let other = if part == "sign" { "decrypt" } else { "sign" };
            let mut table = InlineTable::new();
            table.insert(other, both.value().as_str().into());
            table.fmt();
            set_gpg(profile, name, "confirm", Value::InlineTable(table))
        }
        Some(Value::InlineTable(mut table)) => {
            table.remove(part);
            if table.is_empty() {
                return unset_gpg_part(profile, name, "confirm");
            }
            table.fmt();
            set_gpg(profile, name, "confirm", Value::InlineTable(table))
        }
        Some(_) => Err(unsupported(format!("profile.{name}.gpg.confirm"))),
    }
}

/// Sets (`Some`) or removes (`None`) the `confirm` of the entry `entry` (an upstream
/// name or `SHA256:…`) of a profile's `ssh.keys`: a string entry becomes
/// `{ key|upstream = …, confirm = … }`, and back when the confirm goes.
fn set_entry_confirm(
    profile: &mut dyn TableLike,
    name: &str,
    entry: &str,
    value: Option<Value>,
) -> Result<(), EditError> {
    let wanted = KeyEntry::parse(entry)
        .map_err(|message| EditError::Value { key: "ssh.confirm[ENTRY]".to_owned(), message })?;
    let location = format!("profile.{name}.ssh.keys");
    let not_listed = || EditError::Value {
        key: format!("ssh.confirm[{entry}]"),
        message: format!("{entry} is not an entry of {location}; add it to ssh.keys first"),
    };
    let keys = profile
        .get_mut("ssh")
        .and_then(Item::as_table_like_mut)
        .and_then(|ssh| ssh.get_mut("keys"))
        .ok_or_else(not_listed)?
        .as_array_mut()
        .ok_or_else(not_listed)?;
    let entry_of = |value: &Value| -> Option<(KeyEntry, String, &'static str)> {
        match value {
            Value::String(text) => {
                let text = text.value().clone();
                KeyEntry::parse(&text).ok().map(|parsed| {
                    let field = if matches!(parsed, KeyEntry::Key(_)) { "key" } else { "upstream" };
                    (parsed, text, field)
                })
            }
            Value::InlineTable(table) => {
                let (field, text) = match (table.get("key"), table.get("upstream")) {
                    (Some(text), None) => ("key", text.as_str()?),
                    (None, Some(text)) => ("upstream", text.as_str()?),
                    _ => return None,
                };
                KeyEntry::parse(text).ok().map(|parsed| (parsed, text.to_owned(), field))
            }
            _ => None,
        }
    };
    let found: Vec<usize> = keys
        .iter()
        .enumerate()
        .filter(|(_, value)| entry_of(value).is_some_and(|(parsed, _, _)| parsed == wanted))
        .map(|(index, _)| index)
        .collect();
    let index = match found.as_slice() {
        [] => return Err(not_listed()),
        [index] => *index,
        several => {
            return Err(EditError::Value {
                key: format!("ssh.confirm[{entry}]"),
                message: format!(
                    "{entry} is listed {} times in {location}; keep one entry, then set its confirm",
                    several.len()
                ),
            });
        }
    };
    let (_, text, field) = entry_of(keys.get(index).expect("found above")).expect("found above");
    let replacement = match value {
        Some(mut value) => {
            value.decor_mut().clear();
            let mut table = InlineTable::new();
            table.insert(field, text.as_str().into());
            table.insert("confirm", value);
            table.fmt();
            Value::InlineTable(table)
        }
        None => Value::from(text.as_str()),
    };
    keys.replace(index, replacement);
    Ok(())
}

/// Removes `part` (`keys` or `confirm`) from a profile's `gpg`. The table form left with
/// only `allow` goes back to the list form.
fn unset_gpg_part(profile: &mut dyn TableLike, name: &str, part: &str) -> Result<(), EditError> {
    let inline = profile.get("gpg").is_some_and(Item::is_inline_table);
    let Some(table) = profile.get_mut("gpg").and_then(Item::as_table_like_mut) else {
        return Ok(());
    };
    remove_value(table, part, inline);
    if table.is_empty() {
        profile.remove("gpg");
        return Ok(());
    }
    let only_allow = table.len() == 1 && table.contains_key("allow");
    if only_allow && inline {
        let mut allow = table
            .get("allow")
            .and_then(Item::as_value)
            .cloned()
            .ok_or_else(|| unsupported(format!("profile.{name}.gpg.allow")))?;
        allow.decor_mut().clear();
        set_value(profile, "gpg", allow);
    }
    Ok(())
}

/// The message for a part of the file written in a form ctl does not edit.
fn unsupported(location: impl Into<String>) -> EditError {
    EditError::Unsupported { location: location.into() }
}

/// Replaces the value of `key` in `table`, keeping the comments around an old value, or
/// adds it.
fn set_value(table: &mut dyn TableLike, key: &str, mut value: Value) {
    match table.get_mut(key) {
        Some(Item::Value(old)) => {
            *value.decor_mut() = old.decor().clone();
            *old = value;
        }
        _ => {
            table.insert(key, Item::Value(value));
        }
    }
}

/// Adds `key` at the end of `table`. In an inline table the new value takes over the
/// spacing before the closing brace, so `{ a = 1 }` becomes `{ a = 1, b = 2 }`.
fn append_value(table: &mut dyn TableLike, key: &str, mut value: Value, inline: bool) {
    if !inline {
        table.insert(key, Item::Value(value));
        return;
    }
    let last = table.iter().last().map(|(last, _)| last.to_owned());
    let inline = last.as_deref().and_then(|last| table.get_mut(last)).and_then(|item| item.as_value_mut());
    match inline {
        Some(previous) => {
            let suffix = previous.decor().suffix().cloned().unwrap_or_else(|| " ".into());
            previous.decor_mut().set_suffix("");
            value.decor_mut().set_prefix(" ");
            value.decor_mut().set_suffix(suffix);
        }
        None => {
            value.decor_mut().set_prefix(" ");
            value.decor_mut().set_suffix(" ");
        }
    }
    table.insert(key, Item::Value(value));
}

/// Removes `key` from `table`. In an inline table the spacing before the closing brace
/// moves to the value that is now last, so `{ a = 1, b = 2 }` becomes `{ a = 1 }`.
fn remove_value(table: &mut dyn TableLike, key: &str, inline: bool) {
    let keys: Vec<String> = table.iter().map(|(key, _)| key.to_owned()).collect();
    let Some(removed) = table.remove(key) else { return };
    let was_last = keys.last().is_some_and(|last| last == key);
    if !inline || !was_last || keys.len() < 2 {
        return;
    }
    let suffix = removed.as_value().and_then(|value| value.decor().suffix().cloned());
    if let (Some(suffix), Some(previous)) =
        (suffix, table.get_mut(&keys[keys.len() - 2]).and_then(Item::as_value_mut))
    {
        previous.decor_mut().set_suffix(suffix);
    }
}

/// The string value of `key` in a table-like item.
fn string_in<'a>(table: &'a dyn TableLike, key: &str) -> Option<&'a str> {
    table.get(key).and_then(Item::as_str)
}

/// A rule as shown in messages: `profile.dev.git[0] (https://github.com/*)`.
fn rule_label(profile: &str, index: usize, url: &str) -> String {
    format!("profile.{profile}.git[{index}] ({url})")
}

/// Quotes a shell word if needed, for the commands in messages.
fn shell_word(word: &str) -> String {
    if !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':' | ',' | '='))
    {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

impl ConfigDocument {
    // ── Reading ────────────────────────────────────────────────────────────────────

    /// The table-like item at `path`, if every part exists and is a table.
    fn table_like(&self, path: &[&str]) -> Option<&dyn TableLike> {
        let mut table: &dyn TableLike = self.doc.as_table();
        for key in path {
            table = table.get(key)?.as_table_like()?;
        }
        Some(table)
    }

    /// The table-like item at `path`, mutable.
    fn table_like_mut(&mut self, path: &[&str]) -> Option<&mut dyn TableLike> {
        let mut table: &mut dyn TableLike = self.doc.as_table_mut();
        for key in path {
            table = table.get_mut(key)?.as_table_like_mut()?;
        }
        Some(table)
    }

    /// The table at `path`, created if missing: intermediate tables as implicit tables
    /// (no header of their own), a new last one with a header. Existing tables keep how
    /// they are written.
    fn ensure_table(&mut self, path: &[&str]) -> Result<&mut Table, EditError> {
        let mut table = self.doc.as_table_mut();
        for (index, key) in path.iter().enumerate() {
            let last = index + 1 == path.len();
            let item = table.entry(key).or_insert_with(|| {
                let mut new = Table::new();
                new.set_implicit(!last);
                Item::Table(new)
            });
            table = item.as_table_mut().ok_or_else(|| unsupported(path[..=index].join(".")))?;
        }
        Ok(table)
    }

    /// Whether the file writes the key at the dotted `path`, e.g.
    /// `["profile", "dev", "ssh", "confirm"]` (`config show` marks the rest as built in).
    pub fn contains(&self, path: &[&str]) -> bool {
        match path.split_last() {
            None => true,
            Some((last, parents)) => self.table_like(parents).is_some_and(|table| table.contains_key(last)),
        }
    }

    /// The string written at the dotted `path`, if any.
    pub fn string_at(&self, path: &[&str]) -> Option<&str> {
        let (last, parents) = path.split_last()?;
        self.table_like(parents).and_then(|table| string_in(table, last))
    }

    /// Whether git rule `index` of profile `profile` writes `key`.
    pub fn rule_contains(&self, profile: &str, index: usize, key: &str) -> bool {
        match self.table_like(&["profile", profile]).and_then(|table| table.get("git")) {
            Some(Item::ArrayOfTables(rules)) => rules.get(index).is_some_and(|rule| rule.contains_key(key)),
            _ => false,
        }
    }

    /// The names of the tables under `section` (`source`, `profile`, `server`).
    fn names(&self, section: &str) -> Vec<String> {
        self.table_like(&[section])
            .map(|table| table.iter().map(|(name, _)| name.to_owned()).collect())
            .unwrap_or_default()
    }

    /// The `[[agent.upstream]]` names, in file order.
    pub fn upstream_names(&self) -> Vec<String> {
        let Some(item) = self.table_like(&["agent"]).and_then(|agent| agent.get("upstream")) else {
            return Vec::new();
        };
        match item {
            Item::ArrayOfTables(array) => {
                array.iter().filter_map(|table| string_in(table, "name").map(str::to_owned)).collect()
            }
            Item::Value(Value::Array(array)) => array
                .iter()
                .filter_map(|value| value.as_inline_table().and_then(|t| t.get("name")?.as_str()))
                .map(str::to_owned)
                .collect(),
            _ => Vec::new(),
        }
    }

    /// `agent.add_to`, if written.
    fn add_to(&self) -> Option<String> {
        self.table_like(&["agent"]).and_then(|agent| string_in(agent, "add_to")).map(str::to_owned)
    }

    /// Profiles whose `ssh.keys` list names `upstream`.
    fn profiles_showing(&self, upstream: &str) -> Vec<String> {
        let mut found = Vec::new();
        for name in self.names("profile") {
            let Some(keys) = self
                .table_like(&["profile", &name, "ssh"])
                .and_then(|ssh| ssh.get("keys"))
                .and_then(Item::as_array)
            else {
                continue;
            };
            // Strings and `{ upstream = …, confirm = … }` tables alike.
            if keys.iter().filter_map(key_entry_of).any(|entry| entry.to_string() == upstream) {
                found.push(name);
            }
        }
        found
    }

    /// `(profile, index, url, source)` of every git rule.
    fn rules(&self) -> Vec<(String, usize, String, String)> {
        let mut found = Vec::new();
        for profile in self.names("profile") {
            let Some(Item::ArrayOfTables(rules)) =
                self.table_like(&["profile", &profile]).and_then(|table| table.get("git"))
            else {
                continue;
            };
            for (index, rule) in rules.iter().enumerate() {
                found.push((
                    profile.clone(),
                    index,
                    string_in(rule, "url").unwrap_or_default().to_owned(),
                    string_in(rule, "source").unwrap_or_default().to_owned(),
                ));
            }
        }
        found
    }

    /// The servers whose `profile` is `profile`.
    fn servers_with_profile(&self, profile: &str) -> Vec<String> {
        self.names("server")
            .into_iter()
            .filter(|server| {
                self.table_like(&["server", server]).and_then(|t| string_in(t, "profile")) == Some(profile)
            })
            .collect()
    }

    /// Whether `[section.name]` exists.
    fn has(&self, section: &str, name: &str) -> bool {
        self.table_like(&[section]).is_some_and(|table| table.contains_key(name))
    }

    // ── [agent] ────────────────────────────────────────────────────────────────────

    /// Appends `[[agent.upstream]]` with `name` and `socket` (a path or
    /// `gpgconf:<name>`), creating `[agent]` if needed.
    pub fn add_upstream(&mut self, name: &str, socket: &str) -> Result<(), EditError> {
        if self.upstream_names().iter().any(|known| known == name) {
            return Err(EditError::Exists { table: format!("[[agent.upstream]] {name:?}") });
        }
        let existed = self.table_like(&["agent"]).is_some();
        let agent = self.ensure_table(&["agent"])?;
        if !existed {
            // Only [[agent.upstream]] below: no [agent] header of its own.
            agent.set_implicit(true);
        }
        let item = agent.entry("upstream").or_insert_with(|| Item::ArrayOfTables(ArrayOfTables::new()));
        let upstreams = item.as_array_of_tables_mut().ok_or_else(|| unsupported("agent.upstream"))?;
        let mut table = Table::new();
        table.insert("name", toml_edit::value(name));
        table.insert("socket", toml_edit::value(socket));
        upstreams.push(table);
        Ok(())
    }

    /// Changes the socket of `[[agent.upstream]]` `name`.
    pub fn set_upstream_socket(&mut self, name: &str, socket: &str) -> Result<(), EditError> {
        let table = self.upstream_mut(name)?;
        set_value(table, "socket", socket.into());
        Ok(())
    }

    fn upstream_mut(&mut self, name: &str) -> Result<&mut Table, EditError> {
        let not_found = || EditError::NotFound { table: format!("[[agent.upstream]] {name:?}") };
        let item = self
            .table_like_mut(&["agent"])
            .and_then(|agent| agent.get_mut("upstream"))
            .ok_or_else(not_found)?;
        let upstreams = item.as_array_of_tables_mut().ok_or_else(|| unsupported("agent.upstream"))?;
        upstreams.iter_mut().find(|table| string_in(*table, "name") == Some(name)).ok_or_else(not_found)
    }

    /// Removes `[[agent.upstream]]` `name`. Refused while `agent.add_to` or a profile's
    /// `ssh.keys` names it.
    pub fn remove_upstream(&mut self, name: &str) -> Result<(), EditError> {
        self.upstream_mut(name)?;
        let mut users = Vec::new();
        let mut fixes = Vec::new();
        if self.add_to().as_deref() == Some(name) {
            users.push("agent.add_to".to_owned());
            fixes.push("credential-bridge-ctl agent set --add-to OTHER (or --no-add-to)".to_owned());
        }
        for profile in self.profiles_showing(name) {
            users.push(format!("profile.{profile}.ssh.keys"));
            fixes.push(format!(
                "credential-bridge-ctl profile key remove {} {}",
                shell_word(&profile),
                shell_word(name)
            ));
        }
        if !users.is_empty() {
            return Err(EditError::InUse { item: format!("upstream {name:?}"), users, fixes });
        }
        let Some(Item::ArrayOfTables(upstreams)) =
            self.table_like_mut(&["agent"]).and_then(|agent| agent.get_mut("upstream"))
        else {
            return Err(unsupported("agent.upstream"));
        };
        upstreams.retain(|table| string_in(table, "name") != Some(name));
        let empty = upstreams.is_empty();
        if empty && let Some(agent) = self.table_like_mut(&["agent"]) {
            agent.remove("upstream");
            if agent.is_empty() {
                self.doc.remove("agent");
            }
        }
        Ok(())
    }

    /// Sets `agent.add_to` to `name` (an existing upstream), or removes it with `None`.
    pub fn set_add_to(&mut self, name: Option<&str>) -> Result<(), EditError> {
        match name {
            Some(name) => {
                if !self.upstream_names().iter().any(|known| known == name) {
                    return Err(EditError::NotFound { table: format!("[[agent.upstream]] {name:?}") });
                }
                let agent = self.ensure_table(&["agent"])?;
                agent.set_implicit(false);
                set_value(agent, "add_to", name.into());
            }
            None => {
                if let Some(agent) = self.table_like_mut(&["agent"]) {
                    agent.remove("add_to");
                    if agent.is_empty() {
                        self.doc.remove("agent");
                    }
                }
            }
        }
        Ok(())
    }

    // ── [source.*] ─────────────────────────────────────────────────────────────────

    /// Adds `[source.<name>]`. Errors with [`EditError::Exists`] if the table exists.
    pub fn add_source(&mut self, name: &str, source: &NewSource) -> Result<(), EditError> {
        if self.has("source", name) {
            return Err(EditError::Exists { table: format!("source.{name}") });
        }
        let mut table = Table::new();
        let host = |table: &mut Table, host: &Option<String>| {
            if let Some(host) = host.as_deref().filter(|host| *host != crate::load::GITHUB_HOST) {
                table.insert("host", toml_edit::value(host));
            }
        };
        match source {
            NewSource::GithubGh { host: h, user } => {
                table.insert("type", toml_edit::value("github"));
                table.insert("auth", toml_edit::value("gh"));
                host(&mut table, h);
                if let Some(user) = user {
                    table.insert("user", toml_edit::value(user.as_str()));
                }
            }
            NewSource::GithubPat { host: h, token } => {
                table.insert("type", toml_edit::value("github"));
                table.insert("auth", toml_edit::value("pat"));
                host(&mut table, h);
                table.insert("token", toml_edit::value(token.to_string()));
            }
            NewSource::GithubApp { host: h, api_url, app_id, private_key, max_permissions } => {
                let app_id = i64::try_from(*app_id).map_err(|_| EditError::Value {
                    key: format!("source.{name}.app_id"),
                    message: "app_id is too large".to_owned(),
                })?;
                table.insert("type", toml_edit::value("github"));
                table.insert("auth", toml_edit::value("app"));
                host(&mut table, h);
                if let Some(api_url) = api_url {
                    table.insert("api_url", toml_edit::value(api_url.as_str()));
                }
                table.insert("app_id", toml_edit::value(app_id));
                table.insert("private_key", toml_edit::value(private_key.to_string()));
                table.insert("max_permissions", toml_edit::value(permissions_table(max_permissions)));
            }
            NewSource::Gitlab { host, token } | NewSource::Forgejo { host, token, .. } => {
                let kind = match source {
                    NewSource::Gitlab { .. } => "gitlab",
                    NewSource::Forgejo { gitea: true, .. } => "gitea",
                    _ => "forgejo",
                };
                table.insert("type", toml_edit::value(kind));
                table.insert("host", toml_edit::value(host.as_str()));
                table.insert("auth", toml_edit::value("token"));
                table.insert("token", toml_edit::value(token.to_string()));
            }
            NewSource::Helper { helper } => {
                table.insert("type", toml_edit::value("helper"));
                table.insert("helper", toml_edit::value(helper.as_str()));
            }
        }
        let sources = self.parent_table("source")?;
        sources.insert(name, Item::Table(table));
        Ok(())
    }

    /// Removes `[source.<name>]`. Refused while a git rule uses it.
    pub fn remove_source(&mut self, name: &str) -> Result<(), EditError> {
        if !self.has("source", name) {
            return Err(EditError::NotFound { table: format!("source.{name}") });
        }
        let (users, fixes): (Vec<String>, Vec<String>) = self
            .rules()
            .into_iter()
            .filter(|(_, _, _, source)| source == name)
            .map(|(profile, index, url, _)| {
                (
                    rule_label(&profile, index, &url),
                    format!(
                        "credential-bridge-ctl profile rule remove {} {}",
                        shell_word(&profile),
                        shell_word(&url)
                    ),
                )
            })
            .unzip();
        if !users.is_empty() {
            return Err(EditError::InUse { item: format!("source {name:?}"), users, fixes });
        }
        self.remove_child("source", name);
        Ok(())
    }

    /// Sets `cache` of `[source.<name>]`: `false` writes `cache = false`, `true` removes
    /// the key (the default). Whether the source's kind takes `cache` is checked when the
    /// document is validated.
    pub fn set_source_cache(&mut self, name: &str, cache: bool) -> Result<(), EditError> {
        let source = self
            .table_like_mut(&["source", name])
            .ok_or_else(|| EditError::NotFound { table: format!("source.{name}") })?;
        if cache {
            source.remove("cache");
        } else {
            set_value(source, "cache", false.into());
        }
        Ok(())
    }

    /// Sets `user` of the gh source `[source.<name>]`; `None` removes it (the account
    /// active in gh). Refused for other kinds of source.
    pub fn set_source_user(&mut self, name: &str, user: Option<&str>) -> Result<(), EditError> {
        let source = self
            .table_like_mut(&["source", name])
            .ok_or_else(|| EditError::NotFound { table: format!("source.{name}") })?;
        if string_in(source, "type") != Some("github") || string_in(source, "auth") != Some("gh") {
            return Err(EditError::Value {
                key: format!("source.{name}.user"),
                message: "user is only for gh sources (type = \"github\", auth = \"gh\")".to_owned(),
            });
        }
        match user {
            Some(user) => set_value(source, "user", user.into()),
            None => {
                source.remove("user");
            }
        }
        Ok(())
    }

    /// Sets (`Some`) or removes (`None`) the key `key` (`host`, `token`, `private_key`,
    /// `max_permissions`, …) of `[source.<name>]`. Whether the source takes it is checked
    /// when the document is validated.
    fn set_source_field(&mut self, name: &str, key: &str, value: Option<Value>) -> Result<(), EditError> {
        let source = self
            .table_like_mut(&["source", name])
            .ok_or_else(|| EditError::NotFound { table: format!("source.{name}") })?;
        match value {
            Some(value) => set_value(source, key, value),
            None => {
                source.remove(key);
            }
        }
        Ok(())
    }

    /// Sets the `host` of `[source.<name>]` (lower case; `github.com` is written as no
    /// host, the default of GitHub sources).
    pub fn set_source_host(&mut self, name: &str, host: &str) -> Result<(), EditError> {
        let host = host.to_ascii_lowercase();
        let github = self
            .table_like(&["source", name])
            .is_some_and(|source| string_in(source, "type") == Some("github"));
        let value = (!(github && host == crate::load::GITHUB_HOST)).then(|| host.as_str().into());
        self.set_source_field(name, "host", value)
    }

    /// Sets the secret reference `token` or `private_key` of `[source.<name>]`.
    pub fn set_source_reference(
        &mut self,
        name: &str,
        key: &str,
        reference: &SecretRef,
    ) -> Result<(), EditError> {
        if !matches!(key, "token" | "private_key") {
            return Err(EditError::Value {
                key: format!("source.{name}.{key}"),
                message: "only token and private_key hold references".to_owned(),
            });
        }
        self.set_source_field(name, key, Some(reference.to_string().into()))
    }

    /// Replaces the `max_permissions` of the GitHub App source `[source.<name>]`.
    pub fn set_source_max_permissions(
        &mut self,
        name: &str,
        permissions: &Permissions,
    ) -> Result<(), EditError> {
        self.set_source_field(
            name,
            "max_permissions",
            Some(Value::InlineTable(permissions_table(permissions))),
        )
    }

    /// Sets (`Some`) or removes (`None`) the `confirm` of `[source.<name>]`.
    pub fn set_source_confirm(
        &mut self,
        name: &str,
        confirm: Option<&ConfirmSetting>,
    ) -> Result<(), EditError> {
        let source = self
            .table_like_mut(&["source", name])
            .ok_or_else(|| EditError::NotFound { table: format!("source.{name}") })?;
        match confirm {
            Some(confirm) => set_value(source, "confirm", confirm.value()),
            None => {
                source.remove("confirm");
            }
        }
        Ok(())
    }

    /// Removes `[section.name]` and an implicit `[section]` left empty.
    fn remove_child(&mut self, section: &str, name: &str) -> bool {
        let Some(table) = self.table_like_mut(&[section]) else { return false };
        let removed = table.remove(name).is_some();
        if table.is_empty() && self.doc.get(section).and_then(Item::as_table).is_some_and(Table::is_implicit)
        {
            self.doc.remove(section);
        }
        removed
    }

    // ── [profile.*] ────────────────────────────────────────────────────────────────

    /// Refuses `name` for a new profile: `unregistered` is built in, and the name must be
    /// free.
    fn new_profile_name(&self, name: &str) -> Result<(), EditError> {
        if name == UNREGISTERED_PROFILE {
            return Err(EditError::Value {
                key: format!("profile.{name}"),
                message: "profile.unregistered is built in; change it with \
                          credential-bridge-ctl profile key|hops unregistered …"
                    .to_owned(),
            });
        }
        if self.has("profile", name) {
            return Err(EditError::Exists { table: format!("profile.{name}") });
        }
        Ok(())
    }

    /// Adds `[profile.<to>]` as a copy of `[profile.<from>]`, its git rules included.
    pub fn copy_profile(&mut self, from: &str, to: &str) -> Result<(), EditError> {
        self.new_profile_name(to)?;
        // Its table holds only what differs from its own built-in defaults, which no
        // other profile has; a copy would get looser than the original.
        if from == UNREGISTERED_PROFILE {
            return Err(EditError::Value {
                key: format!("profile.{to}"),
                message: "profile.unregistered is built in with defaults of its own and cannot be copied; \
                          add an empty profile and give it what it needs"
                    .to_owned(),
            });
        }
        let item = self
            .table_like(&["profile"])
            .and_then(|profiles| profiles.get(from))
            .cloned()
            .ok_or_else(|| EditError::NotFound { table: format!("profile.{from}") })?;
        let profiles = self.parent_table("profile")?;
        profiles.insert(to, item);
        Ok(())
    }

    /// Removes the `confirm` of the entry `entry` of `ssh.keys` in profile `name` (it
    /// takes `ssh.confirm` again); the entry is written as a string again.
    pub fn unset_entry_confirm(&mut self, name: &str, entry: &str) -> Result<(), EditError> {
        if name == UNREGISTERED_PROFILE && !self.has("profile", name) {
            return Ok(());
        }
        let profile = self.profile_mut(name)?;
        set_entry_confirm(profile, name, entry, None)
    }

    /// Adds an empty `[profile.<name>]` (a profile without `ssh` shows no keys and has
    /// no rules). `unregistered` is built in and cannot be added.
    pub fn add_profile(&mut self, name: &str) -> Result<(), EditError> {
        self.new_profile_name(name)?;
        let profiles = self.parent_table("profile")?;
        profiles.insert(name, Item::Table(Table::new()));
        Ok(())
    }

    /// The table of profile `name`; `[profile.unregistered]` is created if missing.
    fn profile_mut(&mut self, name: &str) -> Result<&mut dyn TableLike, EditError> {
        if name == UNREGISTERED_PROFILE && !self.has("profile", name) {
            let profiles = self.parent_table("profile")?;
            profiles.insert(name, Item::Table(Table::new()));
        }
        if !self.has("profile", name) {
            return Err(EditError::NotFound { table: format!("profile.{name}") });
        }
        self.table_like_mut(&["profile", name]).ok_or_else(|| unsupported(format!("profile.{name}")))
    }

    /// Sets one field of profile `name`. In `profile.unregistered` only `ssh.keys`,
    /// `ssh.confirm` and `hops.ssh` may be set; `[profile.unregistered]` is created when
    /// needed.
    pub fn set_profile(&mut self, name: &str, setting: &ProfileSetting) -> Result<(), EditError> {
        if name == UNREGISTERED_PROFILE && !setting.key.allowed_in_unregistered() {
            return Err(EditError::Value {
                key: format!("profile.{name}.{}", setting.key.name()),
                message: "profile.unregistered allows only ssh.keys, ssh.confirm and hops.ssh: hosts \
                          without a [server.*] entry never get tokens, gpg or signing"
                    .to_owned(),
            });
        }
        let profile = self.profile_mut(name)?;
        match setting.key {
            ProfileKey::Gpg => return set_gpg(profile, name, "allow", setting.value.clone()),
            ProfileKey::GpgKeys => return set_gpg(profile, name, "keys", setting.value.clone()),
            ProfileKey::GpgConfirm => return set_gpg(profile, name, "confirm", setting.value.clone()),
            ProfileKey::GpgConfirmSign => {
                return set_gpg_confirm(profile, name, "sign", setting.value.clone());
            }
            ProfileKey::GpgConfirmDecrypt => {
                return set_gpg_confirm(profile, name, "decrypt", setting.value.clone());
            }
            ProfileKey::SshConfirmEntry => {
                let entry = setting.entry.as_deref().unwrap_or_default();
                return set_entry_confirm(profile, name, entry, Some(setting.value.clone()));
            }
            ProfileKey::SshKeys => {
                // Entries that stay keep their table form with their own confirm.
                let value = keep_entry_tables(profile, setting.value.clone());
                return set_nested(profile, name, "ssh", "keys", value);
            }
            _ => {}
        }
        let (outer, inner) = setting.key.parts();
        match inner {
            None => set_value(profile, outer, setting.value.clone()),
            Some(inner) => {
                if profile.get(outer).is_none() {
                    let mut table = InlineTable::new();
                    // A profile without ssh shows no keys; `keys = []` says the same and
                    // lets ssh hold its confirm.
                    if setting.key == ProfileKey::SshConfirm {
                        table.insert("keys", Value::Array(toml_edit::Array::new()));
                    }
                    profile.insert(outer, Item::Value(Value::InlineTable(table)));
                }
                let inline = profile.get(outer).is_some_and(Item::is_inline_table);
                let table = profile
                    .get_mut(outer)
                    .and_then(Item::as_table_like_mut)
                    .ok_or_else(|| unsupported(format!("profile.{name}.{outer}")))?;
                match table.get_mut(inner) {
                    Some(_) => set_value(table, inner, setting.value.clone()),
                    None => append_value(table, inner, setting.value.clone(), inline),
                }
            }
        }
        Ok(())
    }

    /// Removes one field of profile `name`; a `ssh` or `hops` table left empty goes too.
    /// Nothing happens if it is not set.
    pub fn unset_profile(&mut self, name: &str, key: ProfileKey) -> Result<(), EditError> {
        if name == UNREGISTERED_PROFILE && !self.has("profile", name) {
            return Ok(());
        }
        let profile = self.profile_mut(name)?;
        match key {
            ProfileKey::GpgKeys => return unset_gpg_part(profile, name, "keys"),
            ProfileKey::GpgConfirm => return unset_gpg_part(profile, name, "confirm"),
            ProfileKey::GpgConfirmSign => return unset_gpg_confirm(profile, name, "sign"),
            ProfileKey::GpgConfirmDecrypt => return unset_gpg_confirm(profile, name, "decrypt"),
            ProfileKey::SshConfirmEntry => {
                return Err(EditError::Value {
                    key: key.name().to_owned(),
                    message: "use ConfigDocument::unset_entry_confirm".to_owned(),
                });
            }
            _ => {}
        }
        let (outer, inner) = key.parts();
        match inner {
            None => {
                profile.remove(outer);
            }
            Some(inner) => {
                let inline = profile.get(outer).is_some_and(Item::is_inline_table);
                let Some(table) = profile.get_mut(outer).and_then(Item::as_table_like_mut) else {
                    return Ok(());
                };
                remove_value(table, inner, inline);
                if table.is_empty() {
                    profile.remove(outer);
                }
            }
        }
        Ok(())
    }

    /// Removes `[profile.<name>]` with its rules. Refused while a server uses it.
    /// Removing `profile.unregistered` brings back the built-in defaults.
    pub fn remove_profile(&mut self, name: &str) -> Result<(), EditError> {
        if name == UNREGISTERED_PROFILE {
            self.remove_child("profile", name);
            return Ok(());
        }
        if !self.has("profile", name) {
            return Err(EditError::NotFound { table: format!("profile.{name}") });
        }
        let users: Vec<String> = self.servers_with_profile(name);
        if !users.is_empty() {
            let fixes = users
                .iter()
                .map(|server| {
                    let server = shell_word(server);
                    format!(
                        "credential-bridge-ctl server set {server} --profile OTHER \
                         (or credential-bridge-ctl server remove {server})"
                    )
                })
                .collect();
            let users = users.iter().map(|server| format!("server.{server}")).collect();
            return Err(EditError::InUse { item: format!("profile {name:?}"), users, fixes });
        }
        self.remove_child("profile", name);
        Ok(())
    }

    /// Appends a `[[profile.<name>.git]]` rule, or inserts it before the rule whose
    /// `url` is `before`. A second rule with the same URL is refused: it could never
    /// match.
    pub fn add_rule(&mut self, profile: &str, rule: &NewRule, before: Option<&str>) -> Result<(), EditError> {
        if profile == UNREGISTERED_PROFILE {
            return Err(EditError::Value {
                key: format!("profile.{profile}.git"),
                message: "git rules are not allowed in profile.unregistered: hosts without a \
                          [server.*] entry never get tokens"
                    .to_owned(),
            });
        }
        if let Err(error) = UrlPattern::parse(&rule.url) {
            return Err(EditError::Value { key: "url".to_owned(), message: error.reason.to_owned() });
        }
        let rules = self.rules();
        if let Some((_, index, _, _)) = rules.iter().find(|(p, _, url, _)| p == profile && *url == rule.url) {
            return Err(EditError::Exists { table: rule_label(profile, *index, &rule.url) });
        }
        let position = match before {
            None => None,
            Some(before) => match rules.iter().find(|(p, _, url, _)| p == profile && url == before) {
                Some((_, index, _, _)) => Some(*index),
                None => {
                    return Err(EditError::NotFound {
                        table: format!("profile.{profile}.git rule {before}"),
                    });
                }
            },
        };
        let mut table = Table::new();
        table.insert("url", toml_edit::value(rule.url.as_str()));
        table.insert("source", toml_edit::value(rule.source.as_str()));
        if !rule.permissions.is_empty() {
            table.insert("permissions", toml_edit::value(permissions_table(&rule.permissions)));
        }
        if let Some(per) = rule.per {
            table.insert("per", toml_edit::value(per.as_str()));
        }
        if let Some(confirm) = &rule.confirm {
            table.insert("confirm", Item::Value(confirm.value()));
        }
        let table_location = format!("profile.{profile}");
        let profile_table = self.profile_mut(profile)?;
        if profile_table.get("git").is_none() {
            profile_table.insert("git", Item::ArrayOfTables(ArrayOfTables::new()));
        }
        let git = profile_table
            .get_mut("git")
            .and_then(Item::as_array_of_tables_mut)
            .ok_or_else(|| unsupported(format!("{table_location}.git")))?;
        match position {
            Some(index) => git.insert(index, table),
            None => git.push(table),
        }
        Ok(())
    }

    /// Removes the git rule of profile `profile` whose `url` is `url`.
    pub fn remove_rule(&mut self, profile: &str, url: &str) -> Result<(), EditError> {
        let not_found = || EditError::NotFound { table: format!("profile.{profile}.git rule {url}") };
        let location = format!("profile.{profile}.git");
        let profile_table = self.profile_mut(profile)?;
        let Some(item) = profile_table.get_mut("git") else { return Err(not_found()) };
        let git = item.as_array_of_tables_mut().ok_or_else(|| unsupported(location))?;
        let index = git.iter().position(|rule| string_in(rule, "url") == Some(url)).ok_or_else(not_found)?;
        git.remove(index);
        if git.is_empty() {
            profile_table.remove("git");
        }
        Ok(())
    }

    /// Sets (`Some`) or removes (`None`) the key `key` (`source`, `permissions`, `per`) of
    /// the git rule `url` of `profile`. Whether the result is valid is checked when the
    /// document is validated.
    fn set_rule_field(
        &mut self,
        profile: &str,
        url: &str,
        key: &str,
        value: Option<Value>,
    ) -> Result<(), EditError> {
        let not_found = || EditError::NotFound { table: format!("profile.{profile}.git rule {url}") };
        let location = format!("profile.{profile}.git");
        let profile_table = self.profile_mut(profile)?;
        let Some(item) = profile_table.get_mut("git") else { return Err(not_found()) };
        let git = item.as_array_of_tables_mut().ok_or_else(|| unsupported(location))?;
        let rule = git.iter_mut().find(|rule| string_in(*rule, "url") == Some(url)).ok_or_else(not_found)?;
        match value {
            Some(value) => set_value(rule, key, value),
            None => {
                rule.remove(key);
            }
        }
        Ok(())
    }

    /// Changes the `source` of the git rule `url` of `profile`.
    pub fn set_rule_source(&mut self, profile: &str, url: &str, source: &str) -> Result<(), EditError> {
        self.set_rule_field(profile, url, "source", Some(source.into()))
    }

    /// Replaces the `permissions` of the git rule `url` of `profile` (empty: removed).
    pub fn set_rule_permissions(
        &mut self,
        profile: &str,
        url: &str,
        permissions: &Permissions,
    ) -> Result<(), EditError> {
        let value = (!permissions.is_empty()).then(|| Value::InlineTable(permissions_table(permissions)));
        self.set_rule_field(profile, url, "permissions", value)
    }

    /// Sets the `per` of the git rule `url` of `profile`.
    pub fn set_rule_per(&mut self, profile: &str, url: &str, per: TokenScope) -> Result<(), EditError> {
        self.set_rule_field(profile, url, "per", Some(per.as_str().into()))
    }

    /// Moves the git rule `url` of `profile` before the rule `before`, or after every
    /// other rule with `None` (rules are tried in order, the first match wins).
    pub fn move_rule(&mut self, profile: &str, url: &str, before: Option<&str>) -> Result<(), EditError> {
        let missing = |url: &str| EditError::NotFound { table: format!("profile.{profile}.git rule {url}") };
        let location = format!("profile.{profile}.git");
        let profile_table = self.profile_mut(profile)?;
        let Some(item) = profile_table.get_mut("git") else { return Err(missing(url)) };
        let git = item.as_array_of_tables_mut().ok_or_else(|| unsupported(location))?;
        let from =
            git.iter().position(|rule| string_in(rule, "url") == Some(url)).ok_or_else(|| missing(url))?;
        if before == Some(url) {
            return Ok(());
        }
        if let Some(before) = before
            && !git.iter().any(|rule| string_in(rule, "url") == Some(before))
        {
            return Err(missing(before));
        }
        // Tables keep their place in the document, and so do the tables nested in a
        // rule (`[profile.x.git.permissions]`). The places are handed out again in the
        // new order, a rule's nested tables right after the rule, so every table stays
        // with its rule.
        let blocks: Vec<Vec<isize>> = git.iter().map(table_places).collect();
        let mut places: Vec<isize> = blocks.iter().flatten().copied().collect();
        places.sort_unstable();
        let mut order: Vec<usize> = (0..git.len()).collect();
        let moved = order.remove(from);
        let to = match before {
            Some(before) => order
                .iter()
                .position(|&index| git.get(index).and_then(|rule| string_in(rule, "url")) == Some(before))
                .ok_or_else(|| missing(before))?,
            None => order.len(),
        };
        order.insert(to, moved);
        let mut next = places.into_iter();
        let renumber: std::collections::HashMap<isize, isize> = order
            .iter()
            .flat_map(|&index| blocks[index].iter().copied())
            .filter_map(|old| next.next().map(|new| (old, new)))
            .collect();
        let rule = git.get(from).cloned().ok_or_else(|| missing(url))?;
        git.remove(from);
        git.insert(to, rule);
        for table in git.iter_mut() {
            renumber_tables(table, &renumber);
        }
        Ok(())
    }

    /// Sets (`Some`) or removes (`None`) the `confirm` of the git rule `url` of `profile`.
    pub fn set_rule_confirm(
        &mut self,
        profile: &str,
        url: &str,
        confirm: Option<&ConfirmSetting>,
    ) -> Result<(), EditError> {
        let not_found = || EditError::NotFound { table: format!("profile.{profile}.git rule {url}") };
        let location = format!("profile.{profile}.git");
        let profile_table = self.profile_mut(profile)?;
        let Some(item) = profile_table.get_mut("git") else { return Err(not_found()) };
        let git = item.as_array_of_tables_mut().ok_or_else(|| unsupported(location))?;
        let rule = git.iter_mut().find(|rule| string_in(*rule, "url") == Some(url)).ok_or_else(not_found)?;
        match confirm {
            Some(confirm) => set_value(rule, "confirm", confirm.value()),
            None => {
                rule.remove("confirm");
            }
        }
        Ok(())
    }

    // ── [server.*] ─────────────────────────────────────────────────────────────────

    /// Changes the `profile` of `[server.<name>]`.
    pub fn set_server_profile(&mut self, name: &str, profile: &str) -> Result<(), EditError> {
        let server = self
            .table_like_mut(&["server", name])
            .ok_or_else(|| EditError::NotFound { table: format!("server.{name}") })?;
        set_value(server, "profile", profile.into());
        Ok(())
    }

    // ── [vault], [gpg], [daemon] ───────────────────────────────────────────────────

    /// Sets (`Some`) or removes (`None`) one key of the table at `path`, which is created
    /// with a header when a value is set.
    fn set_string(&mut self, path: &[&str], key: &str, value: Option<&str>) -> Result<(), EditError> {
        match value {
            Some(value) => {
                let table = self.ensure_table(path)?;
                set_value(table, key, value.into());
            }
            None => {
                if let Some(table) = self.table_like_mut(path) {
                    table.remove(key);
                }
            }
        }
        Ok(())
    }

    /// Sets or removes one key of `[vault.keepassxc]`.
    pub fn set_keepassxc(&mut self, key: KeepassxcKey, value: Option<&str>) -> Result<(), EditError> {
        self.set_string(&["vault", "keepassxc"], key.name(), value)
    }

    /// Removes `[vault.keepassxc]` (and `[vault]` if nothing else is left). Returns
    /// whether it existed.
    pub fn remove_keepassxc(&mut self) -> bool {
        let Some(vault) = self.table_like_mut(&["vault"]) else { return false };
        let removed = vault.remove("keepassxc").is_some();
        if vault.is_empty() {
            self.doc.remove("vault");
        }
        removed
    }

    /// Creates `[gpg]` if missing and changes its `socket`: `None` keeps it as it is,
    /// `Some(None)` removes it (so the default `gpgconf:agent-extra-socket` applies),
    /// `Some(Some(socket))` sets it.
    pub fn set_gpg(&mut self, socket: Option<Option<&str>>) -> Result<(), EditError> {
        let table = self.ensure_table(&["gpg"])?;
        match socket {
            None => {}
            Some(Some(socket)) => set_value(table, "socket", socket.into()),
            Some(None) => {
                table.remove("socket");
            }
        }
        Ok(())
    }

    /// Removes `[gpg]`. Refused while a profile allows gpg. Returns whether it existed.
    pub fn remove_gpg(&mut self) -> Result<bool, EditError> {
        let users: Vec<String> = self
            .names("profile")
            .into_iter()
            .filter(|profile| {
                self.table_like(&["profile", profile])
                    .and_then(|table| table.get("gpg"))
                    .and_then(Item::as_array)
                    .is_some_and(|operations| !operations.is_empty())
            })
            .collect();
        if !users.is_empty() {
            let fixes = users
                .iter()
                .map(|profile| {
                    format!("credential-bridge-ctl profile gpg remove {} --all", shell_word(profile))
                })
                .collect();
            let users = users.iter().map(|profile| format!("profile.{profile}.gpg")).collect();
            return Err(EditError::InUse { item: "[gpg]".to_owned(), users, fixes });
        }
        Ok(self.doc.remove("gpg").is_some())
    }

    /// Sets or removes one key of `[daemon]`.
    pub fn set_daemon(&mut self, key: DaemonKey, value: Option<&str>) -> Result<(), EditError> {
        self.set_string(&["daemon"], key.name(), value)
    }
}

/// `{ contents = "write", … }`.
pub(crate) fn permissions_table(permissions: &Permissions) -> InlineTable {
    let mut table = InlineTable::new();
    for (permission, access) in permissions {
        table.insert(permission, access.as_str().into());
    }
    table
}

/// The places of `table` and every table nested in it, in document order.
fn table_places(table: &Table) -> Vec<isize> {
    fn collect(table: &Table, places: &mut Vec<isize>) {
        places.extend(table.position());
        for (_, item) in table.iter() {
            match item {
                Item::Table(nested) => collect(nested, places),
                Item::ArrayOfTables(array) => array.iter().for_each(|nested| collect(nested, places)),
                _ => {}
            }
        }
    }
    let mut places = Vec::new();
    collect(table, &mut places);
    places.sort_unstable();
    places
}

/// Moves `table` and every table nested in it to the places `renumber` gives.
fn renumber_tables(table: &mut Table, renumber: &std::collections::HashMap<isize, isize>) {
    if let Some(place) = table.position().and_then(|old| renumber.get(&old)) {
        table.set_position(Some(*place));
    }
    for (_, item) in table.iter_mut() {
        match item {
            Item::Table(nested) => renumber_tables(nested, renumber),
            Item::ArrayOfTables(array) => {
                array.iter_mut().for_each(|nested| renumber_tables(nested, renumber))
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests;
