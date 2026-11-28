//! `profile add|list|show|remove` and `profile rule add|list|set|move|remove`, and the
//! settings machinery the `profile key|gpg|hops|signing` commands share.

use anyhow::{Context as _, bail};
use credential_bridge_config::edit::{ConfirmSetting, NewRule, ProfileKey, ProfileSetting, parse_unset};
use credential_bridge_config::{Config, KeyEntry, KeySelection, Profile, SourceKind, UNREGISTERED_PROFILE};
use credential_bridge_proto::ipc::control::{KeyInfo, Request, Response};
use credential_bridge_proto::ipc::git::TokenScope;

use super::change::{apply, edit_error};
use super::check::unregistered_line;
use super::github_app::parse_permission_list;
use super::{Context, gpg_keys, load_config};
use crate::cli::{
    ConfirmArgs, NameArg, NameWriteArgs, PerArg, ProfileAddArgs, ProfileCommand, RememberArg, RuleAddArgs,
    RuleCommand, RuleMoveArgs, RuleRemoveArgs,
};
use crate::report::Report;

/// Runs a `profile` subcommand.
pub fn profile(ctx: &Context, command: &ProfileCommand, report: &mut Report) -> anyhow::Result<()> {
    match command {
        ProfileCommand::Add(args) => profile_add(ctx, args, report),
        ProfileCommand::List => {
            let config = load_config(ctx)?;
            report.show(&profile_table(&config));
            Ok(())
        }
        ProfileCommand::Show(NameArg { name }) => {
            let config = load_config(ctx)?;
            report.show(&show_text(&config, name)?);
            Ok(())
        }
        ProfileCommand::Remove(NameWriteArgs { name, write }) => {
            let summary = if name == UNREGISTERED_PROFILE {
                "[profile.unregistered] removed: the built-in defaults apply".to_owned()
            } else {
                format!("[profile.{name}] removed")
            };
            let applied = apply(ctx, write.dry_run, report, &summary, |doc| doc.remove_profile(name))?;
            if name == UNREGISTERED_PROFILE
                && let Some(applied) = applied
            {
                report.push(unregistered_line(&applied.config));
            }
            Ok(())
        }
        ProfileCommand::Rule(command) => rule(ctx, command, report),
        ProfileCommand::Key(command) => super::profile_parts::key(ctx, command, report),
        ProfileCommand::Gpg(command) => super::profile_parts::gpg(ctx, command, report),
        ProfileCommand::Hops(args) => super::profile_parts::hops(ctx, args, report),
        ProfileCommand::Signing(args) => super::profile_parts::signing(ctx, args, report),
    }
}

/// Parses `KEY=VALUE` settings for profile `name`; every mistake is reported before
/// anything changes. `ssh.keys` entries are first resolved by [`resolve_keys`],
/// `gpg.keys` entries by [`resolve_gpg_keys`].
fn settings(ctx: &Context, name: &str, values: &[String]) -> anyhow::Result<Vec<ProfileSetting>> {
    let mut agent_keys = None;
    values
        .iter()
        .map(|value| {
            if let Some(rest) = value.trim_start().strip_prefix("ssh.confirm[")
                && let Some((entry, when)) = rest.rsplit_once("]=")
            {
                // The entry takes the forms of ssh.keys (a .pub file, a comment).
                let mut lookup = || agent_keys.get_or_insert_with(|| agent_key_list(ctx)).clone();
                let entry = resolve_keys(ctx, entry, &mut lookup)?;
                return ProfileSetting::parse(&format!("ssh.confirm[{entry}]={when}")).map_err(edit_error);
            }
            let value = match value.split_once('=') {
                Some((key, list)) if key.trim() == ProfileKey::SshKeys.name() => {
                    let mut lookup = || agent_keys.get_or_insert_with(|| agent_key_list(ctx)).clone();
                    format!("{}={}", ProfileKey::SshKeys.name(), resolve_keys(ctx, list, &mut lookup)?)
                }
                Some((key, list)) if key.trim() == ProfileKey::GpgKeys.name() => {
                    let (sign, decrypt) = gpg_operations(ctx, name, values);
                    let keygrips = resolve_gpg_keys(list, sign, decrypt, &mut gpg_keys::secret_keys)?;
                    format!("{}={keygrips}", ProfileKey::GpgKeys.name())
                }
                _ => value.clone(),
            };
            ProfileSetting::parse(&value).map_err(edit_error)
        })
        .collect()
}

/// What profile `name` will allow with gpg: a `gpg=` among `values`, else what the
/// configuration says.
pub(crate) fn gpg_operations(ctx: &Context, name: &str, values: &[String]) -> (bool, bool) {
    let given = values.iter().rev().find_map(|value| {
        let (key, list) = value.split_once('=')?;
        (key.trim() == ProfileKey::Gpg.name()).then_some(list)
    });
    match given {
        Some(list) => {
            let words: Vec<&str> = list.split(',').map(str::trim).collect();
            (words.contains(&"sign"), words.contains(&"decrypt"))
        }
        None => load_config(ctx)
            .ok()
            .and_then(|config| {
                config.profiles.get(name).map(|profile| (profile.gpg.sign, profile.gpg.decrypt))
            })
            .unwrap_or((false, false)),
    }
}

/// The keygrips for the entries of `gpg.keys=LIST` ([`gpg_keys::resolve`]), joined by
/// commas, each once. `list_keys(None)` lists every secret key, `list_keys(Some(q))` the
/// ones `q` matches; every key is listed only if an entry has 40 hex digits.
pub(crate) fn resolve_gpg_keys(
    list: &str,
    sign: bool,
    decrypt: bool,
    list_keys: &mut dyn FnMut(Option<&str>) -> anyhow::Result<Vec<gpg_keys::GpgKey>>,
) -> anyhow::Result<String> {
    let entries: Vec<&str> = list.split(',').map(str::trim).filter(|entry| !entry.is_empty()).collect();
    let hex = |entry: &&str| entry.len() == 40 && entry.bytes().all(|b| b.is_ascii_hexdigit());
    // Without gpg a keygrip stays as it is; the configuration check sees it.
    let all = if entries.iter().any(hex) { list_keys(None).unwrap_or_default() } else { Vec::new() };
    let mut keygrips: Vec<String> = Vec::new();
    for entry in entries {
        let mut query = |entry: &str| list_keys(Some(entry));
        for keygrip in gpg_keys::resolve(entry, sign, decrypt, &all, &mut query)
            .map_err(|error| anyhow::anyhow!("gpg.keys: {error:#}"))?
        {
            if !keygrips.contains(&keygrip) {
                keygrips.push(keygrip);
            }
        }
    }
    Ok(keygrips.join(","))
}

/// The keys `agent.sock` shows, from the daemon (`server keys`), or why they are not
/// available.
pub(crate) fn agent_key_list(ctx: &Context) -> Result<Vec<KeyInfo>, String> {
    match super::daemon::slow_request(ctx, &Request::Keys { server: None }) {
        Ok(Response::Keys(keys)) => Ok(keys),
        Ok(Response::Error(error)) => Err(error.message),
        Ok(_) => Err("unexpected answer from the daemon".to_owned()),
        Err(error) => Err(format!("{error:#}")),
    }
}

/// Resolves the entries of `ssh.keys=LIST` that the configuration does not take as
/// written, each into the SHA256 fingerprint of one key:
///
/// - a path (starting with `/`, `~/` or `./`, or ending in `.pub`): the public key file;
/// - otherwise, if it is no upstream name, fingerprint or public key line: the comment
///   of exactly one key the agents hold (`lookup`, from the daemon).
///
/// `all`, `none`, upstream names, fingerprints and public key lines stay as they are. A
/// name that is neither an upstream nor a comment is left for the configuration check,
/// which reports it as an unknown upstream.
pub(crate) fn resolve_keys(
    ctx: &Context,
    list: &str,
    lookup: &mut dyn FnMut() -> Result<Vec<KeyInfo>, String>,
) -> anyhow::Result<String> {
    let list = list.trim();
    if matches!(list, "all" | "none" | "") {
        return Ok(list.to_owned());
    }
    let upstreams: Vec<String> = load_config(ctx)
        .ok()
        .and_then(|config| config.agent)
        .map(|agent| agent.upstreams.into_iter().map(|upstream| upstream.name).collect())
        .unwrap_or_default();
    let mut resolved = Vec::new();
    for entry in list.split(',').map(str::trim) {
        let is_path = entry.starts_with('/') || entry.starts_with("~/") || entry.starts_with("./");
        if is_path || entry.ends_with(".pub") {
            resolved.push(public_key_file(ctx, entry)?);
            continue;
        }
        let parsed = KeyEntry::parse(entry);
        let name = match &parsed {
            Ok(KeyEntry::Key(_)) => {
                resolved.push(entry.to_owned());
                continue;
            }
            Ok(KeyEntry::Upstream(name)) if upstreams.contains(name) => {
                resolved.push(entry.to_owned());
                continue;
            }
            Ok(KeyEntry::Upstream(name)) => Some(name),
            Err(_) => None,
        };
        match (by_comment(entry, lookup), name) {
            (Comment::Found(fingerprint), _) => resolved.push(fingerprint),
            // Maybe a mistyped upstream: the configuration check names it.
            (Comment::Missing(_), Some(name)) if is_word(name) => resolved.push(entry.to_owned()),
            (Comment::Missing(reason) | Comment::Ambiguous(reason), _) => {
                let parse = parsed.err().map_or_else(String::new, |error| format!("{error}; "));
                bail!(
                    "ssh.keys: {entry:?}: {parse}{reason}\n  expected upstream names, SHA256 \
                     fingerprints, public key files (.pub) or the comment of a key in your agents \
                     (credential-bridge-ctl server keys lists them)"
                );
            }
        }
    }
    Ok(resolved.join(","))
}

/// Whether `text` could be an upstream name (`[A-Za-z0-9._-]+`).
fn is_word(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The fingerprint of the public key (or certificate) in `path`: its first line that
/// is neither empty nor a comment.
fn public_key_file(ctx: &Context, path: &str) -> anyhow::Result<String> {
    let file = ctx.paths.expand_home(std::path::Path::new(path));
    let text =
        std::fs::read_to_string(&file).with_context(|| format!("ssh.keys: reading {}", file.display()))?;
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .with_context(|| format!("ssh.keys: {} holds no public key", file.display()))?;
    match KeyEntry::parse(line) {
        Ok(entry @ KeyEntry::Key(_)) => Ok(entry.to_string()),
        _ => bail!("ssh.keys: {} holds no public key line (ssh-ed25519 AAAA…)", file.display()),
    }
}

/// What [`by_comment`] found.
enum Comment {
    /// The fingerprint of the one key with that comment.
    Found(String),
    /// Several keys have it; why.
    Ambiguous(String),
    /// No key has it, or the keys could not be listed; why.
    Missing(String),
}

/// The one key whose comment is `comment` (the same key in several upstreams counts once).
fn by_comment(comment: &str, lookup: &mut dyn FnMut() -> Result<Vec<KeyInfo>, String>) -> Comment {
    let keys = match lookup() {
        Ok(keys) => keys,
        Err(error) => return Comment::Missing(format!("cannot look up key comments: {error}")),
    };
    let mut found: Vec<&str> = keys
        .iter()
        .filter(|key| key.comment == comment)
        .filter_map(|key| key.fingerprint.split_whitespace().last())
        .filter(|fingerprint| fingerprint.starts_with("SHA256:"))
        .collect();
    found.sort_unstable();
    found.dedup();
    match found.as_slice() {
        [] => Comment::Missing("no key in your agents has this comment".to_owned()),
        [one] => Comment::Found((*one).to_owned()),
        several => Comment::Ambiguous(format!(
            "{} keys have this comment: {}; give the fingerprint",
            several.len(),
            several.join(", ")
        )),
    }
}

/// `profile add NAME [--from PROFILE]`.
fn profile_add(ctx: &Context, args: &ProfileAddArgs, report: &mut Report) -> anyhow::Result<()> {
    let summary = match &args.from {
        Some(from) => format!("[profile.{}] added as a copy of {from}", args.name),
        None => format!("[profile.{}] added", args.name),
    };
    apply(ctx, args.write.dry_run, report, &summary, |doc| match &args.from {
        Some(from) => doc.copy_profile(from, &args.name),
        None => doc.add_profile(&args.name),
    })?;
    Ok(())
}

/// Settings and unsets for one profile (`KEY=VALUE`, `KEY`, as the configuration
/// edits take them), with an optional summary for the report (default: the settings
/// themselves).
#[derive(Debug, Clone, Default)]
pub(crate) struct ProfileChange {
    /// `KEY=VALUE`.
    pub settings: Vec<String>,
    /// `KEY` for `--unset`.
    pub unset: Vec<String>,
    /// What the report says was done.
    pub summary: Option<String>,
}

/// Applies `change` to profile `name` in one edit, after `before` (e.g. copying a
/// profile). `like` is the profile whose gpg operations decide which subkeys a
/// `gpg.keys` entry stands for (`name`, or the profile a new one is copied from).
/// Every entry is resolved (keys, gpg keys); every mistake is reported
/// before anything changes.
pub(crate) fn change_profile(
    ctx: &Context,
    name: &str,
    like: &str,
    change: &ProfileChange,
    dry_run: bool,
    report: &mut Report,
    before: impl FnOnce(
        &mut credential_bridge_config::edit::ConfigDocument,
    ) -> Result<(), credential_bridge_config::edit::EditError>,
) -> anyhow::Result<()> {
    let settings = settings(ctx, like, &change.settings)?;
    let mut agent_keys = None;
    let unset: Vec<(ProfileKey, Option<String>)> = change
        .unset
        .iter()
        .map(|text| {
            // ssh.confirm[ENTRY]: the entry takes the forms of ssh.keys.
            let text = match text.trim().strip_prefix("ssh.confirm[").and_then(|rest| rest.strip_suffix(']'))
            {
                Some(entry) => {
                    let mut lookup = || agent_keys.get_or_insert_with(|| agent_key_list(ctx)).clone();
                    format!("ssh.confirm[{}]", resolve_keys(ctx, entry, &mut lookup)?)
                }
                None => text.clone(),
            };
            parse_unset(&text).map_err(edit_error)
        })
        .collect::<anyhow::Result<_>>()?;
    // The same key, or a part of what is unset (`gpg.confirm.sign` and `--unset
    // gpg.confirm`): unsets run after sets and would take the new value away again.
    let conflicts = |setting: &ProfileSetting, key: ProfileKey, entry: Option<&str>| {
        let (set, unset) = (setting.key(), key);
        (set == unset && setting.entry() == entry)
            || (entry.is_none() && set != unset && set.name().starts_with(&format!("{}.", unset.name())))
            || (set == ProfileKey::SshConfirmEntry && unset == ProfileKey::SshKeys)
    };
    for (key, entry) in &unset {
        if let Some(setting) = settings.iter().find(|setting| conflicts(setting, *key, entry.as_deref())) {
            let set = match setting.entry() {
                Some(entry) => format!("ssh.confirm[{entry}]"),
                None => setting.key().name().to_owned(),
            };
            let unset = match entry {
                Some(entry) => format!("ssh.confirm[{entry}]"),
                None => key.name().to_owned(),
            };
            if set == unset {
                bail!("{set} is both set and unset");
            }
            bail!("{set} is set and {unset} unset in one command; the unset would remove it again");
        }
    }
    let summary = match &change.summary {
        Some(summary) => summary.clone(),
        None => {
            let mut changed: Vec<String> = change.settings.clone();
            changed.extend(change.unset.iter().map(|key| format!("{key} unset")));
            format!("[profile.{name}] {}", changed.join(", "))
        }
    };
    let applied = apply(ctx, dry_run, report, &summary, |doc| {
        before(doc)?;
        for setting in &settings {
            doc.set_profile(name, setting)?;
        }
        for (key, entry) in &unset {
            match entry {
                Some(entry) => doc.unset_entry_confirm(name, entry)?,
                None => doc.unset_profile(name, *key)?,
            }
        }
        Ok(())
    })?;
    if name == UNREGISTERED_PROFILE
        && let Some(applied) = applied
    {
        report.push(unregistered_line(&applied.config));
    }
    Ok(())
}

/// Runs a `profile rule` subcommand.
fn rule(ctx: &Context, command: &RuleCommand, report: &mut Report) -> anyhow::Result<()> {
    match command {
        RuleCommand::Add(args) => rule_add(ctx, args, report),
        RuleCommand::List(NameArg { name }) => {
            let config = load_config(ctx)?;
            let profile = find(&config, name)?;
            report.show(&rule_table(&config, profile));
            Ok(())
        }
        RuleCommand::Set(args) => {
            let confirm = confirm_setting(&args.confirm)?;
            let permissions = parse_permission_list("--permission", &args.permissions)?;
            let mut changes = Vec::new();
            if let Some(source) = &args.source {
                changes.push(format!("source {source}"));
            }
            if !args.permissions.is_empty() {
                changes.push(format!("permissions {}", args.permissions.join(",")));
            }
            if let Some(per) = args.per {
                changes.push(format!("per {}", per_scope(per)));
            }
            match (&confirm, args.no_confirm) {
                (Some(_), _) => changes.push("confirm set".to_owned()),
                (None, true) => changes.push("confirm removed: the source's applies".to_owned()),
                (None, false) => {}
            }
            let summary = format!("[[profile.{}.git]] {}: {}", args.profile, args.url, changes.join(", "));
            apply(ctx, args.write.dry_run, report, &summary, |doc| {
                if let Some(source) = &args.source {
                    doc.set_rule_source(&args.profile, &args.url, source)?;
                }
                if !args.permissions.is_empty() {
                    doc.set_rule_permissions(&args.profile, &args.url, &permissions)?;
                }
                if let Some(per) = args.per {
                    doc.set_rule_per(&args.profile, &args.url, per_scope(per))?;
                }
                if confirm.is_some() || args.no_confirm {
                    doc.set_rule_confirm(&args.profile, &args.url, confirm.as_ref())?;
                }
                Ok(())
            })?;
            Ok(())
        }
        RuleCommand::Move(RuleMoveArgs { profile, url, before, last: _, write }) => {
            let place =
                before.as_ref().map_or_else(|| "last".to_owned(), |before| format!("before {before}"));
            let summary = format!("[[profile.{profile}.git]] {url} moved {place}");
            apply(ctx, write.dry_run, report, &summary, |doc| {
                doc.move_rule(profile, url, before.as_deref())
            })?;
            Ok(())
        }
        RuleCommand::Remove(RuleRemoveArgs { profile, url, write }) => {
            let summary = format!("[[profile.{profile}.git]] {url} removed");
            apply(ctx, write.dry_run, report, &summary, |doc| doc.remove_rule(profile, url))?;
            Ok(())
        }
    }
}

/// `profile rule add PROFILE URL --source NAME …`.
fn rule_add(ctx: &Context, args: &RuleAddArgs, report: &mut Report) -> anyhow::Result<()> {
    let rule = NewRule {
        url: args.url.clone(),
        source: args.source.clone(),
        permissions: parse_permission_list("--permission", &args.permissions)?,
        per: args.per.map(|per| match per {
            PerArg::Repo => TokenScope::Repo,
            PerArg::Owner => TokenScope::Owner,
        }),
        confirm: confirm_setting(&args.confirm)?,
    };
    let summary = format!("[[profile.{}.git]] {} -> {} added", args.profile, args.url, args.source);
    apply(ctx, args.write.dry_run, report, &summary, |doc| {
        doc.add_rule(&args.profile, &rule, args.before.as_deref())
    })?;
    Ok(())
}

/// `--confirm` and `--remember` as a checked setting; `None` without `--confirm`.
pub(crate) fn confirm_setting(args: &ConfirmArgs) -> anyhow::Result<Option<ConfirmSetting>> {
    args.confirm
        .as_deref()
        .map(|confirm| {
            ConfirmSetting::parse(confirm, args.remember.map(RememberArg::as_str)).map_err(edit_error)
        })
        .transpose()
}

/// `--per` as the configuration's scope.
fn per_scope(per: PerArg) -> TokenScope {
    match per {
        PerArg::Repo => TokenScope::Repo,
        PerArg::Owner => TokenScope::Owner,
    }
}

/// Profile `name`, including `unregistered`.
pub(crate) fn find<'a>(config: &'a Config, name: &str) -> anyhow::Result<&'a Profile> {
    if name == UNREGISTERED_PROFILE {
        return Ok(&config.unregistered);
    }
    config.profiles.get(name).with_context(|| {
        let known: Vec<&str> = config.profiles.keys().map(String::as_str).collect();
        format!(
            "no [profile.{name}] (known: {})",
            if known.is_empty() { "none".to_owned() } else { known.join(", ") }
        )
    })
}

/// Short text for `ssh`: `all`, `fido, yubikey`, `none`.
fn keys_summary(profile: &Profile) -> String {
    match &profile.ssh {
        None => "none".to_owned(),
        Some(ssh) => match &ssh.keys {
            KeySelection::List(entries) if entries.is_empty() => "none".to_owned(),
            keys => format!("{}, confirm {}", keys.to_setting(), ssh.confirm.describe()),
        },
    }
}

/// The table `profile list` prints, with `unregistered` last.
fn profile_table(config: &Config) -> String {
    let mut rows: Vec<(String, String, String, String)> = config
        .profiles
        .values()
        .map(|profile| {
            let servers: Vec<&str> = config
                .servers
                .values()
                .filter(|server| server.profile == profile.name)
                .map(|server| server.name.as_str())
                .collect();
            (
                profile.name.clone(),
                keys_summary(profile),
                profile.git.len().to_string(),
                if servers.is_empty() { "-".to_owned() } else { servers.join(", ") },
            )
        })
        .collect();
    rows.push((
        format!("{UNREGISTERED_PROFILE} (built in)"),
        keys_summary(&config.unregistered),
        "0".to_owned(),
        "hosts without [server.*]".to_owned(),
    ));
    let width = rows.iter().map(|row| row.0.len()).max().unwrap_or(0).max(7);
    let keys_width = rows.iter().map(|row| row.1.len()).max().unwrap_or(0).max(8);
    let mut out = format!("{:<width$}  {:<keys_width$}  RULES  SERVERS\n", "PROFILE", "SSH KEYS");
    for (name, keys, rules, servers) in rows {
        out.push_str(&format!("{name:<width$}  {keys:<keys_width$}  {rules:<5}  {servers}\n"));
    }
    out
}

/// What `profile show` prints: its servers, then what it allows as `access` shows it.
fn show_text(config: &Config, name: &str) -> anyhow::Result<String> {
    let profile = find(config, name)?;
    let mut out = if name == UNREGISTERED_PROFILE {
        format!("{name}  (built in, for hosts without a [server.*] entry; never tokens or gpg)\n")
    } else {
        let servers: Vec<&str> =
            config.servers.values().filter(|s| s.profile == name).map(|s| s.name.as_str()).collect();
        let servers = if servers.is_empty() {
            "no servers".to_owned()
        } else {
            format!("servers {}", servers.join(", "))
        };
        format!("{name}  ({servers})\n")
    };
    out.push_str(&super::access::profile_tree(config, profile));
    Ok(out)
}

/// The table `profile rule list` prints.
fn rule_table(config: &Config, profile: &Profile) -> String {
    if profile.git.is_empty() {
        return format!(
            "profile {} has no git rules; add one with:\n  credential-bridge-ctl profile rule add {} URL --source NAME\n",
            profile.name, profile.name
        );
    }
    let width = profile.git.iter().map(|rule| rule.url.as_str().len()).max().unwrap_or(0).max(3);
    let mut out = format!("#  {:<width$}  SOURCE\n", "URL");
    for (index, rule) in profile.git.iter().enumerate() {
        let mut line = format!("{index:<2} {:<width$}  {}", rule.url.as_str(), rule.source);
        let is_app = config
            .sources
            .get(&rule.source)
            .is_some_and(|source| matches!(source.kind, SourceKind::GithubApp { .. }));
        if !rule.permissions.is_empty() {
            let permissions: Vec<String> =
                rule.permissions.iter().map(|(name, access)| format!("{name}={access}")).collect();
            line.push_str(&format!("  {}", permissions.join(",")));
        }
        if is_app {
            line.push_str(&format!("  per {}", rule.per));
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{RuleSetArgs, WriteArgs};
    use crate::commands::test_support::{context, test_key, write_config};

    const TEXT: &str = "version = 2\n\n[[agent.upstream]]\nname = \"fido\"\nsocket = \"/fido.sock\"\n\n\
                        [source.github]\ntype = \"github\"\nauth = \"gh\"\n\n\
                        # for build machines\n[profile.build]\nssh = { keys = \"all\" }   # everything\n";

    /// A command, or settings as the `profile key|gpg|hops|signing` commands apply them.
    enum Op {
        Command(ProfileCommand),
        Set(String, ProfileChange),
    }

    impl From<ProfileCommand> for Op {
        fn from(command: ProfileCommand) -> Op {
            Op::Command(command)
        }
    }

    fn run(ctx: &Context, op: impl Into<Op>) -> anyhow::Result<Report> {
        let mut report = Report::default();
        match op.into() {
            Op::Command(command) => profile(ctx, &command, &mut report),
            Op::Set(name, change) => {
                change_profile(ctx, &name, &name, &change, false, &mut report, |_| Ok(()))
            }
        }
        .map(|()| report)
    }

    fn set(name: &str, settings: &[&str], unset: &[&str]) -> Op {
        Op::Set(
            name.into(),
            ProfileChange {
                settings: settings.iter().map(|s| (*s).to_owned()).collect(),
                unset: unset.iter().map(|s| (*s).to_owned()).collect(),
                summary: None,
            },
        )
    }

    fn add_rule(profile: &str, url: &str, source: &str) -> ProfileCommand {
        ProfileCommand::Rule(RuleCommand::Add(RuleAddArgs {
            profile: profile.into(),
            url: url.into(),
            source: source.into(),
            permissions: Vec::new(),
            per: None,
            before: None,
            write: WriteArgs::default(),
            confirm: Default::default(),
        }))
    }

    fn text(ctx: &Context) -> String {
        std::fs::read_to_string(&ctx.config_path).unwrap()
    }

    #[test]
    fn add_set_unset_keep_comments() {
        let (_dir, ctx) = context();
        write_config(&ctx, TEXT);
        run(
            &ctx,
            ProfileCommand::Add(ProfileAddArgs {
                name: "dev".into(),
                from: None,
                write: WriteArgs::default(),
            }),
        )
        .unwrap();
        run(&ctx, set("dev", &["ssh.keys=fido", "signing=ssh"], &[])).unwrap();
        run(&ctx, set("build", &["ssh.confirm=8h", "hops.ssh=false"], &[])).unwrap();
        let text = text(&ctx);
        assert!(text.contains("# for build machines\n[profile.build]\nssh = { keys = \"all\", confirm = \"8h\" }   # everything\nhops = { ssh = false }\n"), "{text}");
        assert!(text.ends_with("[profile.dev]\nssh = { keys = [\"fido\"] }\nsigning = \"ssh\"\n"), "{text}");
        run(&ctx, set("build", &[], &["ssh.confirm", "hops.ssh"])).unwrap();
        run(&ctx, ProfileCommand::Remove(NameWriteArgs { name: "dev".into(), write: WriteArgs::default() }))
            .unwrap();
        assert_eq!(self::text(&ctx), TEXT);
    }

    #[test]
    fn profiles_are_added_as_copies() {
        let (_dir, ctx) = context();
        write_config(&ctx, TEXT);
        run(&ctx, add_rule("build", "https://github.com/a/*", "github")).unwrap();
        let add = |name: &str, from: &str| {
            ProfileCommand::Add(ProfileAddArgs {
                name: name.into(),
                from: Some(from.into()),
                write: WriteArgs::default(),
            })
        };
        let report = run(&ctx, add("build-2", "build")).unwrap();
        assert!(report.lines[0].detail.starts_with("[profile.build-2] added as a copy of build in "));
        let config = load_config(&ctx).unwrap();
        assert_eq!(config.profiles["build-2"].ssh, config.profiles["build"].ssh);
        assert_eq!(config.profiles["build-2"].git.len(), 1);
        for (name, from, hint) in [
            ("build-2", "build", "exists"),
            ("x", "nope", "profile.nope"),
            ("unregistered", "build", "built in"),
            ("y", "unregistered", "cannot be copied"),
        ] {
            let message = format!("{:#}", run(&ctx, add(name, from)).unwrap_err());
            assert!(message.contains(hint), "{hint}: {message}");
        }
    }

    #[test]
    fn bad_settings_change_nothing() {
        let (_dir, ctx) = context();
        write_config(&ctx, TEXT);
        for (command, hint) in [
            (set("build", &["ssh.confirm=8h", "ssh.keys=a b"], &[]), "not a public key line"),
            (set("build", &["ssh.keys=MD5:12:34"], &[]), "only SHA256"),
            (set("build", &["ssh.keys=~/missing.pub"], &[]), "missing.pub"),
            (set("build", &["ssh.keys=me@laptop"], &[]), "cannot look up key comments"),
            (set("build", &["colour=blue"], &[]), "unknown profile key"),
            (set("build", &[], &["colour"]), "unknown profile key"),
            (set("build", &["signing=ssh"], &["signing"]), "both set and unset"),
            (set("nope", &["signing=ssh"], &[]), "no profile.nope"),
            (set("build", &["ssh.keys=yubikey"], &[]), "\"yubikey\" is not an [[agent.upstream]] name"),
            (set("build", &["gpg=sign"], &[]), "no [gpg] table"),
            (set("unregistered", &["gpg=sign"], &[]), "allows only ssh.keys"),
        ] {
            let message = format!("{:#}", run(&ctx, command).unwrap_err());
            assert!(message.contains(hint), "{hint}: {message}");
        }
        assert_eq!(text(&ctx), TEXT);
    }

    fn fingerprint(seed: u8) -> String {
        KeyEntry::parse(&test_key(seed)).unwrap().to_string()
    }

    #[test]
    fn single_keys_from_fingerprints_lines_and_files() {
        let (dir, ctx) = context();
        write_config(&ctx, TEXT);
        std::fs::write(dir.path().join("work.pub"), format!("# work\n{} me@work\n", test_key(2))).unwrap();
        let (one, two) = (fingerprint(1), fingerprint(2));
        run(&ctx, set("build", &[&format!("ssh.keys=fido,{one},~/work.pub,{one}")], &[])).unwrap();
        assert!(
            text(&ctx).contains(&format!("ssh = {{ keys = [\"fido\", \"{one}\", \"{two}\"] }}")),
            "{}",
            text(&ctx)
        );
        let config = load_config(&ctx).unwrap();
        let profile = &config.profiles["build"];
        assert_eq!(keys_summary(profile), format!("fido,{one},{two}, confirm never"));

        // A public key line is written as its fingerprint.
        run(&ctx, set("build", &[&format!("ssh.keys={} me@laptop", test_key(3))], &[])).unwrap();
        assert!(
            text(&ctx).contains(&format!("ssh = {{ keys = [\"{}\"] }}", fingerprint(3))),
            "{}",
            text(&ctx)
        );
    }

    #[test]
    fn single_keys_by_comment_from_the_daemon() {
        let (_dir, ctx) = context();
        write_config(&ctx, TEXT);
        let info = |upstream: &str, seed: u8, comment: &str| KeyInfo {
            upstream: upstream.into(),
            fingerprint: format!("ssh-ed25519 {}", fingerprint(seed)),
            comment: comment.into(),
        };
        let socket = super::super::daemon_config(&ctx, None).control_socket;
        crate::commands::test_support::fake_daemon(
            &socket,
            Response::Keys(vec![
                info("fido", 1, "me@laptop"),
                info("op", 1, "me@laptop"),
                info("op", 2, "github"),
                info("op", 3, "twice"),
                info("op", 4, "twice"),
            ]),
        );
        // The same key in two upstreams is one key; a name that is a comment is the key.
        run(&ctx, set("build", &["ssh.keys=fido,me@laptop,github"], &[])).unwrap();
        assert!(
            text(&ctx).contains(&format!(
                "keys = [\"fido\", \"{}\", \"{}\"]",
                fingerprint(1),
                fingerprint(2)
            )),
            "{}",
            text(&ctx)
        );
        for (value, hint) in [
            ("ssh.keys=twice", "2 keys have this comment"),
            ("ssh.keys=no one@here", "no key in your agents has this comment"),
            ("ssh.keys=yubikey", "\"yubikey\" is not an [[agent.upstream]] name"),
        ] {
            let message = format!("{:#}", run(&ctx, set("build", &[value], &[])).unwrap_err());
            assert!(message.contains(hint), "{value}: {message}");
        }
    }

    #[test]
    fn gpg_keys_are_resolved_into_keygrips() {
        let all = gpg_keys::parse_colons(gpg_keys::tests::LISTING);
        let asked = std::cell::RefCell::new(Vec::new());
        let mut list = |query: Option<&str>| -> anyhow::Result<Vec<gpg_keys::GpgKey>> {
            asked.borrow_mut().push(query.map(str::to_owned));
            Ok(match query {
                None => all.clone(),
                Some("andre@example.com") => vec![all[0].clone()],
                Some(_) => Vec::new(),
            })
        };
        let grip = |digit: char| digit.to_string().repeat(40);
        let both = resolve_gpg_keys(
            "andre@example.com, AAAA000000000000000000000000000000000001",
            true,
            false,
            &mut list,
        )
        .unwrap();
        assert_eq!(both, format!("{},{}", grip('1'), grip('3')), "each keygrip once");
        assert_eq!(*asked.borrow(), [None, Some("andre@example.com".to_owned())]);
        let error = format!("{:#}", resolve_gpg_keys("x@example.com", true, false, &mut list).unwrap_err());
        assert!(error.starts_with("gpg.keys: gpg has no secret key"), "{error}");
        // Without gpg a keygrip passes as it is.
        let mut missing = |_: Option<&str>| -> anyhow::Result<Vec<gpg_keys::GpgKey>> {
            anyhow::bail!("gpg is not installed")
        };
        assert_eq!(resolve_gpg_keys(&grip('9'), true, false, &mut missing).unwrap(), grip('9'));
        let error =
            format!("{:#}", resolve_gpg_keys("me@example.com", true, false, &mut missing).unwrap_err());
        assert!(error.contains("gpg is not installed"), "{error}");
    }

    #[test]
    fn gpg_operations_come_from_the_command_or_the_profile() {
        let (_dir, ctx) = context();
        write_config(&ctx, &format!("{TEXT}[gpg]\n[profile.signer]\ngpg = [\"sign\"]\n"));
        assert_eq!(gpg_operations(&ctx, "signer", &[]), (true, false));
        assert_eq!(gpg_operations(&ctx, "signer", &["gpg=decrypt".into()]), (false, true));
        assert_eq!(gpg_operations(&ctx, "build", &[]), (false, false));
        let grip = "1".repeat(40);
        run(&ctx, set("signer", &[&format!("gpg.keys={grip}")], &[])).unwrap();
        assert!(
            text(&ctx).contains(&format!("gpg = {{ allow = [\"sign\"], keys = [\"{grip}\"] }}")),
            "{}",
            text(&ctx)
        );
        let config = load_config(&ctx).unwrap();
        assert_eq!(config.profiles["signer"].gpg.keys.as_deref(), Some(&[grip][..]));
    }

    #[test]
    fn confirm_for_entries_and_rules() {
        let (dir, ctx) = context();
        write_config(&ctx, TEXT);
        // A .pub file names the entry, as in ssh.keys.
        std::fs::write(dir.path().join("work.pub"), format!("{} me@work\n", test_key(2))).unwrap();
        let grip = fingerprint(2);
        run(&ctx, set("build", &[&format!("ssh.keys=fido,{grip}")], &[])).unwrap();
        run(&ctx, set("build", &["ssh.confirm[~/work.pub]=always", "ssh.confirm[fido]=8h"], &[])).unwrap();
        assert!(
            text(&ctx).contains(&format!(
                "keys = [{{ upstream = \"fido\", confirm = \"8h\" }}, {{ key = \"{grip}\", confirm = \"always\" }}]"
            )),
            "{}",
            text(&ctx)
        );
        let error = format!(
            "{:#}",
            run(&ctx, set("build", &["ssh.confirm[fido]=8h"], &["ssh.confirm[fido]"])).unwrap_err()
        );
        assert!(error.contains("ssh.confirm[fido] is both set and unset"), "{error}");
        // A part of what is unset: the unset would take it away again.
        for (settings, unset, hint) in [
            (&["ssh.confirm[fido]=8h"][..], &["ssh.keys"][..], "ssh.confirm[fido] is set and ssh.keys unset"),
            (
                &["gpg.confirm.sign=always"][..],
                &["gpg.confirm"][..],
                "gpg.confirm.sign is set and gpg.confirm unset",
            ),
            (
                &["gpg.keys=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"][..],
                &["gpg"][..],
                "gpg.keys is set and gpg unset",
            ),
        ] {
            let error = format!("{:#}", run(&ctx, set("build", settings, unset)).unwrap_err());
            assert!(error.contains(hint), "{error}");
        }
        run(&ctx, set("build", &[], &["ssh.confirm[~/work.pub]", "ssh.confirm[fido]"])).unwrap();
        assert!(text(&ctx).contains(&format!("keys = [\"fido\", \"{grip}\"]")), "{}", text(&ctx));

        // Rules: --confirm on add, profile rule set to change or remove it.
        let mut add = add_rule("build", "https://github.com/x/*", "github");
        if let ProfileCommand::Rule(RuleCommand::Add(args)) = &mut add {
            args.confirm = ConfirmArgs { confirm: Some("8h".into()), remember: Some(RememberArg::Owner) };
        }
        run(&ctx, add).unwrap();
        assert!(text(&ctx).contains("confirm = { for = \"8h\", remember = \"owner\" }"), "{}", text(&ctx));
        let rule_set = |confirm: Option<&str>, remember, no_confirm| {
            ProfileCommand::Rule(RuleCommand::Set(RuleSetArgs {
                profile: "build".into(),
                url: "https://github.com/x/*".into(),
                confirm: ConfirmArgs { confirm: confirm.map(str::to_owned), remember },
                no_confirm,
                write: WriteArgs::default(),
                source: None,
                permissions: Vec::new(),
                per: None,
            }))
        };
        run(&ctx, rule_set(Some("always"), None, false)).unwrap();
        assert!(text(&ctx).contains("source = \"github\"\nconfirm = \"always\"\n"), "{}", text(&ctx));
        let error =
            run(&ctx, rule_set(Some("never"), Some(RememberArg::Rule), false)).unwrap_err().to_string();
        assert!(error.contains("remembers nothing"), "{error}");
        run(&ctx, rule_set(None, None, true)).unwrap();
        assert!(!text(&ctx).contains("confirm"), "{}", text(&ctx));
        let config = load_config(&ctx).unwrap();
        assert_eq!(config.profiles["build"].git[0].confirm, None);
    }

    #[test]
    fn rules_change_source_and_move() {
        let (_dir, ctx) = context();
        write_config(
            &ctx,
            &format!("{TEXT}[source.other]\ntype = \"github\"\nauth = \"gh\"\nuser = \"x\"\n"),
        );
        run(&ctx, add_rule("build", "https://github.com/a/*", "github")).unwrap();
        run(&ctx, add_rule("build", "https://github.com/*", "github")).unwrap();
        run(
            &ctx,
            ProfileCommand::Rule(RuleCommand::Set(RuleSetArgs {
                profile: "build".into(),
                url: "https://github.com/*".into(),
                confirm: Default::default(),
                no_confirm: false,
                source: Some("other".into()),
                permissions: Vec::new(),
                per: None,
                write: WriteArgs::default(),
            })),
        )
        .unwrap();
        let rule_move = |before: Option<&str>| {
            ProfileCommand::Rule(RuleCommand::Move(RuleMoveArgs {
                profile: "build".into(),
                url: "https://github.com/*".into(),
                before: before.map(str::to_owned),
                last: before.is_none(),
                write: WriteArgs::default(),
            }))
        };
        let rules = || {
            let config = load_config(&ctx).unwrap();
            config.profiles["build"]
                .git
                .iter()
                .map(|rule| (rule.url.to_string(), rule.source.clone()))
                .collect::<Vec<_>>()
        };
        let report = run(&ctx, rule_move(Some("https://github.com/a/*"))).unwrap();
        assert!(
            report.lines[0].detail.starts_with("[[profile.build.git]] https://github.com/* moved before")
        );
        let expected = |urls: [(&str, &str); 2]| {
            urls.iter().map(|(url, source)| ((*url).to_owned(), (*source).to_owned())).collect::<Vec<_>>()
        };
        assert_eq!(
            rules(),
            expected([("https://github.com/*", "other"), ("https://github.com/a/*", "github")])
        );
        run(&ctx, rule_move(None)).unwrap();
        assert_eq!(
            rules(),
            expected([("https://github.com/a/*", "github"), ("https://github.com/*", "other")])
        );
    }

    #[test]
    fn loosening_unregistered_warns_like_check() {
        let (_dir, ctx) = context();
        write_config(&ctx, TEXT);
        let report = run(&ctx, set("unregistered", &["ssh.keys=all", "ssh.confirm=never"], &[])).unwrap();
        let warning = report.lines.last().unwrap().to_string();
        assert!(warning.starts_with("⚠ unregistered"), "{warning}");
        assert!(
            warning.contains("keys = \"all\" shows every key") && warning.contains("confirm = \"never\""),
            "{warning}"
        );
        assert!(
            text(&ctx).ends_with("[profile.unregistered]\nssh = { keys = \"all\", confirm = \"never\" }\n")
        );
        let report = run(
            &ctx,
            ProfileCommand::Remove(NameWriteArgs {
                name: "unregistered".into(),
                write: WriteArgs::default(),
            }),
        )
        .unwrap();
        assert!(
            report.lines.last().unwrap().to_string().ends_with(" no keys, no tokens, no gpg"),
            "{}",
            report.text
        );
        assert_eq!(text(&ctx), TEXT);
    }

    #[test]
    fn remove_refuses_profiles_in_use() {
        let (_dir, ctx) = context();
        write_config(
            &ctx,
            &format!("{TEXT}\n[server.box]\nhost_keys = [\"{}\"]\nprofile = \"build\"\n", test_key(1)),
        );
        let message = format!(
            "{:#}",
            run(
                &ctx,
                ProfileCommand::Remove(NameWriteArgs { name: "build".into(), write: WriteArgs::default() })
            )
            .unwrap_err()
        );
        assert!(message.contains("profile \"build\" is still used by server.box"), "{message}");
        assert!(message.contains("credential-bridge-ctl server set box --profile OTHER"), "{message}");
        let list = run(&ctx, ProfileCommand::List).unwrap().text;
        assert!(list.contains("build                    all, confirm never  0      box"), "{list}");
        assert!(list.contains("unregistered (built in)  none"), "{list}");
    }

    /// The hint about a server's git config comes only when a rule change alters its
    /// git hosts, and never on a dry run.
    #[test]
    fn rule_changes_hint_at_the_git_config_only_when_it_changes() {
        let (_dir, ctx) = context();
        write_config(
            &ctx,
            &format!("{TEXT}\n[server.box]\nhost_keys = [\"{}\"]\nprofile = \"build\"\n", test_key(1)),
        );
        let hinted = |report: &Report| report.lines.iter().any(|line| line.label == "git config");
        let rule = |url: &str, dry_run: bool| {
            let mut command = add_rule("build", url, "github");
            if let ProfileCommand::Rule(RuleCommand::Add(args)) = &mut command {
                args.write.dry_run = dry_run;
            }
            command
        };
        let remove = |url: &str| {
            ProfileCommand::Rule(RuleCommand::Remove(RuleRemoveArgs {
                profile: "build".into(),
                url: url.into(),
                write: WriteArgs::default(),
            }))
        };
        assert!(!hinted(&run(&ctx, rule("https://github.com/*", true)).unwrap()));
        let report = run(&ctx, rule("https://github.com/*", false)).unwrap();
        assert!(hinted(&report), "{}", report.text);
        assert!(
            report.text.contains("credential-bridge-ctl server add box --profile build"),
            "{}",
            report.text
        );
        assert!(!hinted(&run(&ctx, rule("https://github.com/*/*", false)).unwrap()));
        assert!(!hinted(&run(&ctx, remove("https://github.com/*/*")).unwrap()));
        assert!(hinted(&run(&ctx, remove("https://github.com/*")).unwrap()));
        // So does signing.
        assert!(hinted(&run(&ctx, set("build", &["signing=ssh"], &[])).unwrap()));
    }

    #[test]
    fn rules() {
        let (_dir, ctx) = context();
        write_config(&ctx, TEXT);
        run(&ctx, add_rule("build", "https://github.com/*", "github")).unwrap();
        let mut first = add_rule("build", "https://github.com/my-org/*", "github");
        if let ProfileCommand::Rule(RuleCommand::Add(args)) = &mut first {
            args.before = Some("https://github.com/*".into());
        }
        run(&ctx, first).unwrap();
        let list = run(&ctx, ProfileCommand::Rule(RuleCommand::List(NameArg { name: "build".into() })))
            .unwrap()
            .text;
        assert_eq!(
            list,
            "#  URL                          SOURCE\n0  https://github.com/my-org/*  github\n1  https://github.com/*         github\n"
        );
        for (command, hint) in [
            (add_rule("build", "https://gitlab.com/*", "github"), "does not match host github.com"),
            (add_rule("build", "https://github.com/*", "github"), "already exists"),
            (add_rule("build", "github.com/*", "github"), "url:"),
            (add_rule("build", "https://github.com/x/*", "nope"), "\"nope\" is not a [source.*] name"),
            (
                add_rule("unregistered", "https://github.com/x/*", "github"),
                "not allowed in profile.unregistered",
            ),
        ] {
            let message = format!("{:#}", run(&ctx, command).unwrap_err());
            assert!(message.contains(hint), "{hint}: {message}");
        }
        for url in ["https://github.com/*", "https://github.com/my-org/*"] {
            run(
                &ctx,
                ProfileCommand::Rule(RuleCommand::Remove(RuleRemoveArgs {
                    profile: "build".into(),
                    url: url.into(),
                    write: WriteArgs::default(),
                })),
            )
            .unwrap();
        }
        assert_eq!(text(&ctx), TEXT);
    }
}
