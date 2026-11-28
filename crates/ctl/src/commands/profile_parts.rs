//! `profile key|gpg|hops|signing`: one part of a profile at a time. Each command works
//! out the settings (`KEY=VALUE`, as the configuration edits take them) and applies them
//! through [`super::profile::change_profile`], so entries are resolved, checked and
//! written alike.

use anyhow::bail;
use credential_bridge_config::{Config, KeyEntry, KeySelection, Profile};

use super::profile::{
    ProfileChange, agent_key_list, change_profile, find, gpg_operations, resolve_gpg_keys, resolve_keys,
};
use super::{Context, gpg_keys, load_config, printable};
use crate::cli::{
    GpgKeyCommand, GpgOperationArg, HopConfirmArg, KeyConfirmArgs, ProfileGpgCommand, ProfileHopsArgs,
    ProfileKeyCommand, ProfileSigningArgs, SigningArg,
};
use crate::report::Report;

/// The current entries of `ssh.keys` as the configuration writes them; `None` for
/// `keys = "all"`.
fn entries(profile: Option<&Profile>) -> Option<Vec<String>> {
    match profile.and_then(|profile| profile.ssh.as_ref()).map(|ssh| &ssh.keys) {
        None => Some(Vec::new()),
        Some(KeySelection::All) => None,
        Some(KeySelection::List(entries)) => Some(entries.iter().map(ToString::to_string).collect()),
    }
}

/// The profile `name` of `config`, if it exists (`unregistered` always does).
fn existing<'a>(config: &'a Config, name: &str) -> Option<&'a Profile> {
    find(config, name).ok()
}

/// A key as `ssh.keys=` takes it: no comma, which separates the entries there.
pub(crate) fn one_entry(key: &str) -> anyhow::Result<&str> {
    if key.contains(',') {
        bail!("{key:?} holds a comma: give the key as SHA256:… or as a .pub file");
    }
    Ok(key)
}

/// The settings that add `keys` (or every key) to `profile`'s `ssh.keys`, or with
/// `replace` make them its only entries, each with `confirm` if given.
pub(crate) fn key_add(
    profile: Option<&Profile>,
    keys: &[String],
    all: bool,
    replace: bool,
    confirm: Option<&str>,
) -> anyhow::Result<ProfileChange> {
    if all {
        return Ok(ProfileChange { settings: vec!["ssh.keys=all".into()], ..ProfileChange::default() });
    }
    let current = if replace { Some(Vec::new()) } else { entries(profile) };
    let Some(mut list) = current else {
        bail!(
            "the profile shows every key already (ssh.keys = \"all\"); to list single keys, add them with --replace"
        );
    };
    for key in keys {
        list.push(one_entry(key)?.to_owned());
    }
    let mut settings = vec![format!("ssh.keys={}", list.join(","))];
    if let Some(when) = confirm {
        settings.extend(keys.iter().map(|key| format!("ssh.confirm[{key}]={when}")));
    }
    Ok(ProfileChange { settings, ..ProfileChange::default() })
}

/// The settings that remove `removed` (entries as the configuration writes them) from
/// `profile`'s `ssh.keys`, or every entry.
pub(crate) fn key_remove(
    profile: Option<&Profile>,
    removed: &[String],
    all: bool,
) -> anyhow::Result<ProfileChange> {
    if all {
        return Ok(ProfileChange { settings: vec!["ssh.keys=none".into()], ..ProfileChange::default() });
    }
    let Some(list) = entries(profile) else {
        bail!(
            "the profile shows every key (ssh.keys = \"all\"): remove --all, then add the keys it should show"
        );
    };
    // As the configuration writes them: a public key line becomes its fingerprint.
    let removed: Vec<String> = removed
        .iter()
        .map(|entry| KeyEntry::parse(entry).map_or_else(|_| entry.clone(), |parsed| parsed.to_string()))
        .collect();
    if let Some(missing) = removed.iter().find(|entry| !list.contains(entry)) {
        bail!(
            "{missing} is not an entry of ssh.keys ({})",
            if list.is_empty() { "none".to_owned() } else { list.join(", ") }
        );
    }
    let rest: Vec<&String> = list.iter().filter(|entry| !removed.contains(entry)).collect();
    let value = if rest.is_empty() {
        "none".to_owned()
    } else {
        rest.iter().map(|e| e.as_str()).collect::<Vec<_>>().join(",")
    };
    Ok(ProfileChange { settings: vec![format!("ssh.keys={value}")], ..ProfileChange::default() })
}

/// Runs a `profile key` subcommand.
pub fn key(ctx: &Context, command: &ProfileKeyCommand, report: &mut Report) -> anyhow::Result<()> {
    let config = load_config(ctx)?;
    let (name, change, dry_run) = match command {
        ProfileKeyCommand::List(args) => {
            report.show(&key_list(ctx, &config, &args.profile)?);
            return Ok(());
        }
        ProfileKeyCommand::Add(args) => {
            let change = key_add(
                existing(&config, &args.profile),
                &args.keys,
                args.all,
                args.replace,
                args.confirm.as_deref(),
            )?;
            (&args.profile, change, args.write.dry_run)
        }
        ProfileKeyCommand::Remove(args) => {
            let mut agent_keys = None;
            let mut lookup = || agent_keys.get_or_insert_with(|| agent_key_list(ctx)).clone();
            let removed = args
                .keys
                .iter()
                .map(|key| resolve_keys(ctx, one_entry(key)?, &mut lookup))
                .collect::<anyhow::Result<Vec<String>>>()?;
            (
                &args.profile,
                key_remove(existing(&config, &args.profile), &removed, args.all)?,
                args.write.dry_run,
            )
        }
        ProfileKeyCommand::Confirm(args) => (&args.profile, key_confirm(args)?, args.write.dry_run),
    };
    change_profile(ctx, name, name, &change, dry_run, report, |_| Ok(()))
}

/// The settings of `profile key confirm`.
fn key_confirm(args: &KeyConfirmArgs) -> anyhow::Result<ProfileChange> {
    let entries = args.keys.iter().map(|key| one_entry(key)).collect::<anyhow::Result<Vec<&str>>>()?;
    let change = match (&args.when, entries.is_empty()) {
        // A profile without ssh gets `keys = []` with it.
        (Some(when), true) => {
            ProfileChange { settings: vec![format!("ssh.confirm={when}")], ..ProfileChange::default() }
        }
        (Some(when), false) => ProfileChange {
            settings: entries.iter().map(|entry| format!("ssh.confirm[{entry}]={when}")).collect(),
            ..ProfileChange::default()
        },
        (None, true) => ProfileChange { unset: vec!["ssh.confirm".into()], ..ProfileChange::default() },
        (None, false) => ProfileChange {
            unset: entries.iter().map(|entry| format!("ssh.confirm[{entry}]")).collect(),
            ..ProfileChange::default()
        },
    };
    Ok(change)
}

/// `profile key list`: the entries with their approval, then per server of the profile
/// the keys the daemon shows it now.
fn key_list(ctx: &Context, config: &Config, name: &str) -> anyhow::Result<String> {
    let profile = find(config, name)?;
    let mut out = format!("profile {name}\n");
    match &profile.ssh {
        None => out.push_str("└─ no keys (no ssh)\n"),
        Some(ssh) => {
            out.push_str(&format!("├─ default confirm {}\n", ssh.confirm.describe()));
            match &ssh.keys {
                KeySelection::All => out.push_str("└─ all keys of every agent\n"),
                KeySelection::List(entries) if entries.is_empty() => out.push_str("└─ no keys\n"),
                KeySelection::List(entries) => {
                    for (index, entry) in entries.iter().enumerate() {
                        let leaf = if index + 1 == entries.len() { "└─" } else { "├─" };
                        let confirm = ssh.entry_confirm(entry).unwrap_or(ssh.confirm).describe();
                        out.push_str(&format!("{leaf} {entry}  confirm {confirm}\n"));
                    }
                }
            }
        }
    }
    let servers: Vec<&str> = config
        .servers
        .values()
        .filter(|server| server.profile == name)
        .map(|server| server.name.as_str())
        .collect();
    for server in servers {
        out.push_str(&format!("\nserver {server}\n"));
        match super::access::daemon_keys(ctx, config, server) {
            Ok(keys) if keys.is_empty() => out.push_str("└─ sees no keys\n"),
            Ok(keys) => {
                for (index, key) in keys.iter().enumerate() {
                    let leaf = if index + 1 == keys.len() { "└─" } else { "├─" };
                    let comment = if key.comment.is_empty() {
                        String::new()
                    } else {
                        format!(" {}", printable(&key.comment))
                    };
                    out.push_str(&format!(
                        "{leaf} {}{comment}  (upstream {})\n",
                        printable(&key.fingerprint),
                        printable(&key.upstream)
                    ));
                }
            }
            Err(why) => out.push_str(&format!(
                "└─ keys not known: the daemon did not list them ({})\n",
                printable(&why)
            )),
        }
    }
    Ok(out)
}

/// The settings that add gpg `keys` to `profile`'s key list.
pub(crate) fn gpg_key_add(profile: Option<&Profile>, keys: &[String]) -> anyhow::Result<ProfileChange> {
    let mut list: Vec<String> = profile.and_then(|profile| profile.gpg.keys.clone()).unwrap_or_default();
    for key in keys {
        list.push(one_entry(key)?.to_owned());
    }
    Ok(ProfileChange { settings: vec![format!("gpg.keys={}", list.join(","))], ..ProfileChange::default() })
}

/// The settings that remove the keygrips `removed` from `profile`'s gpg key list.
pub(crate) fn gpg_key_remove(profile: Option<&Profile>, removed: &[String]) -> anyhow::Result<ProfileChange> {
    let Some(list) = profile.and_then(|profile| profile.gpg.keys.clone()) else {
        bail!("the profile has no gpg key list: every key may be used (limit them with profile gpg key add)");
    };
    if let Some(missing) = removed.iter().find(|keygrip| !list.contains(keygrip)) {
        bail!("keygrip {missing} is not in gpg.keys ({})", list.join(", "));
    }
    let rest: Vec<&String> = list.iter().filter(|keygrip| !removed.contains(keygrip)).collect();
    if rest.is_empty() {
        bail!(
            "removing the last key would allow every key: profile gpg key add PROFILE --all does that, \
             profile gpg remove PROFILE --all takes gpg away"
        );
    }
    let rest: Vec<&str> = rest.iter().map(|keygrip| keygrip.as_str()).collect();
    Ok(ProfileChange { settings: vec![format!("gpg.keys={}", rest.join(","))], ..ProfileChange::default() })
}

/// The keygrips `profile gpg key remove KEYS` takes out of `listed`. An entry of the
/// list is taken as it is; anything else is resolved like `profile gpg key add`. A user id or
/// fingerprint stands for several subkeys of which only some may be listed: those are
/// removed. If none is, all of them are passed on, so [`gpg_key_remove`] names the key
/// as missing.
fn gpg_removed(
    keys: &[String],
    listed: &[String],
    (sign, decrypt): (bool, bool),
    list_keys: &mut dyn FnMut(Option<&str>) -> anyhow::Result<Vec<gpg_keys::GpgKey>>,
) -> anyhow::Result<Vec<String>> {
    let mut removed = Vec::new();
    for key in keys {
        // An entry as written (such as a fingerprint put in by hand) goes as it is.
        if let Some(entry) = listed.iter().find(|entry| entry.eq_ignore_ascii_case(key.trim())) {
            removed.push(entry.clone());
            continue;
        }
        let keygrips = resolve_gpg_keys(one_entry(key)?, sign || !decrypt, decrypt || !sign, list_keys)?;
        let keygrips: Vec<String> = keygrips.split(',').map(str::to_owned).collect();
        let found: Vec<String> =
            keygrips.iter().filter(|keygrip| listed.contains(keygrip)).cloned().collect();
        removed.extend(if found.is_empty() { keygrips } else { found });
    }
    Ok(removed)
}

/// Sign and decrypt as `gpg=` takes them.
fn operations((sign, decrypt): (bool, bool)) -> &'static str {
    match (sign, decrypt) {
        (true, true) => "sign,decrypt",
        (true, false) => "sign",
        (false, true) => "decrypt",
        (false, false) => "none",
    }
}

/// Which of sign and decrypt `words` name.
pub(crate) fn operation_set(words: &[GpgOperationArg]) -> (bool, bool) {
    (words.contains(&GpgOperationArg::Sign), words.contains(&GpgOperationArg::Decrypt))
}

/// The settings that allow `added` operations besides the ones `profile` has.
pub(crate) fn gpg_add(profile: Option<&Profile>, added: (bool, bool)) -> ProfileChange {
    let current = profile.map_or((false, false), |profile| (profile.gpg.sign, profile.gpg.decrypt));
    let allowed = (current.0 || added.0, current.1 || added.1);
    ProfileChange { settings: vec![format!("gpg={}", operations(allowed))], ..ProfileChange::default() }
}

/// The settings that take `removed` operations from `profile`; with none left, gpg goes
/// altogether, with its keys and confirm.
pub(crate) fn gpg_remove(profile: Option<&Profile>, removed: (bool, bool)) -> ProfileChange {
    let current = profile.map_or((false, false), |profile| (profile.gpg.sign, profile.gpg.decrypt));
    let left = (current.0 && !removed.0, current.1 && !removed.1);
    if left == (false, false) {
        ProfileChange { unset: vec!["gpg".into()], ..ProfileChange::default() }
    } else {
        ProfileChange { settings: vec![format!("gpg={}", operations(left))], ..ProfileChange::default() }
    }
}

/// Runs a `profile gpg` subcommand.
pub fn gpg(ctx: &Context, command: &ProfileGpgCommand, report: &mut Report) -> anyhow::Result<()> {
    let config = load_config(ctx)?;
    let (name, change, dry_run) = match command {
        ProfileGpgCommand::List(args) => {
            report.show(&gpg_list(&config, &args.profile)?);
            return Ok(());
        }
        ProfileGpgCommand::Add(args) => {
            let change = gpg_add(existing(&config, &args.profile), operation_set(&args.operations));
            // Allowing gpg needs [gpg]; it is created with its defaults.
            return change_profile(
                ctx,
                &args.profile,
                &args.profile,
                &change,
                args.write.dry_run,
                report,
                |doc| doc.set_gpg(None),
            );
        }
        ProfileGpgCommand::Remove(args) => {
            let removed = if args.all { (true, true) } else { operation_set(&args.operations) };
            (&args.profile, gpg_remove(existing(&config, &args.profile), removed), args.write.dry_run)
        }
        ProfileGpgCommand::Key(GpgKeyCommand::Add(args)) => {
            let change = if args.all {
                ProfileChange { unset: vec!["gpg.keys".into()], ..ProfileChange::default() }
            } else {
                gpg_key_add(existing(&config, &args.profile), &args.keys)?
            };
            (&args.profile, change, args.write.dry_run)
        }
        ProfileGpgCommand::Key(GpgKeyCommand::Remove(args)) => {
            let (sign, decrypt) = gpg_operations(ctx, &args.profile, &[]);
            let listed = existing(&config, &args.profile)
                .and_then(|profile| profile.gpg.keys.clone())
                .unwrap_or_default();
            let removed = gpg_removed(&args.keys, &listed, (sign, decrypt), &mut gpg_keys::secret_keys)?;
            (&args.profile, gpg_key_remove(existing(&config, &args.profile), &removed)?, args.write.dry_run)
        }
        ProfileGpgCommand::Confirm(args) => {
            let change = if args.reset {
                ProfileChange { unset: vec!["gpg.confirm".into()], ..ProfileChange::default() }
            } else if let Some(when) = &args.when {
                ProfileChange { settings: vec![format!("gpg.confirm={when}")], ..ProfileChange::default() }
            } else {
                let mut settings = Vec::new();
                if let Some(when) = &args.sign {
                    settings.push(format!("gpg.confirm.sign={when}"));
                }
                if let Some(when) = &args.decrypt {
                    settings.push(format!("gpg.confirm.decrypt={when}"));
                }
                ProfileChange { settings, ..ProfileChange::default() }
            };
            (&args.profile, change, args.write.dry_run)
        }
    };
    change_profile(ctx, name, name, &change, dry_run, report, |_| Ok(()))
}

/// `profile gpg list`: operations, keys and approval dialogs.
fn gpg_list(config: &Config, name: &str) -> anyhow::Result<String> {
    let profile = find(config, name)?;
    let gpg = &profile.gpg;
    let mut out = format!("profile {name}\n");
    if !gpg.sign && !gpg.decrypt {
        out.push_str("└─ no gpg\n");
        return Ok(out);
    }
    out.push_str(&format!("├─ operations  {}\n", operations((gpg.sign, gpg.decrypt))));
    match &gpg.keys {
        None => out.push_str("├─ keys  every key\n"),
        Some(keys) => {
            out.push_str("├─ keys\n");
            for (index, keygrip) in keys.iter().enumerate() {
                let leaf = if index + 1 == keys.len() { "└─" } else { "├─" };
                out.push_str(&format!("│  {leaf} {keygrip}\n"));
            }
        }
    }
    let mut confirm = Vec::new();
    if gpg.sign {
        confirm.push(format!("sign {}", profile.gpg_confirm.sign.describe()));
    }
    if gpg.decrypt {
        confirm.push(format!("decrypt {}", profile.gpg_confirm.decrypt.describe()));
    }
    out.push_str(&format!("└─ confirm  {}\n", confirm.join(", ")));
    Ok(out)
}

/// The settings of `profile hops`.
pub(crate) fn hops_change(args: &ProfileHopsArgs) -> ProfileChange {
    let mut settings = Vec::new();
    for (key, on, off) in
        [("ssh", args.ssh, args.no_ssh), ("git", args.git, args.no_git), ("gpg", args.gpg, args.no_gpg)]
    {
        if on || off {
            settings.push(format!("hops.{key}={on}"));
        }
    }
    if let Some(confirm) = args.confirm {
        let word = match confirm {
            HopConfirmArg::Separate => "separate",
            HopConfirmArg::Shared => "shared",
        };
        settings.push(format!("hops.confirm={word}"));
    }
    ProfileChange { settings, ..ProfileChange::default() }
}

/// Runs `profile hops`.
pub fn hops(ctx: &Context, args: &ProfileHopsArgs, report: &mut Report) -> anyhow::Result<()> {
    change_profile(ctx, &args.profile, &args.profile, &hops_change(args), args.write.dry_run, report, |_| {
        Ok(())
    })
}

/// Runs `profile signing`.
pub fn signing(ctx: &Context, args: &ProfileSigningArgs, report: &mut Report) -> anyhow::Result<()> {
    let change = match args.mode {
        SigningArg::Ssh => ProfileChange { settings: vec!["signing=ssh".into()], ..ProfileChange::default() },
        SigningArg::Off => ProfileChange { unset: vec!["signing".into()], ..ProfileChange::default() },
    };
    change_profile(ctx, &args.profile, &args.profile, &change, args.write.dry_run, report, |_| Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{
        GpgAddArgs, GpgConfirmArgs, GpgKeyAddArgs, GpgKeyRemoveArgs, GpgRemoveArgs, KeyAddArgs,
        KeyRemoveArgs, ProfileArg, WriteArgs,
    };
    use crate::commands::test_support::{context, test_key, write_config};

    const TEXT: &str = "version = 2\n\n[[agent.upstream]]\nname = \"fido\"\nsocket = \"/fido.sock\"\n\n\
                        [[agent.upstream]]\nname = \"op\"\nsocket = \"/op.sock\"\n\n[gpg]\n\n\
                        # for build machines\n[profile.build]\nssh = { keys = [\"fido\"] }   # the card\n";

    fn text(ctx: &Context) -> String {
        std::fs::read_to_string(&ctx.config_path).unwrap()
    }

    fn write() -> WriteArgs {
        WriteArgs::default()
    }

    /// `profile key confirm PROFILE [WHEN] [--key KEY…]`; no WHEN: --reset.
    fn confirm(profile: &str, when: Option<&str>, keys: &[&str]) -> ProfileKeyCommand {
        ProfileKeyCommand::Confirm(crate::cli::KeyConfirmArgs {
            profile: profile.into(),
            when: when.map(str::to_owned),
            keys: keys.iter().map(|key| (*key).to_owned()).collect(),
            reset: when.is_none(),
            write: write(),
        })
    }

    #[test]
    fn keys_are_added_set_and_removed() {
        let (_dir, ctx) = context();
        write_config(&ctx, TEXT);
        let fingerprint = credential_bridge_config::KeyEntry::parse(&test_key(1)).unwrap().to_string();
        let run = |command: ProfileKeyCommand| key(&ctx, &command, &mut Report::default());
        run(ProfileKeyCommand::Add(KeyAddArgs {
            profile: "build".into(),
            keys: vec![fingerprint.clone(), "op".into()],
            all: false,
            replace: false,
            confirm: Some("always".into()),
            write: write(),
        }))
        .unwrap();
        assert!(
            text(&ctx).contains(&format!(
                "ssh = {{ keys = [\"fido\", {{ key = \"{fingerprint}\", confirm = \"always\" }}, {{ upstream = \"op\", confirm = \"always\" }}] }}   # the card"
            )),
            "{}",
            text(&ctx)
        );
        run(confirm("build", Some("8h"), &["fido"])).unwrap();
        run(confirm("build", None, &["op"])).unwrap();
        run(confirm("build", Some("1h"), &[])).unwrap();
        let config = load_config(&ctx).unwrap();
        let ssh = config.profiles["build"].ssh.as_ref().unwrap();
        assert_eq!(ssh.confirm.describe(), "1h");
        assert_eq!(
            ssh.entry_confirm(&credential_bridge_config::KeyEntry::Upstream("fido".into()))
                .unwrap()
                .describe(),
            "8h"
        );
        assert_eq!(ssh.entry_confirm(&credential_bridge_config::KeyEntry::Upstream("op".into())), None);
        // Removing keeps the other entries' tables.
        run(ProfileKeyCommand::Remove(KeyRemoveArgs {
            profile: "build".into(),
            keys: vec!["op".into()],
            all: false,
            write: write(),
        }))
        .unwrap();
        assert!(
            text(&ctx).contains(&format!("{{ key = \"{fingerprint}\", confirm = \"always\" }}")),
            "{}",
            text(&ctx)
        );
        assert!(!text(&ctx).contains("upstream = \"op\""), "{}", text(&ctx));
        let error = run(ProfileKeyCommand::Remove(KeyRemoveArgs {
            profile: "build".into(),
            keys: vec!["op".into()],
            all: false,
            write: write(),
        }))
        .unwrap_err()
        .to_string();
        assert!(error.contains("op is not an entry of ssh.keys"), "{error}");
        // A public key line stands for its fingerprint.
        run(ProfileKeyCommand::Remove(KeyRemoveArgs {
            profile: "build".into(),
            keys: vec![test_key(1)],
            all: false,
            write: write(),
        }))
        .unwrap();
        assert!(!text(&ctx).contains(&fingerprint), "{}", text(&ctx));
        run(ProfileKeyCommand::Add(KeyAddArgs {
            profile: "build".into(),
            keys: vec![],
            all: true,
            replace: false,
            confirm: None,
            write: write(),
        }))
        .unwrap();
        assert!(text(&ctx).contains("keys = \"all\""), "{}", text(&ctx));
        let error = run(ProfileKeyCommand::Add(KeyAddArgs {
            profile: "build".into(),
            keys: vec!["op".into()],
            all: false,
            replace: false,
            confirm: None,
            write: write(),
        }))
        .unwrap_err()
        .to_string();
        assert!(error.contains("shows every key already"), "{error}");
        assert!(error.contains("--replace"), "{error}");
        // --replace: from all to exactly these keys in one change.
        run(ProfileKeyCommand::Add(KeyAddArgs {
            profile: "build".into(),
            keys: vec!["op".into(), "fido".into()],
            all: false,
            replace: true,
            confirm: None,
            write: write(),
        }))
        .unwrap();
        assert!(text(&ctx).contains("ssh = { keys = [\"op\", \"fido\"]"), "{}", text(&ctx));
        run(ProfileKeyCommand::Remove(KeyRemoveArgs {
            profile: "build".into(),
            keys: vec![],
            all: true,
            write: write(),
        }))
        .unwrap();
        assert!(text(&ctx).contains("keys = []"), "{}", text(&ctx));
        let list = key_list(&ctx, &load_config(&ctx).unwrap(), "build").unwrap();
        assert!(list.starts_with("profile build\n├─ default confirm 1h\n└─ no keys\n"), "{list}");
    }

    #[test]
    fn confirm_on_a_profile_without_ssh() {
        let (_dir, ctx) = context();
        write_config(&ctx, &format!("{TEXT}\n[profile.plain]\n"));
        key(&ctx, &confirm("plain", Some("8h"), &[]), &mut Report::default()).unwrap();
        let config = load_config(&ctx).unwrap();
        let ssh = config.profiles["plain"].ssh.as_ref().unwrap();
        key(&ctx, &confirm("plain", None, &[]), &mut Report::default()).unwrap();
        assert!(text(&ctx).ends_with("[profile.plain]\nssh = { keys = [] }\n"), "{}", text(&ctx));
        assert_eq!(ssh.keys, KeySelection::List(Vec::new()));
        assert_eq!(ssh.confirm.describe(), "8h");
    }

    #[test]
    fn gpg_keys_are_removed_by_user_id() {
        use super::gpg_keys::{GpgKey, GpgSubkey};
        let subkey = |grip: char, capabilities: &str| GpgSubkey {
            fingerprint: grip.to_string().repeat(40),
            keygrip: grip.to_string().repeat(40),
            capabilities: capabilities.into(),
        };
        let key = GpgKey {
            keys: vec![subkey('A', "sc"), subkey('B', "s"), subkey('C', "e")],
            uids: vec!["Dev <dev@example.org>".into()],
        };
        let mut list_keys = |_: Option<&str>| -> anyhow::Result<Vec<GpgKey>> { Ok(vec![key.clone()]) };
        let (a, b, c) = ("A".repeat(40), "B".repeat(40), "C".repeat(40));
        // Only B of the signing keys is listed: B goes, the other ones are no error.
        let listed = [b.clone(), c.clone()];
        let removed =
            gpg_removed(&["dev@example.org".into()], &listed, (true, false), &mut list_keys).unwrap();
        assert_eq!(removed, std::slice::from_ref(&b));
        // None listed: all of them, for gpg_key_remove to name as missing.
        let removed =
            gpg_removed(&["dev@example.org".into()], std::slice::from_ref(&c), (true, false), &mut list_keys)
                .unwrap();
        assert_eq!(removed, [a.clone(), b]);
        // A listed entry goes as written, without asking gpg.
        let mut no_gpg = |_: Option<&str>| -> anyhow::Result<Vec<GpgKey>> { panic!("gpg not asked") };
        let removed =
            gpg_removed(&[a.to_ascii_lowercase()], &[a.clone(), c], (true, false), &mut no_gpg).unwrap();
        assert_eq!(removed, [a]);
    }

    #[test]
    fn gpg_operations_keys_and_confirm() {
        let (_dir, ctx) = context();
        // No [gpg]: adding operations creates it.
        write_config(&ctx, &TEXT.replace("[gpg]\n\n", ""));
        let run = |command: ProfileGpgCommand| gpg(&ctx, &command, &mut Report::default());
        let add = |operations: Vec<GpgOperationArg>| {
            ProfileGpgCommand::Add(GpgAddArgs { profile: "build".into(), operations, write: write() })
        };
        let remove = |operations: Vec<GpgOperationArg>, all: bool| {
            ProfileGpgCommand::Remove(GpgRemoveArgs {
                profile: "build".into(),
                operations,
                all,
                write: write(),
            })
        };
        run(add(vec![GpgOperationArg::Sign])).unwrap();
        assert!(text(&ctx).contains("\n[gpg]\n"), "{}", text(&ctx));
        run(add(vec![GpgOperationArg::Decrypt])).unwrap();
        let (a, b) = ("A".repeat(40), "B".repeat(40));
        run(ProfileGpgCommand::Key(GpgKeyCommand::Add(GpgKeyAddArgs {
            profile: "build".into(),
            keys: vec![a.clone(), b.clone()],
            all: false,
            write: write(),
        })))
        .unwrap();
        run(ProfileGpgCommand::Confirm(GpgConfirmArgs {
            profile: "build".into(),
            when: None,
            sign: None,
            decrypt: Some("always".into()),
            reset: false,
            write: write(),
        }))
        .unwrap();
        assert!(
            text(&ctx).contains(&format!(
                "gpg = {{ allow = [\"sign\", \"decrypt\"], keys = [\"{a}\", \"{b}\"], confirm = {{ decrypt = \"always\" }} }}"
            )),
            "{}",
            text(&ctx)
        );
        let list = gpg_list(&load_config(&ctx).unwrap(), "build").unwrap();
        assert_eq!(
            list,
            format!(
                "profile build\n├─ operations  sign,decrypt\n├─ keys\n│  ├─ {a}\n│  └─ {b}\n└─ confirm  sign never, decrypt always\n"
            )
        );
        // Without gpg installed a keygrip is still taken as it is.
        run(ProfileGpgCommand::Key(GpgKeyCommand::Remove(GpgKeyRemoveArgs {
            profile: "build".into(),
            keys: vec![a.clone()],
            write: write(),
        })))
        .unwrap();
        let error =
            gpg_key_remove(load_config(&ctx).unwrap().profiles.get("build"), std::slice::from_ref(&b))
                .unwrap_err()
                .to_string();
        assert!(error.contains("would allow every key") && error.contains("--all"), "{error}");
        run(ProfileGpgCommand::Key(GpgKeyCommand::Add(GpgKeyAddArgs {
            profile: "build".into(),
            keys: vec![],
            all: true,
            write: write(),
        })))
        .unwrap();
        run(ProfileGpgCommand::Confirm(GpgConfirmArgs {
            profile: "build".into(),
            when: None,
            sign: None,
            decrypt: None,
            reset: true,
            write: write(),
        }))
        .unwrap();
        assert!(text(&ctx).contains("gpg = [\"sign\", \"decrypt\"]\n"), "{}", text(&ctx));
        run(remove(vec![GpgOperationArg::Decrypt], false)).unwrap();
        assert!(text(&ctx).contains("gpg = [\"sign\"]\n"), "{}", text(&ctx));
        run(remove(vec![], true)).unwrap();
        assert!(!text(&ctx).contains("gpg = "), "{}", text(&ctx));
        let list = gpg_list(&load_config(&ctx).unwrap(), "build").unwrap();
        assert_eq!(list, "profile build\n└─ no gpg\n");
        // The list command shows the same.
        run(ProfileGpgCommand::List(ProfileArg { profile: "build".into() })).unwrap();
    }

    #[test]
    fn hops_and_signing() {
        let (_dir, ctx) = context();
        write_config(&ctx, TEXT);
        let args = ProfileHopsArgs {
            profile: "build".into(),
            ssh: false,
            no_ssh: true,
            git: true,
            no_git: false,
            gpg: false,
            no_gpg: false,
            confirm: Some(HopConfirmArg::Shared),
            write: write(),
        };
        assert_eq!(hops_change(&args).settings, ["hops.ssh=false", "hops.git=true", "hops.confirm=shared"]);
        hops(&ctx, &args, &mut Report::default()).unwrap();
        signing(
            &ctx,
            &ProfileSigningArgs { profile: "build".into(), mode: SigningArg::Ssh, write: write() },
            &mut Report::default(),
        )
        .unwrap();
        let config = load_config(&ctx).unwrap();
        let build = &config.profiles["build"];
        assert!(!build.hops.ssh && build.hops.git && build.signing.is_some());
        signing(
            &ctx,
            &ProfileSigningArgs { profile: "build".into(), mode: SigningArg::Off, write: write() },
            &mut Report::default(),
        )
        .unwrap();
        assert!(load_config(&ctx).unwrap().profiles["build"].signing.is_none());
    }
}
