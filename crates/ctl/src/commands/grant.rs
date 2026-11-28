//! `grant` and `revoke`: change what one server may use. Servers get their rights from
//! a profile; these commands write the server's profile. If other servers share it,
//! `--shared` changes it for all of them and `--own` first gives the server a copy of
//! its own (`<profile>-<server>`); on a terminal ctl asks, elsewhere one of the two is
//! required.

use std::io::IsTerminal as _;

use anyhow::bail;
use credential_bridge_config::Config;
use credential_bridge_config::edit::NewRule;

use super::profile::{ProfileChange, agent_key_list, change_profile, confirm_setting, resolve_keys};
use super::profile_parts::{gpg_add, gpg_key_add, gpg_remove, key_add, key_remove, one_entry, operation_set};
use super::{Context, ask_terminal, load_config};
use crate::cli::{GrantArgs, GrantCommand, ProfileScopeArgs, RevokeArgs, RevokeCommand};
use crate::report::Report;

/// Which profile a change goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    /// The server's profile (alone, or shared on purpose).
    Profile(String),
    /// A new profile `name`, copied from `from`, which the server then uses.
    Copy {
        /// The profile the server has now.
        from: String,
        /// The new profile.
        name: String,
    },
}

impl Target {
    /// The profile the change is written to.
    fn name(&self) -> &str {
        match self {
            Target::Profile(name) | Target::Copy { name, .. } => name,
        }
    }

    /// The profile whose settings the change starts from.
    fn like(&self) -> &str {
        match self {
            Target::Profile(name) | Target::Copy { from: name, .. } => name,
        }
    }
}

/// Where a change for `server` goes. `ask` answers the question on a terminal: `a`/`all`
/// (all servers of the profile), `o`/`own` (own profile) or anything else (cancel).
pub(crate) fn target(
    config: &Config,
    server: &str,
    scope: &ProfileScopeArgs,
    ask: &mut dyn FnMut(&str) -> anyhow::Result<Option<String>>,
) -> anyhow::Result<Target> {
    let Some(entry) = config.servers.get(server) else { bail!("no [server.{server}] in the configuration") };
    let profile = entry.profile.clone();
    // `<profile>-<server>`, or with a number if that name is taken.
    let own = || {
        let base = format!("{profile}-{server}");
        let name = std::iter::once(base.clone())
            .chain((2..).map(|number| format!("{base}-{number}")))
            .find(|name| !config.profiles.contains_key(name))
            .unwrap_or(base);
        Target::Copy { from: profile.clone(), name }
    };
    let others: Vec<&str> = config
        .servers
        .values()
        .filter(|other| other.profile == profile && other.name != server)
        .map(|other| other.name.as_str())
        .collect();
    // A profile no other server uses is the server's own already.
    if others.is_empty() || scope.shared {
        return Ok(Target::Profile(profile));
    }
    if scope.own {
        return Ok(own());
    }
    let question = format!(
        "profile {profile} is also used by {}: change it for (a)ll of them, give {server} its (o)wn profile, or (c)ancel? ",
        others.join(", ")
    );
    let answer = ask(&question)?.map(|answer| answer.trim().to_ascii_lowercase());
    match answer.as_deref() {
        Some("a" | "all") => Ok(Target::Profile(profile)),
        Some("o" | "own") => Ok(own()),
        Some(_) => bail!("cancelled"),
        None => bail!(
            "profile {profile} is also used by {}: give --shared to change it for all of them, or --own for a \
             profile of {server}'s own",
            others.join(", ")
        ),
    }
}

/// Asks on the terminal; `None` without one.
fn terminal(question: &str) -> anyhow::Result<Option<String>> {
    if !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        return Ok(None);
    }
    Ok(Some(ask_terminal(question)?.to_ascii_lowercase()))
}

/// Applies `change` (and `extra` edits) for `target`, copying the profile first if needed.
/// `change.summary`, if given, is what the report says changed, after the server and
/// its profile.
fn apply_to(
    ctx: &Context,
    server: &str,
    target: &Target,
    change: ProfileChange,
    dry_run: bool,
    report: &mut Report,
    extra: impl FnOnce(
        &mut credential_bridge_config::edit::ConfigDocument,
    ) -> Result<(), credential_bridge_config::edit::EditError>,
) -> anyhow::Result<()> {
    // A summary given with the change says what changed, in place of its settings.
    let what = change.summary.clone().unwrap_or_else(|| describe(&change));
    let summary = match target {
        Target::Copy { from, name } => format!("{server}: own profile {name} (copied from {from}), {what}"),
        Target::Profile(name) => format!("{server} (profile {name}): {what}"),
    };
    let change = ProfileChange { summary: Some(summary), ..change };
    change_profile(ctx, target.name(), target.like(), &change, dry_run, report, |doc| {
        if let Target::Copy { from, name } = target {
            doc.copy_profile(from, name)?;
            doc.set_server_profile(server, name)?;
        }
        extra(doc)
    })
}

/// The settings of a change, for the summary.
fn describe(change: &ProfileChange) -> String {
    let mut parts = change.settings.clone();
    parts.extend(change.unset.iter().map(|key| format!("{key} unset")));
    parts.join(", ")
}

/// Runs `grant`.
pub fn grant(ctx: &Context, args: &GrantArgs, report: &mut Report) -> anyhow::Result<()> {
    let config = load_config(ctx)?;
    let target = target(&config, &args.server, &args.scope, &mut terminal)?;
    let profile = config.profiles.get(target.like());
    match &args.what {
        GrantCommand::Ssh { keys, confirm } => {
            let mut change = key_add(profile, keys, false, false, confirm.as_deref())?;
            // Not ssh.keys with every entry and the key again in ssh.confirm[…].
            let confirm = confirm.as_ref().map_or_else(String::new, |when| format!(" (confirm {when})"));
            change.summary = Some(format!("ssh {} added{confirm}", keys.join(", ")));
            apply_to(ctx, &args.server, &target, change, args.scope.dry_run, report, |_| Ok(()))
        }
        GrantCommand::Git { url, source, confirm } => {
            let rule = NewRule {
                url: url.clone(),
                source: source.clone(),
                permissions: Default::default(),
                per: None,
                confirm: confirm_setting(confirm)?,
            };
            let change =
                ProfileChange { summary: Some(format!("git {url} -> {source}")), ..ProfileChange::default() };
            let name = target.name().to_owned();
            apply_to(ctx, &args.server, &target, change, args.scope.dry_run, report, move |doc| {
                doc.add_rule(&name, &rule, None)
            })
        }
        GrantCommand::Gpg { operations, keys, confirm } => {
            let added = operation_set(operations);
            let mut change = gpg_add(profile, added);
            if !keys.is_empty() {
                change.settings.extend(gpg_key_add(profile, keys)?.settings);
            }
            if let Some(when) = confirm {
                if added.0 {
                    change.settings.push(format!("gpg.confirm.sign={when}"));
                }
                if added.1 {
                    change.settings.push(format!("gpg.confirm.decrypt={when}"));
                }
            }
            // Allowing gpg needs [gpg]; it is created with its defaults.
            apply_to(ctx, &args.server, &target, change, args.scope.dry_run, report, |doc| doc.set_gpg(None))
        }
    }
}

/// Runs `revoke`.
pub fn revoke(ctx: &Context, args: &RevokeArgs, report: &mut Report) -> anyhow::Result<()> {
    let config = load_config(ctx)?;
    let target = target(&config, &args.server, &args.scope, &mut terminal)?;
    let profile = config.profiles.get(target.like());
    match &args.what {
        RevokeCommand::Ssh { keys } => {
            let mut agent_keys = None;
            let mut lookup = || agent_keys.get_or_insert_with(|| agent_key_list(ctx)).clone();
            let removed = keys
                .iter()
                .map(|key| resolve_keys(ctx, one_entry(key)?, &mut lookup))
                .collect::<anyhow::Result<Vec<String>>>()?;
            let mut change = key_remove(profile, &removed, false)?;
            change.summary = Some(format!("ssh {} removed", keys.join(", ")));
            apply_to(ctx, &args.server, &target, change, args.scope.dry_run, report, |_| Ok(()))
        }
        RevokeCommand::Git { url } => {
            let change =
                ProfileChange { summary: Some(format!("git {url} removed")), ..ProfileChange::default() };
            let name = target.name().to_owned();
            let url = url.clone();
            apply_to(ctx, &args.server, &target, change, args.scope.dry_run, report, move |doc| {
                doc.remove_rule(&name, &url)
            })
        }
        RevokeCommand::Gpg { operations } => {
            let removed = if operations.is_empty() { (true, true) } else { operation_set(operations) };
            let change = gpg_remove(profile, removed);
            apply_to(ctx, &args.server, &target, change, args.scope.dry_run, report, |_| Ok(()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::GpgOperationArg;
    use crate::commands::test_support::{context, write_config};

    const TEXT: &str = "version = 2\n\n[[agent.upstream]]\nname = \"fido\"\nsocket = \"/fido.sock\"\n\n\
                        [[agent.upstream]]\nname = \"op\"\nsocket = \"/op.sock\"\n\n[gpg]\n\n\
                        [source.gh]\ntype = \"github\"\nauth = \"gh\"\n\n\
                        [profile.dev]\nssh = { keys = [\"fido\"] }\n\n\
                        [server.a]\nknown_host = \"a\"\nprofile = \"dev\"\n\n\
                        [server.b]\nknown_host = \"b\"\nprofile = \"dev\"\n\n\
                        [profile.solo]\n\n[server.c]\nknown_host = \"c\"\nprofile = \"solo\"\n";

    fn text(ctx: &Context) -> String {
        std::fs::read_to_string(&ctx.config_path).unwrap()
    }

    fn scope(shared: bool, own: bool) -> ProfileScopeArgs {
        ProfileScopeArgs { shared, own, dry_run: false }
    }

    #[test]
    fn the_target_profile() {
        let (_dir, ctx) = context();
        write_config(&ctx, TEXT);
        let config = load_config(&ctx).unwrap();
        let mut never = |_: &str| -> anyhow::Result<Option<String>> { panic!("no question expected") };
        assert_eq!(
            target(&config, "c", &scope(false, false), &mut never).unwrap(),
            Target::Profile("solo".into())
        );
        assert_eq!(
            target(&config, "a", &scope(true, false), &mut never).unwrap(),
            Target::Profile("dev".into())
        );
        assert_eq!(
            target(&config, "a", &scope(false, true), &mut never).unwrap(),
            Target::Copy { from: "dev".into(), name: "dev-a".into() }
        );
        let mut no_terminal = |_: &str| -> anyhow::Result<Option<String>> { Ok(None) };
        let error = target(&config, "a", &scope(false, false), &mut no_terminal).unwrap_err().to_string();
        assert!(error.contains("also used by b: give --shared") && error.contains("--own"), "{error}");
        let mut asked = Vec::new();
        let mut own = |question: &str| -> anyhow::Result<Option<String>> {
            asked.push(question.to_owned());
            Ok(Some("o".into()))
        };
        assert_eq!(
            target(&config, "a", &scope(false, false), &mut own).unwrap(),
            Target::Copy { from: "dev".into(), name: "dev-a".into() }
        );
        assert!(asked[0].starts_with("profile dev is also used by b: change it for (a)ll"), "{asked:?}");
        let mut cancel = |_: &str| -> anyhow::Result<Option<String>> { Ok(Some("c".into())) };
        assert!(target(&config, "a", &scope(false, false), &mut cancel).is_err());
        assert!(target(&config, "nope", &scope(false, false), &mut never).is_err());
        // Written out answers count too.
        for (answer, expected) in [
            ("all", Target::Profile("dev".into())),
            (" Own\n", Target::Copy { from: "dev".into(), name: "dev-a".into() }),
        ] {
            let mut reply = |_: &str| -> anyhow::Result<Option<String>> { Ok(Some(answer.into())) };
            assert_eq!(target(&config, "a", &scope(false, false), &mut reply).unwrap(), expected);
        }
        // --own on a profile no other server uses: it is the server's own already.
        assert_eq!(
            target(&config, "c", &scope(false, true), &mut never).unwrap(),
            Target::Profile("solo".into())
        );
        // A taken name gets a number.
        write_config(&ctx, &format!("{TEXT}\n[profile.dev-a]\n\n[profile.dev-a-2]\n"));
        let config = load_config(&ctx).unwrap();
        assert_eq!(
            target(&config, "a", &scope(false, true), &mut never).unwrap(),
            Target::Copy { from: "dev".into(), name: "dev-a-3".into() }
        );
    }

    #[test]
    fn grant_and_revoke() {
        let (_dir, ctx) = context();
        write_config(&ctx, TEXT);
        let grant_args = |server: &str, what: GrantCommand, scope: ProfileScopeArgs| GrantArgs {
            server: server.into(),
            what,
            scope,
        };
        let git = || GrantCommand::Git {
            url: "https://github.com/acme/*".into(),
            source: "gh".into(),
            confirm: crate::cli::ConfirmArgs::default(),
        };
        // A profile of a's own: copied, then changed; b keeps dev. The report says so.
        let mut report = Report::default();
        grant(&ctx, &grant_args("a", git(), scope(false, true)), &mut report).unwrap();
        let detail = &report.lines[0].detail;
        assert!(
            detail.starts_with(
                "a: own profile dev-a (copied from dev), git https://github.com/acme/* -> gh in "
            ),
            "{detail}"
        );
        // A second --own changes the copy and makes no copy of the copy.
        let mut report = Report::default();
        grant(
            &ctx,
            &grant_args(
                "a",
                GrantCommand::Ssh { keys: vec!["op".into()], confirm: Some("always".into()) },
                scope(false, true),
            ),
            &mut report,
        )
        .unwrap();
        let detail = &report.lines[0].detail;
        assert!(detail.starts_with("a (profile dev-a): ssh op added (confirm always) in "), "{detail}");
        let mut report = Report::default();
        let revoke_git = RevokeArgs {
            server: "a".into(),
            what: RevokeCommand::Git { url: "https://github.com/acme/*".into() },
            scope: scope(false, false),
        };
        revoke(&ctx, &revoke_git, &mut report).unwrap();
        let detail = &report.lines[0].detail;
        assert!(
            detail.starts_with("a (profile dev-a): git https://github.com/acme/* removed in "),
            "{detail}"
        );
        let config = load_config(&ctx).unwrap();
        assert_eq!(config.servers["a"].profile, "dev-a");
        assert_eq!(config.servers["b"].profile, "dev");
        assert!(
            text(&ctx).contains(
                "[profile.dev-a]\nssh = { keys = [\"fido\", { upstream = \"op\", confirm = \"always\" }] }"
            ),
            "{}",
            text(&ctx)
        );
        // git and gpg for c (its profile is its own).
        grant(
            &ctx,
            &grant_args(
                "c",
                GrantCommand::Git {
                    url: "https://github.com/acme/*".into(),
                    source: "gh".into(),
                    confirm: crate::cli::ConfirmArgs { confirm: Some("8h".into()), remember: None },
                },
                scope(false, false),
            ),
            &mut Report::default(),
        )
        .unwrap();
        grant(
            &ctx,
            &grant_args(
                "c",
                GrantCommand::Gpg {
                    operations: vec![GpgOperationArg::Sign],
                    keys: vec![],
                    confirm: Some("1h".into()),
                },
                scope(false, false),
            ),
            &mut Report::default(),
        )
        .unwrap();
        let config = load_config(&ctx).unwrap();
        let solo = &config.profiles["solo"];
        assert_eq!(solo.git[0].url.as_str(), "https://github.com/acme/*");
        assert!(solo.gpg.sign && solo.gpg.confirm_sign);
        // Revoke them again.
        let revoke_args =
            |what: RevokeCommand| RevokeArgs { server: "c".into(), what, scope: scope(false, false) };
        revoke(
            &ctx,
            &revoke_args(RevokeCommand::Git { url: "https://github.com/acme/*".into() }),
            &mut Report::default(),
        )
        .unwrap();
        revoke(&ctx, &revoke_args(RevokeCommand::Gpg { operations: vec![] }), &mut Report::default())
            .unwrap();
        let config = load_config(&ctx).unwrap();
        let solo = &config.profiles["solo"];
        assert!(solo.git.is_empty() && !solo.gpg.sign && solo.gpg_confirm == Default::default(), "{solo:?}");
        let revoke_a = RevokeArgs {
            server: "a".into(),
            what: RevokeCommand::Ssh { keys: vec!["op".into()] },
            scope: scope(false, false),
        };
        revoke(&ctx, &revoke_a, &mut Report::default()).unwrap();
        assert!(text(&ctx).contains("[profile.dev-a]\nssh = { keys = [\"fido\"] }"), "{}", text(&ctx));
    }
}
