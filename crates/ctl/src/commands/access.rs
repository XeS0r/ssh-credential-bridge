//! `access`: what each server may use, worked out from the configuration (and, while the
//! daemon runs, the keys it would see now): ssh keys, git tokens, gpg, hops and signing,
//! each with its approval rule. Shown as a tree per server (default), a flat list, grouped
//! by key or by source, or as JSON.

use credential_bridge_config::{
    Config, Confirm, HopConfirm, KeyEntry, KeySelection, Profile, ServerKeys, Signing, Source, SourceKind,
    UNREGISTERED_PROFILE,
};
use credential_bridge_proto::ipc::control::{KeyInfo, Request, Response};

use super::{CONTROL_TIMEOUT, Context, connect, daemon_config, load_config, printable};
use crate::cli::{AccessArgs, AccessBy};
use crate::report::Report;

/// The label of the section for hosts without a `[server.*]` entry.
const UNREGISTERED_LABEL: &str = "(any other host)";

/// One thing a server may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Grant {
    /// The server, or [`UNREGISTERED_LABEL`].
    pub server: String,
    /// Its profile.
    pub profile: String,
    /// `ssh`, `git`, `gpg`, `hops` or `signing`.
    pub area: &'static str,
    /// The key, URL pattern or what is allowed.
    pub item: String,
    /// Where it comes from: the upstream or entry, the source, the operations.
    pub via: String,
    /// The approval rule, e.g. `never`, `always`, `8h`, `8h per owner`.
    pub confirm: String,
}

/// The keys of one server as the daemon reports them, or why there are none.
pub(crate) type DaemonKeys = Result<Vec<KeyInfo>, String>;

/// Runs `access`.
pub fn access(ctx: &Context, args: &AccessArgs, report: &mut Report) -> anyhow::Result<()> {
    let config = load_config(ctx)?;
    for name in &args.servers {
        if !config.servers.contains_key(name) && name != UNREGISTERED_PROFILE {
            anyhow::bail!("no [server.{name}] in {}", ctx.config_path.display());
        }
    }
    let mut note = None;
    let mut keys = |server: &str| -> Option<DaemonKeys> {
        if args.offline {
            return None;
        }
        let answer = daemon_keys(ctx, &config, server);
        if let Err(why) = &answer {
            note.get_or_insert_with(|| why.clone());
        }
        Some(answer)
    };
    let grants = grants(&config, &args.servers, &mut keys);
    let source = match (&note, args.offline) {
        (_, true) => "ssh keys as configured (--offline)".to_owned(),
        (Some(why), false) => {
            format!("ssh keys as configured: the daemon did not list them ({})", printable(why))
        }
        (None, false) => "ssh keys as the daemon sees them now".to_owned(),
    };
    let text = if args.json {
        format!("{}\n", serde_json::to_string_pretty(&json(&grants))?)
    } else if args.list {
        format!("# {source}\n{}", list_text(&grants))
    } else {
        let body = match args.by.unwrap_or(AccessBy::Server) {
            AccessBy::Server => tree_by_server(&config, &grants),
            AccessBy::Key => tree_by(
                &grants,
                &["ssh", "gpg"],
                |grant| grant.item.clone(),
                |grant| format!("{}  {}  confirm {}", grant.server, grant.via, grant.confirm),
            ),
            AccessBy::Source => tree_by(
                &grants,
                &["git"],
                |grant| grant.via.clone(),
                |grant| format!("{}  {}  confirm {}", grant.server, grant.item, grant.confirm),
            ),
        };
        format!("# {source}\n{body}")
    };
    report.show(&text);
    Ok(())
}

/// The keys the daemon would show `server` now, or why it did not say.
pub(crate) fn daemon_keys(ctx: &Context, config: &Config, server: &str) -> DaemonKeys {
    connect(&daemon_config(ctx, Some(config)), CONTROL_TIMEOUT).map_err(|error| error.to_string()).and_then(
        |mut client| match client
            .request(&Request::Keys { server: Some(server.to_owned()) })
            .map_err(|error| error.to_string())?
        {
            Response::Keys(keys) => Ok(keys),
            Response::Error(error) => Err(error.message),
            _ => Err("unexpected answer".to_owned()),
        },
    )
}

/// Everything the servers named in `only` (all if empty; `unregistered` for hosts
/// without an entry) may use. `keys(server)` asks the daemon for a server's keys; `None`
/// leaves them as configured.
pub(crate) fn grants(
    config: &Config,
    only: &[String],
    keys: &mut dyn FnMut(&str) -> Option<DaemonKeys>,
) -> Vec<Grant> {
    let wanted = |name: &str| only.is_empty() || only.iter().any(|wanted| wanted == name);
    let mut grants = Vec::new();
    for server in config.servers.values().filter(|server| wanted(&server.name)) {
        match config.profiles.get(&server.profile) {
            Some(profile) => {
                let daemon = keys(&server.name).and_then(Result::ok);
                grants.extend(profile_grants(config, &server.name, profile, daemon.as_deref()));
            }
            None => grants.push(Grant {
                server: server.name.clone(),
                profile: server.profile.clone(),
                area: "ssh",
                item: "nothing".to_owned(),
                via: format!("profile {} does not exist", server.profile),
                confirm: "-".to_owned(),
            }),
        }
    }
    if wanted(UNREGISTERED_PROFILE) {
        grants.extend(profile_grants(config, UNREGISTERED_LABEL, &config.unregistered, None));
    }
    grants
}

/// What `profile` gives the server `server`; `daemon` are its keys as the daemon lists
/// them, if known.
fn profile_grants(
    config: &Config,
    server: &str,
    profile: &Profile,
    daemon: Option<&[KeyInfo]>,
) -> Vec<Grant> {
    let grant = |area: &'static str, item: String, via: String, confirm: String| Grant {
        server: server.to_owned(),
        profile: profile.name.clone(),
        area,
        item,
        via,
        confirm,
    };
    let mut grants = Vec::new();
    match (&profile.ssh, daemon) {
        (None, _) => grants.push(grant(
            "ssh",
            "no keys".to_owned(),
            "no ssh in the profile".to_owned(),
            "-".to_owned(),
        )),
        (Some(_), _) if config.agent.is_none() => {
            grants.push(grant("ssh", "no keys".to_owned(), "no [agent]".to_owned(), "-".to_owned()))
        }
        (Some(ssh), Some(keys)) => {
            if keys.is_empty() {
                grants.push(grant("ssh", "no keys".to_owned(), ssh.keys.describe(), "-".to_owned()));
            }
            for key in keys {
                let fingerprint = key.fingerprint.split_whitespace().last().unwrap_or_default();
                let entry =
                    KeyEntry::parse(fingerprint).ok().filter(|entry| matches!(entry, KeyEntry::Key(_)));
                let listed = entry.as_ref().is_some_and(|entry| match &ssh.keys {
                    KeySelection::List(entries) => entries.contains(entry),
                    KeySelection::All => false,
                });
                let confirm = entry
                    .as_ref()
                    .and_then(|entry| ssh.entry_confirm(entry))
                    .or_else(|| ssh.entry_confirm(&KeyEntry::Upstream(key.upstream.clone())))
                    .unwrap_or(ssh.confirm);
                let via = if listed {
                    format!("listed key, upstream {}", key.upstream)
                } else {
                    format!("upstream {}", key.upstream)
                };
                let item = if key.comment.is_empty() {
                    printable(&key.fingerprint)
                } else {
                    format!("{} {}", printable(&key.fingerprint), printable(&key.comment))
                };
                grants.push(grant("ssh", item, via, confirm.describe()));
            }
        }
        (Some(ssh), None) => match &ssh.keys {
            KeySelection::All => {
                grants.push(grant(
                    "ssh",
                    "all keys".to_owned(),
                    "every upstream".to_owned(),
                    ssh.confirm.describe(),
                ));
            }
            KeySelection::List(entries) if entries.is_empty() => {
                grants.push(grant("ssh", "no keys".to_owned(), "keys = []".to_owned(), "-".to_owned()));
            }
            KeySelection::List(entries) => {
                for entry in entries {
                    let via = match entry {
                        KeyEntry::Upstream(_) => "every key of this upstream",
                        KeyEntry::Key(_) => "single key, any upstream",
                    };
                    let confirm = ssh.entry_confirm(entry).unwrap_or(ssh.confirm);
                    grants.push(grant("ssh", entry.to_string(), via.to_owned(), confirm.describe()));
                }
            }
        },
    }
    for rule in &profile.git {
        let source = config.sources.get(&rule.source);
        let mut via = format!("source {}", rule.source);
        if let Some(source) = source {
            via.push_str(&format!(" ({})", source_text(source)));
        }
        if source.is_some_and(|source| matches!(source.kind, SourceKind::GithubApp { .. })) {
            let permissions: Vec<String> =
                rule.permissions.iter().map(|(name, access)| format!("{name}={}", access.as_str())).collect();
            via.push_str(&format!(", {} per {}", permissions.join(","), rule.per));
        }
        let confirm = config.token_confirm(rule);
        let confirm = match (confirm.confirm, confirm.remember) {
            (Confirm::Remember(_), remember) => {
                format!("{} per {}", confirm.confirm.describe(), remember.as_str())
            }
            (other, _) => other.describe(),
        };
        grants.push(grant("git", rule.url.as_str().to_owned(), via, confirm));
    }
    let gpg = &profile.gpg;
    if gpg.sign || gpg.decrypt {
        let operations: Vec<&str> = [("sign", gpg.sign), ("decrypt", gpg.decrypt)]
            .into_iter()
            .filter_map(|(op, on)| on.then_some(op))
            .collect();
        // Only the operations the profile allows; the others are refused anyway.
        let confirm = profile.gpg_confirm;
        let confirm = match (gpg.sign, gpg.decrypt) {
            (true, true) if confirm.sign == confirm.decrypt => confirm.sign.describe(),
            (true, true) => {
                format!("sign {}, decrypt {}", confirm.sign.describe(), confirm.decrypt.describe())
            }
            (true, false) => confirm.sign.describe(),
            _ => confirm.decrypt.describe(),
        };
        match &gpg.keys {
            None => grants.push(grant("gpg", "every key".to_owned(), operations.join(", "), confirm.clone())),
            Some(keys) => {
                for keygrip in keys {
                    grants.push(grant(
                        "gpg",
                        format!("keygrip {keygrip}"),
                        operations.join(", "),
                        confirm.clone(),
                    ));
                }
            }
        }
    }
    let hops: Vec<&str> = [("ssh", profile.hops.ssh), ("git", profile.hops.git), ("gpg", profile.hops.gpg)]
        .into_iter()
        .filter_map(|(name, on)| on.then_some(name))
        .collect();
    let shared = match profile.hops.confirm {
        HopConfirm::Separate => "separate from the server",
        HopConfirm::Shared => "shared with the server",
    };
    grants.push(grant(
        "hops",
        if hops.is_empty() { "nothing".to_owned() } else { hops.join(", ") },
        "hosts behind the server".to_owned(),
        shared.to_owned(),
    ));
    if profile.signing == Some(Signing::Ssh) {
        grants.push(grant(
            "signing",
            "git commits signed with ssh".to_owned(),
            "set up by server add".to_owned(),
            "-".to_owned(),
        ));
    }
    grants
}

/// Where a source's tokens come from, without secrets (references only).
fn source_text(source: &Source) -> String {
    match &source.kind {
        SourceKind::GithubGh { user: Some(user), .. } => format!("gh, account {user}"),
        SourceKind::GithubGh { user: None, .. } => "gh, the active account".to_owned(),
        SourceKind::GithubPat { token, .. } => format!("PAT from {token}"),
        SourceKind::GithubApp { app_id, .. } => format!("GitHub App {app_id}"),
        SourceKind::GitlabToken { token, .. } | SourceKind::ForgejoToken { token, .. } => {
            format!("token from {token}")
        }
        SourceKind::Helper { helper } => format!("helper {helper}"),
    }
}

/// The header line of a server: its profile and how it is recognised.
fn server_header(config: &Config, server: &str, profile: &str) -> String {
    let how = match config.servers.get(server).map(|server| &server.keys) {
        Some(ServerKeys::KnownHost(known)) => format!(", known_hosts {}", known.name),
        Some(ServerKeys::Pinned(keys)) => format!(", {} pinned host key(s)", keys.len()),
        None => ", recognised by its host key, no [server.*] entry".to_owned(),
    };
    format!("{server}  (profile {profile}{how})")
}

/// The default view: server → area → grants.
fn tree_by_server(config: &Config, grants: &[Grant]) -> String {
    let mut out = String::new();
    let mut servers: Vec<&str> = Vec::new();
    for grant in grants {
        if !servers.contains(&grant.server.as_str()) {
            servers.push(&grant.server);
        }
    }
    for (index, server) in servers.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        let own: Vec<&Grant> = grants.iter().filter(|grant| grant.server == *server).collect();
        out.push_str(&server_header(config, server, &own[0].profile));
        out.push('\n');
        out.push_str(&areas_tree(&own));
    }
    out
}

/// What `profile` gives a server, as `access` shows it below the server: area → grants.
/// The ssh keys are the configured entries.
pub(crate) fn profile_tree(config: &Config, profile: &Profile) -> String {
    let grants = profile_grants(config, &profile.name, profile, None);
    areas_tree(&grants.iter().collect::<Vec<_>>())
}

/// The areas of one server's grants as a tree.
fn areas_tree(own: &[&Grant]) -> String {
    let mut out = String::new();
    let mut areas: Vec<&str> = Vec::new();
    for grant in own {
        if !areas.contains(&grant.area) {
            areas.push(grant.area);
        }
    }
    for (area_index, area) in areas.iter().enumerate() {
        let last_area = area_index + 1 == areas.len();
        let (branch, indent) = if last_area { ("└─", "   ") } else { ("├─", "│  ") };
        let rows: Vec<&&Grant> = own.iter().filter(|grant| grant.area == *area).collect();
        if rows.len() == 1 && matches!(*area, "hops" | "signing") {
            let grant = rows[0];
            out.push_str(&format!(
                "{branch} {area}  {}  ({}; approvals {})\n",
                grant.item, grant.via, grant.confirm
            ));
            continue;
        }
        out.push_str(&format!("{branch} {area}\n"));
        for (row_index, grant) in rows.iter().enumerate() {
            let leaf = if row_index + 1 == rows.len() { "└─" } else { "├─" };
            out.push_str(&format!(
                "{indent}{leaf} {}  [{}]  confirm {}\n",
                grant.item, grant.via, grant.confirm
            ));
        }
    }
    out
}

/// A tree of the grants in `areas`, grouped by `group`, each line `line`.
fn tree_by(
    grants: &[Grant],
    areas: &[&str],
    group: impl Fn(&Grant) -> String,
    line: impl Fn(&Grant) -> String,
) -> String {
    let mut groups: Vec<(String, Vec<&Grant>)> = Vec::new();
    for grant in grants.iter().filter(|grant| areas.contains(&grant.area) && grant.confirm != "-") {
        let key = format!("{}  {}", grant.area, group(grant));
        match groups.iter_mut().find(|(known, _)| *known == key) {
            Some((_, members)) => members.push(grant),
            None => groups.push((key, vec![grant])),
        }
    }
    let mut out = String::new();
    for (key, members) in groups {
        out.push_str(&format!("{key}\n"));
        for (index, grant) in members.iter().enumerate() {
            let leaf = if index + 1 == members.len() { "└─" } else { "├─" };
            out.push_str(&format!("{leaf} {}\n", line(grant)));
        }
    }
    if out.is_empty() {
        out.push_str("nothing\n");
    }
    out
}

/// The grants as a JSON array of objects with the fields of [`Grant`].
fn json(grants: &[Grant]) -> serde_json::Value {
    grants
        .iter()
        .map(|grant| {
            serde_json::json!({
                "server": grant.server,
                "profile": grant.profile,
                "area": grant.area,
                "item": grant.item,
                "via": grant.via,
                "confirm": grant.confirm,
            })
        })
        .collect()
}

/// One line per grant, in columns.
fn list_text(grants: &[Grant]) -> String {
    let header = Grant {
        server: "SERVER".into(),
        profile: "PROFILE".into(),
        area: "AREA",
        item: "WHAT".into(),
        via: "VIA".into(),
        confirm: "CONFIRM".into(),
    };
    let rows: Vec<&Grant> = std::iter::once(&header).chain(grants).collect();
    let width = |field: fn(&Grant) -> usize| rows.iter().map(|grant| field(grant)).max().unwrap_or(0);
    let (server, area, item, via) = (
        width(|grant| grant.server.chars().count()),
        width(|grant| grant.area.len()),
        width(|grant| grant.item.chars().count()),
        width(|grant| grant.via.chars().count()),
    );
    let mut out = String::new();
    for grant in rows {
        let line = format!(
            "{:<server$}  {:<area$}  {:<item$}  {:<via$}  {}",
            grant.server, grant.area, grant.item, grant.via, grant.confirm
        );
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::test_support::{context, test_key, write_config};

    fn config(ctx: &Context) -> Config {
        let fingerprint = KeyEntry::parse(&test_key(1)).unwrap().to_string();
        write_config(
            ctx,
            &format!(
                "version = 2\n[[agent.upstream]]\nname = \"fido\"\nsocket = \"/fido.sock\"\n[gpg]\n\
                 [source.gh-work]\ntype = \"github\"\nauth = \"gh\"\nuser = \"andre-work\"\nconfirm = \"1h\"\n\
                 [source.ci]\ntype = \"github\"\nauth = \"pat\"\ntoken = \"op://CI/github/credential\"\n\
                 [profile.build]\nssh = {{ keys = [\"fido\", {{ key = \"{fingerprint}\", confirm = \"always\" }}] }}\n\
                 gpg = {{ allow = [\"sign\"], keys = [\"{}\"], confirm = \"8h\" }}\n\
                 hops = {{ git = true, confirm = \"shared\" }}\nsigning = \"ssh\"\n\
                 [[profile.build.git]]\nurl = \"https://github.com/my-org/*\"\nsource = \"gh-work\"\n\
                 confirm = {{ for = \"8h\", remember = \"owner\" }}\n\
                 [[profile.build.git]]\nurl = \"https://github.com/*\"\nsource = \"ci\"\n\
                 [profile.dev]\nssh = {{ keys = \"all\", confirm = \"8h\" }}\n\
                 [server.buildserver]\nknown_host = \"buildserver\"\nprofile = \"build\"\n\
                 [server.devbox]\nhost_keys = [\"{}\"]\nprofile = \"dev\"\n",
                "A".repeat(40),
                test_key(5)
            ),
        );
        load_config(ctx).unwrap()
    }

    fn offline(_: &str) -> Option<DaemonKeys> {
        None
    }

    #[test]
    fn grants_from_the_configuration() {
        let (_dir, ctx) = context();
        let config = config(&ctx);
        let fingerprint = KeyEntry::parse(&test_key(1)).unwrap().to_string();
        let grants = grants(&config, &["buildserver".into()], &mut offline);
        let rows: Vec<(&str, &str, &str, &str)> = grants
            .iter()
            .map(|grant| (grant.area, grant.item.as_str(), grant.via.as_str(), grant.confirm.as_str()))
            .collect();
        let keygrip = format!("keygrip {}", "A".repeat(40));
        assert_eq!(
            rows,
            [
                ("ssh", "fido", "every key of this upstream", "never"),
                ("ssh", fingerprint.as_str(), "single key, any upstream", "always"),
                (
                    "git",
                    "https://github.com/my-org/*",
                    "source gh-work (gh, account andre-work)",
                    "8h per owner"
                ),
                ("git", "https://github.com/*", "source ci (PAT from op://CI/github/credential)", "never"),
                ("gpg", keygrip.as_str(), "sign", "8h"),
                ("hops", "ssh, git", "hosts behind the server", "shared with the server"),
                ("signing", "git commits signed with ssh", "set up by server add", "-"),
            ]
        );
        // Every server and the hosts without an entry.
        let all = super::grants(&config, &[], &mut offline);
        let servers: Vec<&str> = all.iter().map(|grant| grant.server.as_str()).collect();
        assert!(servers.contains(&"devbox") && servers.contains(&UNREGISTERED_LABEL), "{servers:?}");
        let unregistered: Vec<&Grant> =
            all.iter().filter(|grant| grant.server == UNREGISTERED_LABEL).collect();
        assert_eq!(unregistered[0].item, "no keys");
    }

    #[test]
    fn keys_from_the_daemon_with_their_confirm() {
        let (_dir, ctx) = context();
        let config = config(&ctx);
        let fingerprint = KeyEntry::parse(&test_key(1)).unwrap().to_string();
        let other = KeyEntry::parse(&test_key(2)).unwrap().to_string();
        let mut daemon = |server: &str| -> Option<DaemonKeys> {
            assert_eq!(server, "buildserver");
            Some(Ok(vec![
                KeyInfo {
                    upstream: "op".into(),
                    fingerprint: format!("ssh-ed25519 {fingerprint}"),
                    comment: "me@laptop".into(),
                },
                KeyInfo {
                    upstream: "fido".into(),
                    fingerprint: format!("ssh-ed25519 {other}"),
                    comment: String::new(),
                },
            ]))
        };
        let grants = grants(&config, &["buildserver".into()], &mut daemon);
        let ssh: Vec<(&str, &str, &str)> = grants
            .iter()
            .filter(|grant| grant.area == "ssh")
            .map(|grant| (grant.item.as_str(), grant.via.as_str(), grant.confirm.as_str()))
            .collect();
        let first = format!("ssh-ed25519 {fingerprint} me@laptop");
        let second = format!("ssh-ed25519 {other}");
        assert_eq!(
            ssh,
            [
                (first.as_str(), "listed key, upstream op", "always"),
                (second.as_str(), "upstream fido", "never")
            ]
        );
    }

    #[test]
    fn views() {
        let (_dir, ctx) = context();
        let config = config(&ctx);
        let grants = grants(&config, &[], &mut offline);
        let tree = tree_by_server(&config, &grants);
        assert!(tree.starts_with("buildserver  (profile build, known_hosts buildserver)\n├─ ssh\n│  ├─ fido  [every key of this upstream]  confirm never\n"), "{tree}");
        assert!(
            tree.contains("├─ hops  ssh, git  (hosts behind the server; approvals shared with the server)\n"),
            "{tree}"
        );
        assert!(tree.contains("devbox  (profile dev, 1 pinned host key(s))\n├─ ssh\n│  └─ all keys  [every upstream]  confirm 8h\n"), "{tree}");
        assert!(
            tree.contains(
                "(any other host)  (profile unregistered, recognised by its host key, no [server.*] entry)"
            ),
            "{tree}"
        );

        let by_source = tree_by(
            &grants,
            &["git"],
            |grant| grant.via.clone(),
            |grant| format!("{}  {}  confirm {}", grant.server, grant.item, grant.confirm),
        );
        assert!(
            by_source.starts_with("git  source gh-work (gh, account andre-work)\n└─ buildserver  https://github.com/my-org/*  confirm 8h per owner\n"),
            "{by_source}"
        );
        let by_key = tree_by(
            &grants,
            &["ssh", "gpg"],
            |grant| grant.item.clone(),
            |grant| format!("{}  {}  confirm {}", grant.server, grant.via, grant.confirm),
        );
        assert!(
            by_key.contains("ssh  fido\n└─ buildserver  every key of this upstream  confirm never\n"),
            "{by_key}"
        );
        assert!(!by_key.contains("no keys"), "{by_key}");

        let list = list_text(&grants);
        let header = list.lines().next().unwrap();
        assert!(
            header.starts_with("SERVER") && header.contains("AREA") && header.ends_with("CONFIRM"),
            "{list}"
        );
        assert_eq!(list.lines().count(), grants.len() + 1);
        let json = json(&grants);
        assert_eq!(json[0]["server"], "buildserver");
        assert_eq!(json[0]["area"], "ssh");
    }

    #[test]
    fn unknown_servers_are_refused() {
        let (_dir, ctx) = context();
        config(&ctx);
        let args =
            AccessArgs { servers: vec!["nope".into()], list: false, by: None, json: false, offline: true };
        let error = access(&ctx, &args, &mut Report::default()).unwrap_err().to_string();
        assert!(error.contains("no [server.nope]"), "{error}");
        let args = AccessArgs {
            servers: vec!["unregistered".into()],
            list: true,
            by: None,
            json: false,
            offline: true,
        };
        let mut report = Report::default();
        access(&ctx, &args, &mut report).unwrap();
        assert!(report.text.starts_with("# ssh keys as configured (--offline)\nSERVER"), "{}", report.text);
        assert!(report.text.contains("(any other host)"), "{}", report.text);
    }
}
