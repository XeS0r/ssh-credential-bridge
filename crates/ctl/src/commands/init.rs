//! `init`: a first configuration from what is found on this machine.
//!
//! On a terminal it first asks whether to detect what runs here (ssh agents, the
//! gpg-agent, gh accounts; see [`super::detect`]), then asks about each find, shows a
//! summary and asks before writing. With `--yes` or without a terminal everything found
//! is written. The result always validates; an existing configuration is replaced only
//! with `--force`, after a backup.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use credential_bridge_config::Config;
use credential_bridge_config::edit::ConfigDocument;
use credential_bridge_config::paths::Paths;

use super::Context;
use super::change::{Change, apply_doc, edit_error, tilde};
use super::detect::{
    Areas, Ask, Environment, Found, Known, Machine, Terminal, aborted, detect, interactive, review,
    summary_lines, write_found,
};
use crate::cli::InitArgs;
use crate::report::{Line, Report};

/// What `init` says before it looks at anything.
const INTRO: &str = "
  Detect what runs on this machine?

    • ssh agents    ssh-agent, gpg-agent, 1Password, …
    • gpg           the local gpg-agent
    • GitHub        gh accounts you are logged in to (host and login only)

  No token or key is read. Each find is proposed to you one by one,
  and no server gets anything before a profile or rule allows it.

";

/// Asks a yes/no question whose default is yes.
fn yes(ask: &mut dyn Ask, report: &mut Report, question: &str) -> anyhow::Result<bool> {
    loop {
        match ask.ask(question)?.to_ascii_lowercase().as_str() {
            "" | "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => report.show("  please answer y or n\n"),
        }
    }
}

/// The comment `init` ends the file with.
fn next_steps(found: &Found) -> String {
    let source = match found.github.first() {
        Some(source) => format!(
            "#   credential-bridge-ctl profile rule add dev 'https://{}/my-org/*' --source {}\n",
            source.host, source.name
        ),
        None => "#   credential-bridge-ctl source detect\n\
                 #   credential-bridge-ctl profile rule add dev 'https://github.com/my-org/*' --source SOURCE\n"
            .to_owned(),
    };
    format!(
        "\n# Next: a profile says what a server may use; then add the server, e.g.\n\
         #   credential-bridge-ctl profile add dev\n\
         #   credential-bridge-ctl profile key add dev --all\n{source}\
         #   credential-bridge-ctl server add buildserver --profile dev\n\
         # Servers without a [server.*] entry get the built-in profile.unregistered:\n\
         # no keys, no tokens, no gpg.\n"
    )
}

/// The configuration text for `found`.
fn render(path: &Path, found: &Found) -> anyhow::Result<String> {
    let header = format!(
        "# credential-bridge configuration, written by credential-bridge-ctl init.\n\
         # Change it with credential-bridge-ctl (agent, source, profile, server …) or by hand;\n\
         # credential-bridge-ctl config check validates it.\n\
         version = {}\n",
        credential_bridge_config::CONFIG_VERSION
    );
    let mut doc = ConfigDocument::replacing(path, None, &header).map_err(edit_error)?;
    write_found(&mut doc, found).map_err(edit_error)?;
    Ok(format!("{}{}", doc.to_text(), next_steps(found)))
}

/// The steps after `init`, as a tree: start the daemon if it does not run, find what was
/// not found, then a profile and a server.
fn next_steps_tree(found: &Found, daemon_running: bool) -> String {
    let mut steps: Vec<(&str, &str)> = Vec::new();
    if !daemon_running {
        steps.push(("start the daemon", "credential-bridge-ctl service install"));
    }
    if found.agents.is_empty() {
        steps.push(("find ssh agents", "credential-bridge-ctl agent detect"));
    }
    if found.github.is_empty() {
        steps.push(("find gh accounts", "credential-bridge-ctl source detect"));
    }
    steps.push(("add a profile", "credential-bridge-ctl profile add dev"));
    if !found.agents.is_empty() {
        steps.push(("give it keys", "credential-bridge-ctl profile key add dev --all"));
    }
    steps.push(("register a server", "credential-bridge-ctl server add HOST --profile dev"));
    let mut out = String::from("\n  Next steps\n");
    for (index, (what, command)) in steps.iter().enumerate() {
        let branch = if index + 1 == steps.len() { "└─" } else { "├─" };
        out.push_str(&format!("  {branch} {what:<20}{command}\n"));
    }
    out
}

/// `init`.
pub fn init(ctx: &Context, args: &InitArgs, report: &mut Report) -> anyhow::Result<()> {
    let ask = interactive(args.yes);
    init_with(ctx, args, &Machine, ask.then_some(&mut Terminal as &mut dyn Ask), report)
}

/// [`init`] with an explicit machine and, for interactive use, a way to ask.
///
/// The existing file (with `--force`) is read once: its daemon sockets are left out of
/// the proposal, the backup is made from that text, and the new text replaces it only
/// after it validated.
pub(crate) fn init_with(
    ctx: &Context,
    args: &InitArgs,
    env: &dyn Environment,
    mut ask: Option<&mut dyn Ask>,
    report: &mut Report,
) -> anyhow::Result<()> {
    let path = &ctx.config_path;
    let exists = std::fs::symlink_metadata(path).is_ok();
    if exists && !args.force {
        bail!(
            "{} exists; init does not overwrite it. Change it with credential-bridge-ctl agent|source|profile|server, \
             find new agents and gh accounts with agent detect and source detect, or start over with --force (the \
             old file is kept as a backup)",
            path.display()
        );
    }
    let original = match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).with_context(|| format!("cannot read {}", path.display())),
    };
    report.show("\n  Set up credential-bridge\n  ════════════════════════\n");
    let wanted = match ask.as_mut().map(|ask| &mut **ask as &mut dyn Ask) {
        Some(ask) => {
            report.show(INTRO);
            yes(ask, report, "  Detect? [Y/n] ").map_err(aborted)?
        }
        None => true,
    };
    let found = if wanted {
        let own = own_sockets(&ctx.paths, original.as_deref());
        let known = Known::default().with_sockets(&ctx.paths, &own, env.os());
        let found = detect(env, &ctx.paths, &own, &known, Areas::ALL);
        review(found, Areas::ALL, &known, ask.as_mut().map(|ask| &mut **ask as &mut dyn Ask), report)
            .map_err(aborted)?
    } else {
        Found::default()
    };

    report.show(&format!("\n  ────────────────────────\n  To write: {}\n\n", tilde(&ctx.paths, path)));
    for (area, what) in summary_lines(&found) {
        report.show(&format!("    {area:<10}{what}\n"));
    }
    report.show("\n");
    if let Some(ask) = ask
        && !yes(ask, report, "  Write? [Y/n] ").map_err(aborted)?
    {
        report.push(Line::ok("config", "nothing written"));
        return Ok(());
    }

    let text = render(path, &found)?;
    let doc = ConfigDocument::replacing(path, original, &text).map_err(edit_error)?;
    let change = Change {
        dry_run: args.dry_run,
        before_save: Some(Box::new(|doc: &ConfigDocument, report: &mut Report| {
            if let Some(original) = doc.original_text() {
                let backup = backup(path, original.as_bytes())?;
                report.push(Line::ok("backup", backup.display().to_string()));
            }
            Ok(())
        })),
        ..Change::default()
    };
    apply_doc(ctx, doc, change, report, |_| Ok("written".to_owned()))?;
    if !args.dry_run {
        let daemon = credential_bridge_config::daemon_settings(path, &ctx.paths);
        report.show(&next_steps_tree(&found, env.daemon_running(&daemon)));
    }
    Ok(())
}

/// The proxy's own agent sockets: the defaults, and those `original` (the existing
/// file) configures, if it loads.
fn own_sockets(paths: &Paths, original: Option<&str>) -> Vec<PathBuf> {
    let mut own = vec![paths.agent_socket.clone(), paths.forward_socket.clone()];
    if let Some(config) = original.and_then(|text| Config::parse(text, paths).ok()) {
        own.extend([config.daemon.socket, config.daemon.forward_socket]);
    }
    own
}

/// Writes `contents` (the configuration as it was read) to a new
/// `<path>.bak-<UTC time>` next to it, with `-<n>` added if that name exists; never
/// replaces a file.
fn backup(path: &Path, contents: &[u8]) -> anyhow::Result<PathBuf> {
    let stamp = timestamp(super::now_secs());
    for attempt in 0..1000 {
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".bak-{stamp}"));
        if attempt > 0 {
            name.push(format!("-{attempt}"));
        }
        let backup = PathBuf::from(name);
        match credential_bridge_config::file::write_private(&backup, contents) {
            Ok(()) => return Ok(backup),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(error).with_context(|| format!("cannot create the backup {}", backup.display()));
            }
        }
    }
    bail!("cannot create a backup of {}: too many backups from this second", path.display())
}

/// `20261122T093000Z` for seconds since the epoch.
fn timestamp(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rest = secs % 86_400;
    // Days to civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z", rest / 3600, rest % 3600 / 60, rest % 60)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use credential_bridge_config::SourceKind;

    use super::*;
    use crate::commands::detect::fake::{Answers, Fake, account, full};
    use crate::commands::load_config;
    use crate::commands::test_support::{context, write_config};

    fn backups(ctx: &Context) -> Vec<PathBuf> {
        let mut backups: Vec<PathBuf> = std::fs::read_dir(ctx.config_path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.to_string_lossy().contains(".bak-"))
            .collect();
        backups.sort();
        backups
    }

    fn args(yes: bool, force: bool, dry_run: bool) -> InitArgs {
        InitArgs { yes, force, dry_run }
    }

    #[test]
    fn non_interactive_init_writes_a_valid_configuration() {
        let (_dir, ctx) = context();
        let mut env = full(&ctx.paths);
        env.accounts =
            Some(vec![account("github.com", "XeS0r", true), account("ghe.example.com", "aw", true)]);
        let mut report = Report::default();
        init_with(&ctx, &args(true, false, false), &env, None, &mut report).unwrap();
        let text = std::fs::read_to_string(&ctx.config_path).unwrap();
        assert!(text.contains("version = 2\n\n[agent]\nadd_to = \"ssh-agent\"\n"), "{text}");
        assert!(
            text.contains(
                "[[agent.upstream]]\nname = \"gpg-agent\"\nsocket = \"gpgconf:agent-ssh-socket\"\n"
            ),
            "{text}"
        );
        assert!(text.contains("\n[gpg]\n"), "{text}");
        assert!(
            text.contains(
                "[source.\"github.com@XeS0r\"]\ntype = \"github\"\nauth = \"gh\"\nuser = \"XeS0r\"\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "[source.\"ghe.example.com@aw\"]\ntype = \"github\"\nauth = \"gh\"\nhost = \"ghe.example.com\"\n"
            ),
            "{text}"
        );
        assert!(text.contains("--source github.com@XeS0r\n"), "{text}");
        let config = load_config(&ctx).unwrap();
        assert_eq!(config.agent.unwrap().upstreams.len(), 3);
        assert!(matches!(
            &config.sources["github.com@XeS0r"].kind,
            SourceKind::GithubGh { user: Some(user), .. } if user == "XeS0r"
        ));
        let shown = &report.text;
        assert!(
            shown.starts_with("\n  Set up credential-bridge\n  ════════════════════════\n\n  ssh agents\n"),
            "{shown}"
        );
        assert!(!shown.contains("Detect?") && !shown.contains("[a]ccept"), "{shown}");
        assert!(
            shown.contains("    agents    ssh-agent, 1password, gpg-agent  (ssh-add → ssh-agent)\n    gpg       gpg-agent\n"),
            "{shown}"
        );
        assert!(shown.contains("✓ config               written in"), "{shown}");
        assert!(
            shown.ends_with(
                "\n  Next steps\n\
                 \x20 ├─ start the daemon    credential-bridge-ctl service install\n\
                 \x20 ├─ add a profile       credential-bridge-ctl profile add dev\n\
                 \x20 ├─ give it keys        credential-bridge-ctl profile key add dev --all\n\
                 \x20 └─ register a server   credential-bridge-ctl server add HOST --profile dev\n"
            ),
            "{shown}"
        );
        // A running daemon needs no start.
        env.running = true;
        let mut report = Report::default();
        init_with(&ctx, &args(true, true, false), &env, None, &mut report).unwrap();
        assert!(!report.text.contains("start the daemon"), "{}", report.text);
    }

    #[test]
    fn nothing_found_still_validates() {
        let (_dir, ctx) = context();
        let mut report = Report::default();
        init_with(&ctx, &args(true, false, false), &Fake::default(), None, &mut report).unwrap();
        assert!(report.text.contains("  └─ none found      (add one with"), "{}", report.text);
        assert!(
            report.text.contains("find ssh agents     credential-bridge-ctl agent detect"),
            "{}",
            report.text
        );
        assert!(
            report.text.contains("find gh accounts    credential-bridge-ctl source detect"),
            "{}",
            report.text
        );
        let text = std::fs::read_to_string(&ctx.config_path).unwrap();
        assert!(text.contains("version = 2\n") && text.contains("source detect"), "{text}");
        load_config(&ctx).unwrap();
    }

    #[test]
    fn existing_configuration_needs_force_and_is_backed_up() {
        let (_dir, ctx) = context();
        write_config(&ctx, "# precious\nversion = 2\n");
        let env = full(&ctx.paths);
        let error =
            init_with(&ctx, &args(true, false, false), &env, None, &mut Report::default()).unwrap_err();
        assert!(error.to_string().contains("--force") && error.to_string().contains("detect"), "{error}");
        assert_eq!(std::fs::read_to_string(&ctx.config_path).unwrap(), "# precious\nversion = 2\n");

        // A dry run with --force shows the replacement and makes no backup.
        let mut report = Report::default();
        init_with(&ctx, &args(true, true, true), &env, None, &mut report).unwrap();
        assert!(report.text.contains("-# precious\n"), "{}", report.text);
        let dir = ctx.config_path.parent().unwrap();
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), 1);

        init_with(&ctx, &args(true, true, false), &env, None, &mut Report::default()).unwrap();
        let first = backups(&ctx);
        assert_eq!(first.len(), 1);
        assert_eq!(std::fs::read_to_string(&first[0]).unwrap(), "# precious\nversion = 2\n");
        assert!(std::fs::read_to_string(&ctx.config_path).unwrap().contains("[agent]"));
        let written = std::fs::read_to_string(&ctx.config_path).unwrap();

        // Again within the same second: a second backup with its own name; none is
        // replaced.
        init_with(&ctx, &args(true, true, false), &Fake::default(), None, &mut Report::default()).unwrap();
        let both = backups(&ctx);
        assert_eq!(both.len(), 2, "{both:?}");
        assert_eq!(std::fs::read_to_string(&first[0]).unwrap(), "# precious\nversion = 2\n");
        let second = both.iter().find(|path| **path != first[0]).unwrap();
        assert_eq!(std::fs::read_to_string(second).unwrap(), written);
    }

    /// The new text is validated before anything is written: an invalid result makes
    /// no backup and leaves the file alone.
    #[test]
    fn invalid_results_make_no_backup() {
        let (_dir, ctx) = context();
        write_config(&ctx, "# precious\nversion = 2\n");
        // SSH_AUTH_SOCK is a socket whose path is too long for an upstream.
        let long = PathBuf::from(format!("/{}", "x".repeat(120)));
        let env = Fake {
            vars: [("SSH_AUTH_SOCK".to_owned(), long.display().to_string())].into(),
            sockets: vec![long],
            ..Fake::default()
        };
        let error =
            init_with(&ctx, &args(true, true, false), &env, None, &mut Report::default()).unwrap_err();
        assert!(format!("{error:#}").contains("bytes long"), "{error:#}");
        assert!(backups(&ctx).is_empty());
        assert_eq!(std::fs::read_to_string(&ctx.config_path).unwrap(), "# precious\nversion = 2\n");
    }

    /// No answer (end of input) aborts and writes nothing.
    #[test]
    fn end_of_input_aborts() {
        struct Eof;
        impl Ask for Eof {
            fn ask(&mut self, _: &str) -> std::io::Result<String> {
                Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "no answer"))
            }
        }
        let (_dir, ctx) = context();
        let error = init_with(
            &ctx,
            &args(false, false, false),
            &full(&ctx.paths),
            Some(&mut Eof),
            &mut Report::default(),
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "aborted (no answer); nothing was written");
        assert!(!ctx.config_path.exists());
    }

    /// With --force, the proxy's sockets of the existing file are not proposed as
    /// upstreams, even when SSH_AUTH_SOCK (or another place) points to them.
    #[test]
    fn force_skips_the_configured_proxy_sockets() {
        let (_dir, ctx) = context();
        let custom = ctx.paths.home.join("run/proxy.sock");
        let forward = ctx.paths.home.join("run/forward.sock");
        write_config(
            &ctx,
            &format!(
                "version = 2\n[daemon]\nsocket = \"{}\"\nforward_socket = \"{}\"\n",
                custom.display(),
                forward.display()
            ),
        );
        let mut env = full(&ctx.paths);
        env.vars.insert("SSH_AUTH_SOCK".into(), custom.display().to_string());
        env.sockets.push(custom.clone());
        init_with(&ctx, &args(true, true, false), &env, None, &mut Report::default()).unwrap();
        let text = std::fs::read_to_string(&ctx.config_path).unwrap();
        assert!(!text.contains("proxy.sock") && !text.contains("name = \"ssh-agent\""), "{text}");
        // The agent in SSH_AUTH_SOCK was the proxy: no proposal for ssh-add.
        assert!(!text.contains("add_to"), "{text}");

        // The detection itself, also through a link to the socket.
        let link = ctx.paths.home.join("link.sock");
        std::fs::create_dir_all(custom.parent().unwrap()).unwrap();
        std::fs::write(&custom, "").unwrap();
        std::os::unix::fs::symlink(&custom, &link).unwrap();
        let env = Fake {
            vars: [("SSH_AUTH_SOCK".to_owned(), link.display().to_string())].into(),
            sockets: vec![link],
            ..Fake::default()
        };
        let found = detect(&env, &ctx.paths, std::slice::from_ref(&custom), &Known::default(), Areas::ALL);
        assert!(found.agents.is_empty());
        let original = format!("version = 2\n[daemon]\nforward_socket = \"{}\"\n", forward.display());
        let own = own_sockets(&ctx.paths, Some(&original));
        assert!(own.contains(&forward) && own.contains(&ctx.paths.agent_socket), "{own:?}");
    }

    #[test]
    fn dry_run_writes_nothing() {
        let (_dir, ctx) = context();
        let mut report = Report::default();
        init_with(&ctx, &args(true, false, true), &full(&ctx.paths), None, &mut report).unwrap();
        assert!(report.text.contains("--- /dev/null\n"), "{}", report.text);
        assert!(!report.text.contains("Next steps"), "{}", report.text);
        assert!(!ctx.config_path.exists());
    }

    #[test]
    fn interactive_init() {
        let (_dir, ctx) = context();
        // Detect; ssh-agent: rename to main; 1password: skip; gpg-agent: accept;
        // ssh-add to (follows the rename to main): accept; gpg: skip; gh: skip; write.
        let mut answers = Answers::new(&["", "c", "main", "", "s", "", "", "s", "s", "y"]);
        let mut report = Report::default();
        init_with(&ctx, &args(false, false, false), &full(&ctx.paths), Some(&mut answers), &mut report)
            .unwrap();
        assert!(answers.0.is_empty(), "{:?}", answers.1);
        assert_eq!(answers.1[0], "  Detect? [Y/n] ");
        assert_eq!(answers.1[9], "  Write? [Y/n] ");
        assert!(report.text.contains("  Detect what runs on this machine?\n"), "{}", report.text);
        assert!(
            report
                .text
                .contains("    • GitHub        gh accounts you are logged in to (host and login only)\n")
        );
        let text = std::fs::read_to_string(&ctx.config_path).unwrap();
        assert!(text.contains("add_to = \"main\""), "{text}");
        assert!(text.contains("name = \"main\"\nsocket = \"~/agents/ssh.sock\""), "{text}");
        assert!(
            !text.contains("1password") && !text.contains("[source.") && !text.contains("[gpg]"),
            "{text}"
        );
        load_config(&ctx).unwrap();
    }

    /// No detection: nothing is asked but whether to write the bare file; no means
    /// nothing is written.
    #[test]
    fn interactive_init_without_detection() {
        let (_dir, ctx) = context();
        let mut answers = Answers::new(&["n", "n"]);
        let mut report = Report::default();
        init_with(&ctx, &args(false, false, false), &full(&ctx.paths), Some(&mut answers), &mut report)
            .unwrap();
        assert_eq!(answers.1, ["  Detect? [Y/n] ", "  Write? [Y/n] "]);
        assert!(!report.text.contains("\n  ssh agents\n"), "{}", report.text);
        assert!(report.text.contains("    agents    none\n"), "{}", report.text);
        assert!(report.text.contains("nothing written"), "{}", report.text);
        assert!(!ctx.config_path.exists());
    }

    /// The example rule in the closing hint uses the host of the first source.
    #[test]
    fn hint_uses_the_host_of_the_source() {
        let found = Found {
            github: vec![super::super::detect::GhSource {
                name: "ghe.example.com@aw".into(),
                host: "ghe.example.com".into(),
                user: Some("aw".into()),
            }],
            ..Found::default()
        };
        assert!(
            next_steps(&found).contains("'https://ghe.example.com/my-org/*' --source ghe.example.com@aw\n"),
            "{}",
            next_steps(&found)
        );
    }

    /// What ctl adds after init lands above the closing hint, which stays last.
    #[test]
    fn later_commands_keep_the_hint_last() {
        let (_dir, ctx) = context();
        init_with(&ctx, &args(true, false, false), &Fake::default(), None, &mut Report::default()).unwrap();
        let mut doc = ConfigDocument::open(&ctx.config_path).unwrap();
        doc.add_upstream("main", "~/agents/main.sock").unwrap();
        doc.add_profile("work").unwrap();
        doc.save(&ctx.paths).unwrap();
        let text = std::fs::read_to_string(&ctx.config_path).unwrap();
        let hint = text.find("# Next: a profile").unwrap();
        assert!(text.find("[profile.work]").unwrap() < hint, "{text}");
        assert!(text.find("[[agent.upstream]]").unwrap() < hint, "{text}");
        assert!(text.ends_with("# no keys, no tokens, no gpg.\n"), "{text}");
    }

    #[test]
    fn timestamps() {
        assert_eq!(timestamp(0), "19700101T000000Z");
        assert_eq!(timestamp(1_795_340_096), "20261122T093456Z");
    }
}
