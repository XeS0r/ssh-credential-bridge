//! `service install|uninstall|start|stop|status`: the daemon as a service.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use credential_bridge_config::paths::{APP_NAME, TargetOs};
use credential_bridge_platform::service::{
    ServiceManager, ServiceSpec, ServiceState, system_service_manager,
};
use credential_bridge_proto::ipc::WorkerKind;
use credential_bridge_proto::ipc::control::{DaemonStatus, Request, Response};

use super::change::tilde;
use super::server::{Node, draw};
use super::{CONTROL_TIMEOUT, Context, connect, daemon_config, load_config};
use crate::cli::UnitCommand;
use crate::report::Line;

/// File name of the daemon binary.
const DAEMON_BINARY: &str = "credential-bridged";

/// The service definition `service install` writes: the `credential-bridged` next to
/// this binary, logging to `<state>/daemon.log` on macOS.
pub fn service_spec(ctx: &Context) -> anyhow::Result<ServiceSpec> {
    let exe = std::env::current_exe().context("cannot find this program's path")?;
    let dir = exe.parent().context("this program has no directory")?;
    let program = dir.join(DAEMON_BINARY);
    if !program.is_file() {
        bail!("{DAEMON_BINARY} not found next to credential-bridge-ctl (looked for {})", program.display());
    }
    Ok(spec_for(ctx, program, TargetOs::current()))
}

/// The spec for a given daemon binary and system (pure).
fn spec_for(ctx: &Context, program: PathBuf, os: TargetOs) -> ServiceSpec {
    let mut args = vec!["run".to_owned()];
    if ctx.config_path != ctx.paths.config_file {
        args.splice(0..0, ["--config".to_owned(), ctx.config_path.display().to_string()]);
    }
    ServiceSpec {
        name: APP_NAME.to_owned(),
        description: "credential-bridge: ssh-agent proxy with git tokens and gpg".to_owned(),
        program,
        args,
        env: Vec::new(),
        log_file: matches!(os, TargetOs::MacOs).then(|| ctx.paths.state_dir.join("daemon.log")),
    }
}

fn manager(ctx: &Context) -> Box<dyn ServiceManager> {
    let xdg_config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|path| path.is_absolute());
    system_service_manager(&ctx.paths.home, xdg_config.as_deref())
}

/// `service install|…`: through `credential_bridge_platform::service::system_service_manager`.
pub fn service(ctx: &Context, command: &UnitCommand) -> anyhow::Result<()> {
    let manager = manager(ctx);
    let spec = match command {
        UnitCommand::Install => service_spec(ctx)?,
        // Removing, starting and stopping must work even if the binary moved.
        _ => service_spec(ctx)
            .unwrap_or_else(|_| spec_for(ctx, PathBuf::from(DAEMON_BINARY), TargetOs::current())),
    };
    let unit = manager.unit_path(&spec);
    match command {
        UnitCommand::Install => {
            manager.install(&spec)?;
            println!("installed {} ({}) and started it", unit.display(), manager.name());
            if let Some(line) = leftover_v01_line(ctx) {
                eprintln!(
                    "warning: {}\n  {}",
                    line.detail,
                    line.hint.unwrap_or_default().replace('\n', "\n  ")
                );
            }
        }
        UnitCommand::Uninstall => {
            manager.uninstall(&spec)?;
            println!("stopped and removed {}", unit.display());
        }
        UnitCommand::Start => {
            manager.start(&spec)?;
            println!("started");
        }
        UnitCommand::Stop => {
            manager.stop(&spec)?;
            println!("stopped");
        }
        UnitCommand::Status => {
            if service_status(ctx)? != std::process::ExitCode::SUCCESS {
                bail!("the daemon does not answer");
            }
        }
        UnitCommand::Logs(args) => {
            let Some(argv) = manager.logs_command(&spec, args.lines, args.follow) else {
                bail!("the {} service has no log to show", manager.name());
            };
            // launchd: the file appears when the service first runs (tail -F waits for it).
            if let Some(log) = &spec.log_file
                && !args.follow
                && !log.exists()
            {
                bail!("no log yet: {} does not exist; the service writes it when it runs", log.display());
            }
            let (program, rest) = argv.split_first().expect("a command line");
            let status = std::process::Command::new(program)
                .args(rest)
                .status()
                .with_context(|| format!("cannot run {program}"))?;
            if !status.success() {
                bail!("{} failed ({status})", argv.join(" "));
            }
        }
    }
    Ok(())
}

/// How long [`restart`] waits for the restarted daemon to answer.
const RESTART_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Restarts the daemon service (stop, then start) and waits until the daemon answers on
/// its control socket, so it reads `[daemon]` and `[vault]` again (`vault setup`). A
/// daemon that does not run as this service is not touched.
pub(crate) fn restart(ctx: &Context) -> anyhow::Result<()> {
    let manager = manager(ctx);
    let spec = service_spec(ctx)
        .unwrap_or_else(|_| spec_for(ctx, PathBuf::from(DAEMON_BINARY), TargetOs::current()));
    if !matches!(manager.status(&spec)?, ServiceState::Running { .. }) {
        bail!(
            "the daemon does not run as the {} service; restart it yourself (credential-bridge-ctl service install \
             sets up the service)",
            manager.name()
        );
    }
    manager.stop(&spec)?;
    manager.start(&spec)?;
    let config = load_config(ctx).ok();
    let daemon = daemon_config(ctx, config.as_ref());
    let deadline = std::time::Instant::now() + RESTART_WAIT;
    loop {
        if let Ok(mut client) = connect(&daemon, CONTROL_TIMEOUT)
            && matches!(client.request(&Request::Ping), Ok(Response::Pong { .. }))
        {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            bail!("the daemon did not answer within {}s after the restart", RESTART_WAIT.as_secs());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// The service definitions credential-bridge 0.1 wrote that are still there: its
/// systemd unit (under the user manager's `XDG_CONFIG_HOME`, `~/.config` by default)
/// and its launchd plist. Its daemon may still run next to this one.
fn leftover_v01(ctx: &Context) -> Vec<PathBuf> {
    let home = &ctx.paths.home;
    let config_home = ctx.paths.config_file.parent().and_then(Path::parent).unwrap_or(home);
    let mut found: Vec<PathBuf> = Vec::new();
    for path in [
        config_home.join("systemd/user/credential-bridged.service"),
        home.join(".config/systemd/user/credential-bridged.service"),
        home.join("Library/LaunchAgents/local.credential-bridge.daemon.plist"),
    ] {
        if path.exists() && !found.contains(&path) {
            found.push(path);
        }
    }
    found
}

/// A warning about [`leftover_v01`] with the removal steps of CHANGELOG.md (0.2.0), if
/// there is any (`check`, `service install`).
pub(crate) fn leftover_v01_line(ctx: &Context) -> Option<Line> {
    let found = leftover_v01(ctx);
    if found.is_empty() {
        return None;
    }
    let list: Vec<String> = found.iter().map(|path| path.display().to_string()).collect();
    Some(
        Line::warn(
            "0.1 service",
            format!("credential-bridge 0.1's service is still installed: {}", list.join(", ")),
        )
        .with_hint(
            "stop it and delete the file (CHANGELOG.md, 0.2.0): \
             systemctl --user disable --now credential-bridged.service (Linux) or \
             launchctl bootout gui/$(id -u)/local.credential-bridge.daemon (macOS)",
        ),
    )
}

/// `service status`: the service and, while the daemon answers, what it runs, as a tree.
/// Exit code 0 only if the daemon answers.
pub fn service_status(ctx: &Context) -> anyhow::Result<std::process::ExitCode> {
    let manager = manager(ctx);
    let spec = service_spec(ctx)
        .unwrap_or_else(|_| spec_for(ctx, PathBuf::from(DAEMON_BINARY), TargetOs::current()));
    // A manager that cannot be asked (no user bus) still lets the daemon be asked.
    let state = manager.status(&spec).map_err(|error| error.to_string());
    let config = load_config(ctx).ok();
    let daemon = daemon_config(ctx, config.as_ref());
    let answer = connect(&daemon, CONTROL_TIMEOUT)
        .and_then(|mut client| client.request(&Request::Status))
        .map_err(|error| error.to_string())
        .and_then(|response| match response {
            Response::Status(status) => Ok(status),
            _ => Err("unexpected answer".to_owned()),
        });
    // The vaults the configuration uses, as vault list shows them.
    let vaults: Vec<(String, String)> = match (&config, &answer) {
        (Some(config), Ok(status)) => {
            let live = super::vault::Live::Running(status.vaults.clone());
            super::vault::vaults_in(config)
                .into_iter()
                .map(|used| {
                    let state = super::vault::state(config, used.vault, &live);
                    let text = match &state.next {
                        Some(next) => format!("{} → credential-bridge-ctl {next}", state.text),
                        None => state.text.clone(),
                    };
                    (format!("{} {}", state.status.symbol(), used.vault), text)
                })
                .collect()
        }
        _ => Vec::new(),
    };
    let shown = |path: &str| super::printable(&tilde(&ctx.paths, Path::new(path)));
    let view = StatusView {
        state: state.as_ref().map_err(String::as_str),
        manager: manager.name(),
        unit: &shown(&manager.unit_path(&spec).to_string_lossy()),
        daemon: answer.as_ref().map_err(String::as_str),
        vaults: &vaults,
        shown: &shown,
    };
    let (text, running) = status_text(&view);
    print!("{text}");
    Ok(if running { std::process::ExitCode::SUCCESS } else { std::process::ExitCode::FAILURE })
}

/// What `service status` shows.
struct StatusView<'a> {
    /// The service as the manager sees it, or why the manager could not be asked.
    state: Result<&'a ServiceState, &'a str>,
    /// `systemd` or `launchd`.
    manager: &'a str,
    /// The unit file or plist, `~/…`.
    unit: &'a str,
    /// The daemon's answer to Status, or why there is none.
    daemon: Result<&'a DaemonStatus, &'a str>,
    /// The vaults the configuration uses: `✓ name` and their state, as `vault list`.
    vaults: &'a [(String, String)],
    /// A path as shown (`~/…`, control characters escaped).
    shown: &'a dyn Fn(&str) -> String,
}

/// The tree of `service status` and whether the daemon answers.
fn status_text(view: &StatusView<'_>) -> (String, bool) {
    let printable = super::printable;
    let running_as_service = matches!(view.state, Ok(ServiceState::Running { .. }));
    let (head, next) = match (view.state, &view.daemon) {
        (state, Ok(status)) => {
            let how = match state {
                Ok(ServiceState::Running { .. }) => view.manager.to_owned(),
                Ok(_) => "not as a service".to_owned(),
                Err(_) => format!("{} unknown", view.manager),
            };
            // A daemon started by hand has no service log.
            let next = matches!(
                state,
                Ok(ServiceState::NotInstalled | ServiceState::Stopped | ServiceState::Failed(_))
            )
            .then_some("service install");
            (format!("● running  ({how}, pid {}, version {})", status.pid, printable(&status.version)), next)
        }
        (Ok(ServiceState::Running { pid }), Err(_)) => {
            let pid = pid.map(|pid| format!(", pid {pid}")).unwrap_or_default();
            (format!("● running  ({}{pid})", view.manager), Some("service logs -n 50"))
        }
        (Ok(ServiceState::Stopped), Err(_)) => {
            (format!("○ stopped  ({})", view.manager), Some("service start"))
        }
        (Ok(ServiceState::Failed(reason)), Err(_)) => {
            (format!("✗ failed  ({}): {}", view.manager, printable(reason)), Some("service logs -n 50"))
        }
        (Ok(ServiceState::NotInstalled), Err(_)) => ("○ not installed".to_owned(), Some("service install")),
        (Err(_), Err(_)) => (format!("✗ unknown  ({})", view.manager), Some("service logs -n 50")),
    };
    let mut nodes = Vec::new();
    match view.state {
        Ok(ServiceState::NotInstalled) => {}
        Ok(_) => nodes.push(Node::new(format!("{:<13}{}", "unit", view.unit))),
        Err(why) => nodes.push(Node::new(format!(
            "⚠ service    {} could not be asked: {}",
            view.manager,
            printable(why)
        ))),
    }
    match &view.daemon {
        Ok(status) => nodes.extend(daemon_nodes(status, view)),
        Err(why) if running_as_service || view.state.is_err() => {
            nodes.push(Node::new(format!("✗ daemon     does not answer: {}", printable(why))));
        }
        Err(_) => {}
    }
    let mut out = format!("credential-bridge  {head}\n");
    draw(&nodes, "", &mut out);
    let next = next.unwrap_or("service logs -f");
    out.push_str(&format!("\n→ credential-bridge-ctl {next}\n"));
    (out, view.daemon.is_ok())
}

/// The parts of a running daemon: its configuration, the proxy, agents, workers, vaults
/// and paths.
fn daemon_nodes(status: &DaemonStatus, view: &StatusView<'_>) -> Vec<Node> {
    let printable = super::printable;
    let shown = view.shown;
    let column = |items: &[(String, String)]| -> Vec<Node> {
        let width = items.iter().map(|(name, _)| name.chars().count()).max().unwrap_or(0) + 2;
        items
            .iter()
            .map(|(name, value)| Node::new(format!("{name:<width$}{value}").trim_end().to_owned()))
            .collect()
    };
    let mut nodes = vec![
        Node::new(format!("{:<13}{}", "config", shown(&status.config))),
        Node::new(format!(
            "{:<13}{}",
            "proxy",
            if status.locked { "locked (ssh-add -X unlocks it)" } else { "unlocked" }
        )),
    ];
    let agents: Vec<(String, String)> = status
        .upstreams
        .iter()
        .map(|upstream| match (upstream.reachable, upstream.keys) {
            (true, keys) => {
                let keys =
                    keys.map_or_else(String::new, |n| format!("{n} key{}", if n == 1 { "" } else { "s" }));
                (format!("✓ {}", printable(&upstream.name)), keys)
            }
            (false, _) => (
                format!("✗ {}", printable(&upstream.name)),
                printable(upstream.error.as_deref().unwrap_or("not reachable")),
            ),
        })
        .collect();
    nodes.push(if agents.is_empty() {
        Node::with("agents", vec![Node::new("none (credential-bridge-ctl agent detect)")])
    } else {
        Node::with("agents", column(&agents))
    });
    // Workers start when needed and end when idle: no pid is their normal rest; only a
    // sandbox that could not be applied is a warning. Restarts are counted for the
    // daemon's life and shown as they are.
    let workers: Vec<(String, String)> = status
        .workers
        .iter()
        .map(|worker| {
            let kind = match worker.kind {
                WorkerKind::Git => "git",
                WorkerKind::Vault => "vault",
                WorkerKind::Gpg => "gpg",
            };
            let mut parts = vec![
                worker.pid.map_or_else(|| "idle (starts when needed)".to_owned(), |pid| format!("pid {pid}")),
            ];
            if worker.restarts > 0 {
                parts.push(format!(
                    "{} restart{}",
                    worker.restarts,
                    if worker.restarts == 1 { "" } else { "s" }
                ));
            }
            if !worker.degraded.is_empty() {
                let degraded: Vec<String> = worker.degraded.iter().map(|layer| printable(layer)).collect();
                parts.push(format!("sandbox degraded: {}", degraded.join(", ")));
            }
            let mark = if !worker.degraded.is_empty() {
                "⚠"
            } else if worker.pid.is_some() {
                "✓"
            } else {
                "○"
            };
            (format!("{mark} {kind}"), parts.join(", "))
        })
        .collect();
    if !workers.is_empty() {
        nodes.push(Node::with("workers", column(&workers)));
    }
    if !view.vaults.is_empty() {
        nodes.push(Node::with("vaults", column(view.vaults)));
    }
    let paths = &status.paths;
    let path_items: Vec<(String, String)> = [
        ("agent.sock", &paths.socket),
        ("agent-forward.sock", &paths.forward_socket),
        ("control.sock", &paths.control_socket),
        ("audit log", &paths.audit_log),
    ]
    .into_iter()
    .map(|(name, path)| (name.to_owned(), shown(path)))
    .collect();
    nodes.push(Node::with("paths", column(&path_items)));
    nodes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::test_support::context;

    #[test]
    fn spec_passes_a_non_default_config() {
        let (_dir, mut ctx) = context();
        let spec = spec_for(&ctx, PathBuf::from("/opt/bin/credential-bridged"), TargetOs::Linux);
        assert_eq!(spec.name, "credential-bridge");
        assert_eq!(spec.args, vec!["run"]);
        assert_eq!(spec.log_file, None);

        ctx.config_path = PathBuf::from("/etc/cb.toml");
        let spec = spec_for(&ctx, PathBuf::from("/opt/bin/credential-bridged"), TargetOs::MacOs);
        assert_eq!(spec.args, vec!["--config", "/etc/cb.toml", "run"]);
        assert_eq!(spec.log_file, Some(ctx.paths.state_dir.join("daemon.log")));
    }

    /// A unit or plist that 0.1 left behind is named with the removal steps.
    #[test]
    fn warns_about_a_leftover_v01_service() {
        let (_dir, ctx) = context();
        assert!(leftover_v01_line(&ctx).is_none());
        let unit = ctx.paths.home.join(".config/systemd/user/credential-bridged.service");
        let plist = ctx.paths.home.join("Library/LaunchAgents/local.credential-bridge.daemon.plist");
        for path in [&unit, &plist] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "").unwrap();
        }
        let line = leftover_v01_line(&ctx).unwrap();
        assert_eq!(line.status, crate::report::Status::Warn);
        assert_eq!(
            line.detail,
            format!(
                "credential-bridge 0.1's service is still installed: {}, {}",
                unit.display(),
                plist.display()
            )
        );
        let hint = line.hint.unwrap();
        assert!(hint.contains("systemctl --user disable --now credential-bridged.service"), "{hint}");
        assert!(hint.contains("CHANGELOG.md, 0.2.0"), "{hint}");
    }

    const VAULTS: &[(String, String)] = &[];

    fn view<'a>(state: &'a ServiceState, daemon: Result<&'a DaemonStatus, &'a str>) -> StatusView<'a> {
        StatusView {
            state: Ok(state),
            manager: "systemd",
            unit: "~/.config/systemd/user/credential-bridge.service",
            daemon,
            vaults: VAULTS,
            shown: &|path: &str| crate::commands::printable(&path.replacen("/home/me", "~", 1)),
        }
    }

    /// A running daemon: everything it reports, as a tree.
    #[test]
    fn status_of_a_running_daemon() {
        use credential_bridge_proto::ipc::control::{DaemonPaths, UpstreamStatus, WorkerStatus};
        use credential_bridge_proto::ipc::vault::VaultStatus;
        let state = |dir: &str| format!("/home/me/.local/state/credential-bridge/{dir}");
        let status = DaemonStatus {
            version: "0.3.0".into(),
            pid: 4711,
            config: "/home/me/.config/credential-bridge/config.toml".into(),
            paths: DaemonPaths {
                socket: state("agent.sock"),
                forward_socket: state("agent-forward.sock"),
                control_socket: state("control.sock"),
                audit_log: state("audit.log"),
                ..DaemonPaths::default()
            },
            locked: false,
            upstreams: vec![
                UpstreamStatus {
                    name: "ssh-agent".into(),
                    socket: "/a".into(),
                    reachable: true,
                    keys: Some(3),
                    error: None,
                },
                UpstreamStatus {
                    name: "gpg-agent".into(),
                    socket: "/b".into(),
                    reachable: true,
                    keys: Some(1),
                    error: None,
                },
                UpstreamStatus {
                    name: "1password".into(),
                    socket: "/c".into(),
                    reachable: false,
                    keys: None,
                    error: Some("timeout".into()),
                },
            ],
            workers: vec![
                WorkerStatus { kind: WorkerKind::Git, pid: Some(4712), restarts: 0, degraded: vec![] },
                WorkerStatus { kind: WorkerKind::Vault, pid: None, restarts: 1, degraded: vec![] },
                WorkerStatus {
                    kind: WorkerKind::Gpg,
                    pid: Some(4714),
                    restarts: 2,
                    degraded: vec!["landlock".into()],
                },
            ],
            vaults: vec![VaultStatus {
                vault: "keepassxc".into(),
                available: true,
                unlocked_until: None,
                note: None,
            }],
        };
        let running = ServiceState::Running { pid: Some(4711) };
        let vaults = [
            ("⚠ bitwarden".to_owned(), "locked → credential-bridge-ctl vault unlock bitwarden".to_owned()),
            ("✓ 1password".to_owned(), "app approval".to_owned()),
        ];
        let (text, ok) = status_text(&StatusView { vaults: &vaults, ..view(&running, Ok(&status)) });
        assert!(ok);
        assert_eq!(
            text,
            "credential-bridge  ● running  (systemd, pid 4711, version 0.3.0)\n\
             ├─ unit         ~/.config/systemd/user/credential-bridge.service\n\
             ├─ config       ~/.config/credential-bridge/config.toml\n\
             ├─ proxy        unlocked\n\
             ├─ agents\n\
             │  ├─ ✓ ssh-agent  3 keys\n\
             │  ├─ ✓ gpg-agent  1 key\n\
             │  └─ ✗ 1password  timeout\n\
             ├─ workers\n\
             │  ├─ ✓ git    pid 4712\n\
             │  ├─ ○ vault  idle (starts when needed), 1 restart\n\
             │  └─ ⚠ gpg    pid 4714, 2 restarts, sandbox degraded: landlock\n\
             ├─ vaults\n\
             │  ├─ ⚠ bitwarden  locked → credential-bridge-ctl vault unlock bitwarden\n\
             │  └─ ✓ 1password  app approval\n\
             └─ paths\n\
             \x20  ├─ agent.sock          ~/.local/state/credential-bridge/agent.sock\n\
             \x20  ├─ agent-forward.sock  ~/.local/state/credential-bridge/agent-forward.sock\n\
             \x20  ├─ control.sock        ~/.local/state/credential-bridge/control.sock\n\
             \x20  └─ audit log           ~/.local/state/credential-bridge/audit.log\n\
             \n→ credential-bridge-ctl service logs -f\n"
        );
        // A daemon started by hand answers too; it has no service log.
        let (text, ok) = status_text(&view(&ServiceState::NotInstalled, Ok(&status)));
        assert!(
            ok && text.starts_with("credential-bridge  ● running  (not as a service, pid 4711"),
            "{text}"
        );
        assert!(text.ends_with("→ credential-bridge-ctl service install\n"), "{text}");
        // The manager cannot be asked: said so, and the daemon is still shown.
        let (text, ok) =
            status_text(&StatusView { state: Err("no user bus"), ..view(&running, Ok(&status)) });
        assert!(ok && text.starts_with("credential-bridge  ● running  (systemd unknown, pid 4711"), "{text}");
        assert!(text.contains("├─ ⚠ service    systemd could not be asked: no user bus\n"), "{text}");
        let (text, ok) =
            status_text(&StatusView { state: Err("no user bus"), ..view(&running, Err("refused")) });
        assert!(
            !ok && text.contains("✗ unknown  (systemd)") && text.contains("does not answer: refused"),
            "{text}"
        );
        // Control characters from the daemon are shown escaped.
        let odd = DaemonStatus { config: "/home/me/a\u{1b}[2Jb".into(), ..status.clone() };
        let (text, _) = status_text(&view(&running, Ok(&odd)));
        assert!(!text.contains('\u{1b}'), "{text}");
    }

    /// Without an answering daemon: short, with the next step, exit code 1.
    #[test]
    fn status_without_a_daemon() {
        let cases = [
            (
                ServiceState::Stopped,
                "credential-bridge  ○ stopped  (systemd)\n└─ unit         ~/.config/systemd/user/credential-bridge.service\n\n→ credential-bridge-ctl service start\n",
            ),
            (
                ServiceState::Failed("exit-code".into()),
                "credential-bridge  ✗ failed  (systemd): exit-code\n└─ unit         ~/.config/systemd/user/credential-bridge.service\n\n→ credential-bridge-ctl service logs -n 50\n",
            ),
            (
                ServiceState::NotInstalled,
                "credential-bridge  ○ not installed\n\n→ credential-bridge-ctl service install\n",
            ),
            (
                ServiceState::Running { pid: Some(7) },
                "credential-bridge  ● running  (systemd, pid 7)\n├─ unit         ~/.config/systemd/user/credential-bridge.service\n\
                 └─ ✗ daemon     does not answer: refused\n\n→ credential-bridge-ctl service logs -n 50\n",
            ),
        ];
        for (state, expected) in cases {
            let (text, ok) = status_text(&view(&state, Err("refused")));
            assert!(!ok);
            assert_eq!(text, expected);
        }
    }
}
