//! What runs on this machine: ssh agents, the gpg-agent and the gh accounts, for `init`,
//! `agent detect` and `source detect`.
//!
//! Agents come from `SSH_AUTH_SOCK`, the 1Password agent and gpg-agent's ssh socket
//! (never the proxy's own sockets), `[gpg]` from gpg-agent's extra socket, gh sources
//! from `gh auth status --json hosts` (logins only, never a token). What the
//! configuration has already is left out. Each find is shown in a tree per area; on a
//! terminal, ctl asks for each whether to accept, change or skip it.

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};

use credential_bridge_config::edit::{ConfigDocument, EditError, NewSource};
use credential_bridge_config::paths::{Paths, TargetOs};
use credential_bridge_config::{Config, DaemonConfig, SocketSpec, SourceKind};

use super::change::{apply, tilde};
use super::gh_accounts::GhAccount;
use super::{Context, ask_terminal, in_path, load_config};
use crate::cli::DetectArgs;
use crate::report::{Line, Report};

/// The 1Password agent socket on Linux, below the home directory.
pub(crate) const ONEPASSWORD_LINUX: &str = ".1password/agent.sock";

/// The 1Password agent socket on macOS, below the home directory.
pub(crate) const ONEPASSWORD_MACOS: &str = "Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock";

/// The host gh sources default to.
const GITHUB: &str = "github.com";

/// Width of the name column in the trees.
const NAME_WIDTH: usize = 14;

/// What detection looks at, so tests can replace the machine.
pub(crate) trait Environment {
    /// An environment variable (`SSH_AUTH_SOCK`).
    fn var(&self, name: &str) -> Option<String>;
    /// Whether `path` is a unix socket.
    fn is_socket(&self, path: &Path) -> bool;
    /// `gpgconf --list-dirs <name>`, if gpgconf exists and answers.
    fn gpgconf(&self, name: &str) -> Option<PathBuf>;
    /// Whether `gh auth status` succeeds for github.com (gh exists and is logged in).
    fn gh_logged_in(&self) -> bool;
    /// The gh accounts of every host, as `(host, account)`; `None` if gh cannot list
    /// them (missing, not logged in, or older than `--json hosts`).
    fn gh_accounts(&self) -> Option<Vec<(String, GhAccount)>>;
    /// The system whose paths apply.
    fn os(&self) -> TargetOs;
    /// Whether a daemon answers on the control socket of `daemon`.
    fn daemon_running(&self, daemon: &DaemonConfig) -> bool;
}

/// This machine.
pub(crate) struct Machine;

impl Environment for Machine {
    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|value| !value.is_empty())
    }

    fn is_socket(&self, path: &Path) -> bool {
        use std::os::unix::fs::FileTypeExt as _;
        std::fs::metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
    }

    fn gpgconf(&self, name: &str) -> Option<PathBuf> {
        if !in_path("gpgconf") {
            return None;
        }
        super::check::gpgconf_dir(name)
    }

    fn gh_logged_in(&self) -> bool {
        in_path("gh")
            && std::process::Command::new("gh")
                .args(["auth", "status", "--hostname", GITHUB])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
    }

    fn gh_accounts(&self) -> Option<Vec<(String, GhAccount)>> {
        super::gh_accounts::all_gh_accounts()
    }

    fn os(&self) -> TargetOs {
        TargetOs::current()
    }

    fn daemon_running(&self, daemon: &DaemonConfig) -> bool {
        super::daemon_paths(daemon).is_ok()
    }
}

/// How detection asks; replaced in tests.
pub(crate) trait Ask {
    /// Shows `question` and returns the trimmed answer.
    fn ask(&mut self, question: &str) -> std::io::Result<String>;
}

/// Asks on stdin/stdout.
pub(crate) struct Terminal;

impl Ask for Terminal {
    fn ask(&mut self, question: &str) -> std::io::Result<String> {
        ask_terminal(question)
    }
}

/// Whether ctl may ask: no `--yes`, and stdin and stdout are a terminal.
pub(crate) fn interactive(yes: bool) -> bool {
    !yes && std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// `error` as the message for an answer that never came (end of input), else as it is.
pub(crate) fn aborted(error: anyhow::Error) -> anyhow::Error {
    let eof = error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|error| error.kind() == std::io::ErrorKind::UnexpectedEof);
    if eof { anyhow::anyhow!("aborted (no answer); nothing was written") } else { error }
}

/// Which areas to look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Areas {
    /// ssh agents and `agent.add_to`.
    pub agents: bool,
    /// `[gpg]`.
    pub gpg: bool,
    /// gh sources.
    pub github: bool,
}

impl Areas {
    /// Everything (`init`).
    pub const ALL: Areas = Areas { agents: true, gpg: true, github: true };
    /// `agent detect`.
    pub const AGENTS: Areas = Areas { agents: true, gpg: false, github: false };
    /// `source detect`.
    pub const SOURCES: Areas = Areas { agents: false, gpg: false, github: true };
}

/// One agent found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FoundAgent {
    /// The upstream name.
    pub name: String,
    /// The socket as written: `~/…`, an absolute path or `gpgconf:…`.
    pub socket: String,
    /// The socket path, for de-duplication.
    pub path: PathBuf,
    /// Where it was found.
    pub why: String,
    /// Something to look at, e.g. a socket that changes with every agent start.
    pub warning: Option<String>,
}

/// gpg-agent's extra socket, for `[gpg]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FoundGpg {
    /// The socket as found, `~/…` below the home directory.
    pub shown: String,
    /// `socket` if changed; `None` keeps the default `gpgconf:agent-extra-socket`.
    pub socket: Option<String>,
}

/// One gh source found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GhSource {
    /// `[source.<name>]`, see [`source_name`].
    pub name: String,
    /// The GitHub host.
    pub host: String,
    /// The account; `None` if gh is logged in but cannot list its accounts.
    pub user: Option<String>,
}

/// What was found and is not configured yet.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Found {
    /// Upstream agents, in the order they will be written.
    pub agents: Vec<FoundAgent>,
    /// `agent.add_to` as accepted in [`review`]; only asked about while none is set.
    pub add_to: Option<String>,
    /// The configured agent `SSH_AUTH_SOCK` points at, the proposal for `add_to` when it
    /// is not found anew.
    pub auth_sock_configured: Option<String>,
    /// `[gpg]`; only proposed while there is none.
    pub gpg: Option<FoundGpg>,
    /// gh sources, one per account.
    pub github: Vec<GhSource>,
}

impl Found {
    /// Whether nothing is in it.
    pub fn is_empty(&self) -> bool {
        self.agents.is_empty() && self.add_to.is_none() && self.gpg.is_none() && self.github.is_empty()
    }
}

/// What the configuration has already, so detection leaves it out.
#[derive(Debug, Clone, Default)]
pub(crate) struct Known {
    /// Upstream names.
    agent_names: Vec<String>,
    /// Upstream names and socket paths (`gpgconf:` resolved).
    agent_paths: Vec<(String, PathBuf)>,
    /// Whether `agent.add_to` is set.
    add_to: bool,
    /// Whether `[gpg]` exists.
    gpg: bool,
    /// gh sources as `(host, user)`.
    gh: Vec<(String, Option<String>)>,
    /// Every source name.
    source_names: Vec<String>,
    /// What a socket typed in must not be, see [`Known::with_sockets`].
    sockets: Option<SocketRules>,
}

/// What a socket typed in is checked against, as the configuration check does.
#[derive(Debug, Clone)]
struct SocketRules {
    /// For `~/`.
    home: PathBuf,
    /// The proxy's own sockets.
    own: Vec<PathBuf>,
    /// Whose path length limit applies.
    os: TargetOs,
}

impl Known {
    /// What `config` has.
    pub fn of(config: &Config, env: &dyn Environment) -> Known {
        let mut known = Known { gpg: config.gpg.is_some(), ..Known::default() };
        if let Some(agent) = &config.agent {
            known.add_to = agent.add_to.is_some();
            for upstream in &agent.upstreams {
                known.agent_names.push(upstream.name.clone());
                let path = match &upstream.socket {
                    SocketSpec::Path(path) => Some(path.clone()),
                    SocketSpec::Gpgconf(name) => env.gpgconf(name),
                };
                known.agent_paths.extend(path.map(|path| (upstream.name.clone(), path)));
            }
        }
        for (name, source) in &config.sources {
            known.source_names.push(name.clone());
            if let SourceKind::GithubGh { host, user } = &source.kind {
                known.gh.push((host.to_ascii_lowercase(), user.clone()));
            }
        }
        known
    }

    /// Checks sockets typed in against `own` (the proxy's sockets), the path length
    /// limit of `os` and `~/` below `paths.home`.
    pub fn with_sockets(mut self, paths: &Paths, own: &[PathBuf], os: TargetOs) -> Known {
        self.sockets = Some(SocketRules { home: paths.home.clone(), own: own.to_vec(), os });
        self
    }

    /// Whether two sockets as written in the file are the same: `gpgconf:` names by
    /// name, paths after `~/` is expanded and links are followed.
    fn same_socket(&self, a: &str, b: &str) -> bool {
        if a.starts_with("gpgconf:") || b.starts_with("gpgconf:") {
            return a == b;
        }
        let expand = |text: &str| match (text.strip_prefix("~/"), &self.sockets) {
            (Some(rest), Some(rules)) => rules.home.join(rest),
            _ => PathBuf::from(text),
        };
        same(&expand(a), &expand(b))
    }

    /// A socket as written in the file, checked as the configuration check does, or why
    /// it cannot be used.
    fn socket(&self, text: &str) -> Result<String, String> {
        let socket = super::change::socket_value(text).map_err(|error| error.to_string())?;
        if let Some(name) = socket.strip_prefix("gpgconf:") {
            if !credential_bridge_config::valid_gpgconf_socket(name) {
                return Err(format!("{socket} is not a gpgconf socket name, e.g. gpgconf:agent-ssh-socket"));
            }
            return Ok(socket);
        }
        let Some(rules) = &self.sockets else { return Ok(socket) };
        let path = match socket.strip_prefix("~/") {
            Some(rest) => rules.home.join(rest),
            None => PathBuf::from(&socket),
        };
        credential_bridge_config::paths::check_socket_path(&path, rules.os)
            .map_err(|error| error.to_string())?;
        if rules.own.iter().any(|own| same(own, &path)) {
            return Err(format!("{socket} is the proxy's own socket; give another agent's"));
        }
        Ok(socket)
    }

    /// Whether a gh source for `user` on `host` exists.
    fn has_gh(&self, host: &str, user: Option<&str>) -> bool {
        self.gh.iter().any(|(known_host, known_user)| {
            known_host.eq_ignore_ascii_case(host)
                && match (known_user, user) {
                    (Some(known), Some(user)) => known.eq_ignore_ascii_case(user),
                    (None, None) => true,
                    _ => false,
                }
        })
    }
}

/// The name of a gh source: `host@login`, the host in lower case and the login as gh
/// has it (`github.com@XeS0r`); without a login only the host. Anything a source name
/// cannot hold (a port's `:`) becomes `-`.
pub(crate) fn source_name(host: &str, login: Option<&str>) -> String {
    let clean = |text: &str| -> String {
        text.chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '-' })
            .collect()
    };
    let host = clean(&host.to_ascii_lowercase());
    let login = login.map(clean);
    match login {
        Some(login) => format!("{host}@{login}"),
        None => host,
    }
}

/// `name`, or `name-2`, `name-3`, … if it is taken.
fn unique(name: String, taken: &[String]) -> String {
    if !taken.contains(&name) {
        return name;
    }
    (2..).map(|n| format!("{name}-{n}")).find(|candidate| !taken.contains(candidate)).expect("a free name")
}

/// Whether two socket paths are the same file.
fn same(a: &Path, b: &Path) -> bool {
    a == b || matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(x), Ok(y)) if x == y)
}

/// `/tmp/ssh-XXXXXX/agent.<pid>`: the socket of one `ssh-agent` run without `-a`, or a
/// forwarded agent of an ssh session.
fn temporary(path: &Path) -> bool {
    let file = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let dir = path.parent().and_then(Path::file_name).map(|name| name.to_string_lossy().into_owned());
    file.starts_with("agent.") && dir.is_some_and(|dir| dir.starts_with("ssh-"))
}

/// Looks at `env` in `areas` and returns what `known` does not have yet. Sockets that
/// are the proxy's own (`own`) are never proposed as upstreams.
pub(crate) fn detect(
    env: &dyn Environment,
    paths: &Paths,
    own: &[PathBuf],
    known: &Known,
    areas: Areas,
) -> Found {
    let mut found = Found::default();
    if areas.agents {
        (found.agents, found.auth_sock_configured) = agents(env, paths, own, known);
    }
    if areas.gpg && !known.gpg {
        found.gpg = env
            .gpgconf("agent-extra-socket")
            .filter(|path| env.is_socket(path))
            .map(|path| FoundGpg { shown: tilde(paths, &path), socket: None });
    }
    if areas.github {
        found.github = github(env, known);
    }
    found
}

/// The agents of `env` that are neither the proxy's nor configured, and the name of the
/// configured agent `SSH_AUTH_SOCK` points at, if any.
fn agents(
    env: &dyn Environment,
    paths: &Paths,
    own: &[PathBuf],
    known: &Known,
) -> (Vec<FoundAgent>, Option<String>) {
    let mut agents: Vec<FoundAgent> = Vec::new();
    let onepassword = paths.home.join(match env.os() {
        TargetOs::Linux => ONEPASSWORD_LINUX,
        TargetOs::MacOs => ONEPASSWORD_MACOS,
    });
    let gpg = env.gpgconf("agent-ssh-socket").filter(|path| env.is_socket(path));
    let mut add = |mut agent: FoundAgent| {
        if own
            .iter()
            .chain(known.agent_paths.iter().map(|(_, path)| path))
            .any(|other| same(other, &agent.path))
            || agents.iter().any(|other| same(&other.path, &agent.path))
        {
            return;
        }
        let taken: Vec<String> =
            known.agent_names.iter().cloned().chain(agents.iter().map(|other| other.name.clone())).collect();
        agent.name = unique(agent.name, &taken);
        agents.push(agent);
    };
    let gpg_agent = |path: &Path, why: &str| FoundAgent {
        name: "gpg-agent".into(),
        socket: "gpgconf:agent-ssh-socket".into(),
        path: path.to_owned(),
        why: why.into(),
        warning: None,
    };
    let onepassword_agent = |why: &str| FoundAgent {
        name: "1password".into(),
        socket: tilde(paths, &onepassword),
        path: onepassword.clone(),
        why: why.into(),
        warning: None,
    };

    let auth_sock = env.var("SSH_AUTH_SOCK").map(PathBuf::from).filter(|path| env.is_socket(path));
    let configured = auth_sock.as_ref().and_then(|auth_sock| {
        known.agent_paths.iter().find(|(_, path)| same(path, auth_sock)).map(|(name, _)| name.clone())
    });
    if let Some(auth_sock) = auth_sock {
        if same(&auth_sock, &onepassword) {
            add(onepassword_agent(FROM_AUTH_SOCK));
        } else if gpg.as_deref().is_some_and(|gpg| same(gpg, &auth_sock)) {
            add(gpg_agent(&auth_sock, FROM_AUTH_SOCK));
        } else {
            let warning = temporary(&auth_sock).then(|| {
                "looks like the socket of one ssh-agent run, which changes when the agent restarts; \
                 start ssh-agent with -a PATH (or use your desktop's agent socket) and change it"
                    .to_owned()
            });
            add(FoundAgent {
                name: "ssh-agent".into(),
                socket: tilde(paths, &auth_sock),
                path: auth_sock,
                why: FROM_AUTH_SOCK.into(),
                warning,
            });
        }
    }
    if env.is_socket(&onepassword) {
        add(onepassword_agent("1Password"));
    }
    if let Some(gpg) = &gpg {
        add(gpg_agent(gpg, "gpgconf --list-dirs agent-ssh-socket"));
    }
    (agents, configured)
}

/// Where the agent was found when it is the one in `SSH_AUTH_SOCK`.
const FROM_AUTH_SOCK: &str = "SSH_AUTH_SOCK";

/// The agent `ssh-add` through the proxy is proposed to go to: the one in
/// `SSH_AUTH_SOCK`, whatever it is.
fn auth_sock_agent(agents: &[FoundAgent]) -> Option<String> {
    agents.iter().find(|agent| agent.why == FROM_AUTH_SOCK).map(|agent| agent.name.clone())
}

/// One source per gh account `known` has no source for.
fn github(env: &dyn Environment, known: &Known) -> Vec<GhSource> {
    let accounts: Vec<(String, Option<String>)> = match env.gh_accounts() {
        Some(accounts) => accounts.into_iter().map(|(host, account)| (host, Some(account.login))).collect(),
        // gh cannot list its accounts: the active one on github.com.
        None if env.gh_logged_in() => vec![(GITHUB.to_owned(), None)],
        None => Vec::new(),
    };
    let mut taken = known.source_names.clone();
    let mut sources = Vec::new();
    for (host, user) in accounts {
        if known.has_gh(&host, user.as_deref()) {
            continue;
        }
        let name = unique(source_name(&host, user.as_deref()), &taken);
        taken.push(name.clone());
        sources.push(GhSource { name, host, user });
    }
    sources
}

/// Draws one area of the tree and asks about its items.
struct Tree<'r, 'q> {
    report: &'r mut Report,
    ask: Option<&'q mut dyn Ask>,
}

/// An answer to [`Tree::choose`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Choice {
    Accept,
    Change,
    Skip,
}

impl Tree<'_, '_> {
    fn title(&mut self, title: &str) {
        self.report.show(&format!("\n  {title}\n"));
    }

    /// The line of an item: `  ├─ ✓ name          value`.
    fn item(&mut self, last: bool, mark: Option<&str>, name: &str, value: &str) {
        let branch = if last { "└─" } else { "├─" };
        let name = match mark {
            Some(mark) => format!("{mark} {name:<NAME_WIDTH$}"),
            None => format!("{name:<width$}", width = NAME_WIDTH + 2),
        };
        let line = format!("  {branch} {name}{value}");
        self.report.show(&format!("{}\n", line.trim_end()));
    }

    /// A line below an item.
    fn below(&mut self, last: bool, text: &str) {
        self.report.show(&format!("{}{text}\n", indent(last)));
    }

    /// Asks whether to accept, change or skip; without a terminal the answer is accept.
    fn choose(&mut self, last: bool) -> anyhow::Result<Choice> {
        let Some(ask) = self.ask.as_deref_mut() else { return Ok(Choice::Accept) };
        let question = format!("{}[a]ccept, [c]hange, [s]kip: ", indent(last));
        loop {
            match ask.ask(&question)?.to_ascii_lowercase().as_str() {
                "" | "a" | "accept" => return Ok(Choice::Accept),
                "c" | "change" => return Ok(Choice::Change),
                "s" | "skip" => return Ok(Choice::Skip),
                _ => self.report.show(&format!("{}please answer a, c or s\n", indent(last))),
            }
        }
    }

    /// Asks whether to change or skip an item without a proposal; Enter skips, as does
    /// running without a terminal. `true` for change.
    fn change_or_skip(&mut self, last: bool) -> anyhow::Result<bool> {
        let Some(ask) = self.ask.as_deref_mut() else { return Ok(false) };
        let question = format!("{}[c]hange, [s]kip: ", indent(last));
        loop {
            match ask.ask(&question)?.to_ascii_lowercase().as_str() {
                "c" | "change" => return Ok(true),
                "" | "s" | "skip" => return Ok(false),
                _ => self.report.show(&format!("{}please answer c or s\n", indent(last))),
            }
        }
    }

    /// Asks for a new value until `check` takes it; empty means `current`. `check`
    /// returns the value to use or why it cannot be used.
    fn change(
        &mut self,
        last: bool,
        what: &str,
        current: &str,
        check: impl Fn(&str) -> Result<String, String>,
    ) -> anyhow::Result<String> {
        let Some(ask) = self.ask.as_deref_mut() else { return Ok(current.to_owned()) };
        loop {
            let answer = ask.ask(&format!("{}{what} [{current}]: ", indent(last)))?;
            match check(if answer.is_empty() { current } else { &answer }) {
                Ok(value) => return Ok(value),
                Err(why) => self.report.show(&format!("{}{why}\n", indent(last))),
            }
        }
    }
}

/// What goes in front of the lines below an item.
fn indent(last: bool) -> &'static str {
    if last { "       " } else { "  │    " }
}

/// `name` if it is a valid name for `what` that none of `taken` has, else why not.
fn name_check(what: &str, name: &str, valid: fn(&str) -> bool, taken: &[String]) -> Result<String, String> {
    if !valid(name) {
        let chars = if what == "source" {
            "letters, digits, '.', '_', '-' and '@'"
        } else {
            "letters, digits, '.', '_' and '-'"
        };
        Err(format!("{name:?} is not a valid {what} name: use {chars}"))
    } else if taken.iter().any(|other| other == name) {
        Err(format!("{what} {name} exists already"))
    } else {
        Ok(name.to_owned())
    }
}

/// Shows `found` area by area as a tree and, with `ask`, asks about each item; returns
/// what was accepted. `known` is what the file has already: whether `add_to` is asked
/// about, and the names a changed name must not take.
pub(crate) fn review(
    mut found: Found,
    areas: Areas,
    known: &Known,
    ask: Option<&mut dyn Ask>,
    report: &mut Report,
) -> anyhow::Result<Found> {
    let mut tree = Tree { report, ask };
    if areas.agents {
        review_agents(&mut found, known, &mut tree)?;
    }
    if areas.gpg {
        tree.title("gpg");
        match found.gpg.take() {
            None => tree.item(true, None, "none found", "(or [gpg] is set up already)"),
            Some(mut gpg) => {
                tree.item(true, Some("✓"), "gpg-agent", &gpg.shown);
                match tree.choose(true)? {
                    Choice::Accept => found.gpg = Some(gpg),
                    Choice::Change => {
                        let socket = tree.change(true, "socket", "gpgconf:agent-extra-socket", |text| {
                            known.socket(text)
                        })?;
                        gpg.socket = (socket != "gpgconf:agent-extra-socket").then_some(socket);
                        found.gpg = Some(gpg);
                    }
                    Choice::Skip => {}
                }
            }
        }
    }
    if areas.github {
        tree.title("GitHub (gh)");
        let sources = std::mem::take(&mut found.github);
        if sources.is_empty() {
            tree.item(
                true,
                None,
                "none found",
                "(gh missing or not logged in, or every account has a source)",
            );
        }
        let count = sources.len();
        let names: Vec<String> = sources.iter().map(|source| source.name.clone()).collect();
        for (index, mut source) in sources.into_iter().enumerate() {
            let last = index + 1 == count;
            match &source.user {
                Some(user) => tree.item(last, Some("✓"), user, &source.host),
                None => tree.item(last, Some("✓"), "active account", &source.host),
            }
            tree.below(last, &format!("{:<NAME_WIDTH$}{}", "source", source.name));
            match tree.choose(last)? {
                Choice::Accept => found.github.push(source),
                Choice::Change => {
                    // Not the name of a source in the file, a source taken already, or
                    // one still to come.
                    let taken: Vec<String> = known
                        .source_names
                        .iter()
                        .chain(found.github.iter().map(|other| &other.name))
                        .chain(names[index + 1..].iter())
                        .cloned()
                        .collect();
                    let check = |name: &str| {
                        name_check("source", name, credential_bridge_config::valid_source_name, &taken)
                    };
                    source.name = tree.change(last, "name", &source.name, check)?;
                    found.github.push(source);
                }
                Choice::Skip => {}
            }
        }
    }
    Ok(found)
}

/// The ssh agents area: each agent, then where `ssh-add` goes. The proposal for
/// `ssh-add` is the agent from `SSH_AUTH_SOCK` (also when it was renamed); the others are
/// listed as alternatives.
fn review_agents(found: &mut Found, known: &Known, tree: &mut Tree<'_, '_>) -> anyhow::Result<()> {
    tree.title("ssh agents");
    let agents = std::mem::take(&mut found.agents);
    found.add_to = None;
    // ssh-add to is asked about unless add_to is set already, also when only configured
    // agents are there to choose from.
    let asks_add_to = !known.add_to && !(agents.is_empty() && known.agent_names.is_empty());
    if agents.is_empty() {
        tree.item(
            !asks_add_to,
            None,
            "none found",
            "(add one with credential-bridge-ctl agent add NAME SOCKET)",
        );
    }
    let count = agents.len();
    let names: Vec<String> = agents.iter().map(|agent| agent.name.clone()).collect();
    for (index, mut agent) in agents.into_iter().enumerate() {
        let last = index + 1 == count && !asks_add_to;
        let mark = if agent.warning.is_some() { "⚠" } else { "✓" };
        let socket = if agent.why == FROM_AUTH_SOCK {
            format!("{}    ({FROM_AUTH_SOCK})", agent.socket)
        } else {
            agent.socket.clone()
        };
        tree.item(last, Some(mark), &agent.name, &socket);
        if let Some(warning) = &agent.warning {
            tree.below(last, warning);
        }
        match tree.choose(last)? {
            Choice::Accept => found.agents.push(agent),
            Choice::Change => {
                let taken: Vec<String> = known
                    .agent_names
                    .iter()
                    .chain(found.agents.iter().map(|other| &other.name))
                    .chain(names[index + 1..].iter())
                    .cloned()
                    .collect();
                let check =
                    |name: &str| name_check("agent", name, credential_bridge_config::valid_name, &taken);
                agent.name = tree.change(last, "name", &agent.name, check)?;
                let socket = tree.change(last, "socket", &agent.socket.clone(), |text| known.socket(text))?;
                // Another socket is no longer the agent that was found there; the same
                // one written otherwise (`/home/…` for `~/…`) still is.
                if !known.same_socket(&socket, &agent.socket) {
                    agent.why = "changed".to_owned();
                    agent.socket = socket;
                }
                found.agents.push(agent);
            }
            Choice::Skip => {}
        }
    }
    if !asks_add_to {
        return Ok(());
    }
    // The configured agents and those just taken.
    let names: Vec<String> = known
        .agent_names
        .iter()
        .cloned()
        .chain(found.agents.iter().map(|agent| agent.name.clone()))
        .collect();
    if names.is_empty() {
        tree.item(true, None, "ssh-add to", "none (no agent taken)");
        return Ok(());
    }
    // ssh-add goes where ssh's own agent is, whatever it is; whether it takes keys is the
    // user's to decide.
    let proposed = auth_sock_agent(&found.agents).or_else(|| found.auth_sock_configured.clone());
    let others: Vec<&str> =
        names.iter().filter(|name| Some(*name) != proposed.as_ref()).map(String::as_str).collect();
    let shown = proposed.as_deref().unwrap_or("none");
    tree.item(true, None, "ssh-add to", &format!("{shown:<12} (where new keys from ssh-add go)"));
    if !others.is_empty() {
        tree.below(true, &format!("other agents: {}", others.join(", ")));
    }
    let check = |name: &str| {
        if names.iter().any(|known| known == name) {
            Ok(name.to_owned())
        } else {
            Err(format!("{name:?} is not one of the agents ({})", names.join(", ")))
        }
    };
    let what = format!("agent ({})", names.join(", "));
    match proposed {
        Some(proposed) => match tree.choose(true)? {
            Choice::Accept => found.add_to = Some(proposed),
            Choice::Change => found.add_to = Some(tree.change(true, &what, &proposed, check)?),
            Choice::Skip => {}
        },
        // Nothing to accept: change or skip (also without a terminal).
        None => {
            if tree.change_or_skip(true)? {
                found.add_to = Some(tree.change(true, &what, &names[0], check)?);
            }
        }
    }
    Ok(())
}

/// Writes `found` into `doc`.
pub(crate) fn write_found(doc: &mut ConfigDocument, found: &Found) -> Result<(), EditError> {
    for agent in &found.agents {
        doc.add_upstream(&agent.name, &agent.socket)?;
    }
    if let Some(add_to) = &found.add_to {
        doc.set_add_to(Some(add_to))?;
    }
    if let Some(gpg) = &found.gpg {
        doc.set_gpg(gpg.socket.as_deref().map(Some))?;
    }
    for source in &found.github {
        let host = (!source.host.eq_ignore_ascii_case(GITHUB)).then(|| source.host.clone());
        doc.add_source(&source.name, &NewSource::GithubGh { host, user: source.user.clone() })?;
    }
    Ok(())
}

/// What `found` adds, in one line per area, for the summary.
pub(crate) fn summary_lines(found: &Found) -> Vec<(&'static str, String)> {
    let list = |names: Vec<&str>| if names.is_empty() { "none".to_owned() } else { names.join(", ") };
    let mut agents = list(found.agents.iter().map(|agent| agent.name.as_str()).collect());
    if let Some(add_to) = &found.add_to {
        agents.push_str(&format!("  (ssh-add → {add_to})"));
    }
    vec![
        ("agents", agents),
        ("gpg", if found.gpg.is_some() { "gpg-agent".to_owned() } else { "none".to_owned() }),
        ("sources", list(found.github.iter().map(|source| source.name.as_str()).collect())),
    ]
}

/// `agent detect` and `source detect`: what `areas` finds that the configuration does not
/// have yet, asked about item by item, then written as one change.
pub fn detect_command(
    ctx: &Context,
    areas: Areas,
    args: &DetectArgs,
    report: &mut Report,
) -> anyhow::Result<()> {
    let ask = interactive(args.yes);
    detect_with(ctx, areas, args, &Machine, ask.then_some(&mut Terminal as &mut dyn Ask), report)
}

/// [`detect_command`] with an explicit machine and, for interactive use, a way to ask.
pub(crate) fn detect_with(
    ctx: &Context,
    areas: Areas,
    args: &DetectArgs,
    env: &dyn Environment,
    ask: Option<&mut dyn Ask>,
    report: &mut Report,
) -> anyhow::Result<()> {
    let config = load_config(ctx)?;
    let own = [
        config.daemon.socket.clone(),
        config.daemon.forward_socket.clone(),
        ctx.paths.agent_socket.clone(),
        ctx.paths.forward_socket.clone(),
    ];
    let known = Known::of(&config, env).with_sockets(&ctx.paths, &own, env.os());
    let found = detect(env, &ctx.paths, &own, &known, areas);
    let found = review(found, areas, &known, ask, report).map_err(aborted)?;
    report.show("\n");
    if found.is_empty() {
        report.push(Line::ok("detect", "nothing new to add"));
        return Ok(());
    }
    let mut added: Vec<String> =
        found.agents.iter().map(|agent| format!("[[agent.upstream]] {}", agent.name)).collect();
    added.extend(found.add_to.iter().map(|add_to| format!("add_to = {add_to}")));
    added.extend(found.github.iter().map(|source| format!("[source.{}]", source.name)));
    apply(ctx, args.write.dry_run, report, &format!("{} added", added.join(", ")), |doc| {
        write_found(doc, &found)
    })?;
    Ok(())
}

/// A machine and answers for tests of detection, `init` and the detect commands.
#[cfg(test)]
pub(crate) mod fake {
    use std::collections::{BTreeMap, VecDeque};

    use super::*;

    /// A machine described by its fields.
    #[derive(Default)]
    pub(crate) struct Fake {
        pub vars: BTreeMap<String, String>,
        pub sockets: Vec<PathBuf>,
        /// `gpgconf --list-dirs` by name.
        pub gpgconf: BTreeMap<String, PathBuf>,
        pub gh: bool,
        pub accounts: Option<Vec<(String, GhAccount)>>,
        pub os: Option<TargetOs>,
        pub running: bool,
    }

    impl Environment for Fake {
        fn var(&self, name: &str) -> Option<String> {
            self.vars.get(name).cloned()
        }
        fn is_socket(&self, path: &Path) -> bool {
            self.sockets.iter().any(|socket| socket == path)
        }
        fn gpgconf(&self, name: &str) -> Option<PathBuf> {
            self.gpgconf.get(name).cloned()
        }
        fn gh_logged_in(&self) -> bool {
            self.gh
        }
        fn gh_accounts(&self) -> Option<Vec<(String, GhAccount)>> {
            self.accounts.clone()
        }
        fn os(&self) -> TargetOs {
            self.os.unwrap_or(TargetOs::Linux)
        }
        fn daemon_running(&self, _: &DaemonConfig) -> bool {
            self.running
        }
    }

    /// Answers from a list, and remembers the questions.
    pub(crate) struct Answers(pub VecDeque<&'static str>, pub Vec<String>);

    impl Answers {
        pub fn new(answers: &[&'static str]) -> Answers {
            Answers(answers.iter().copied().collect(), Vec::new())
        }
    }

    impl Ask for Answers {
        fn ask(&mut self, question: &str) -> std::io::Result<String> {
            self.1.push(question.to_owned());
            Ok(self.0.pop_front().expect("an answer for every question").to_owned())
        }
    }

    /// A gh account.
    pub(crate) fn account(host: &str, login: &str, active: bool) -> (String, GhAccount) {
        (host.to_owned(), GhAccount { login: login.to_owned(), active })
    }

    /// Everything: a plain ssh-agent, 1Password, gpg-agent (ssh and extra socket) and gh
    /// that cannot list its accounts.
    pub(crate) fn full(paths: &Paths) -> Fake {
        let home = &paths.home;
        let auth = home.join("agents/ssh.sock");
        let ssh = PathBuf::from("/run/user/1000/gnupg/S.gpg-agent.ssh");
        let extra = PathBuf::from("/run/user/1000/gnupg/S.gpg-agent.extra");
        Fake {
            vars: [("SSH_AUTH_SOCK".to_owned(), auth.display().to_string())].into(),
            sockets: vec![auth, home.join(ONEPASSWORD_LINUX), ssh.clone(), extra.clone()],
            gpgconf: [("agent-ssh-socket".to_owned(), ssh), ("agent-extra-socket".to_owned(), extra)].into(),
            gh: true,
            ..Fake::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{Answers, Fake, account, full};
    use super::*;
    use crate::commands::test_support::{context, write_config};

    fn own(paths: &Paths) -> Vec<PathBuf> {
        vec![paths.agent_socket.clone(), paths.forward_socket.clone()]
    }

    #[test]
    fn source_names() {
        assert_eq!(source_name("github.com", Some("XeS0r")), "github.com@XeS0r");
        assert_eq!(source_name("GitHub.Unknown.com", Some("some-user")), "github.unknown.com@some-user");
        assert_eq!(source_name("github.com", None), "github.com");
        assert_eq!(source_name("ghe.local:8443", Some("a b")), "ghe.local-8443@a-b");
        let taken = vec!["x".to_owned(), "x-2".to_owned()];
        assert_eq!(unique("x".to_owned(), &taken), "x-3");
        assert_eq!(unique("y".to_owned(), &taken), "y");
    }

    #[test]
    fn detects_agents_gpg_and_gh() {
        let (_dir, ctx) = context();
        let found = detect(&full(&ctx.paths), &ctx.paths, &own(&ctx.paths), &Known::default(), Areas::ALL);
        let agents: Vec<(&str, &str)> =
            found.agents.iter().map(|agent| (agent.name.as_str(), agent.socket.as_str())).collect();
        assert_eq!(
            agents,
            [
                ("ssh-agent", "~/agents/ssh.sock"),
                ("1password", "~/.1password/agent.sock"),
                ("gpg-agent", "gpgconf:agent-ssh-socket")
            ]
        );
        assert_eq!(auth_sock_agent(&found.agents).as_deref(), Some("ssh-agent"));
        assert_eq!(found.add_to, None, "decided in review");
        assert_eq!(found.gpg.as_ref().unwrap().shown, "/run/user/1000/gnupg/S.gpg-agent.extra");
        assert_eq!(
            found.github,
            [GhSource { name: "github.com".into(), host: "github.com".into(), user: None }]
        );
        // Only the areas asked for.
        let agents_only =
            detect(&full(&ctx.paths), &ctx.paths, &own(&ctx.paths), &Known::default(), Areas::AGENTS);
        assert!(agents_only.gpg.is_none() && agents_only.github.is_empty() && agents_only.agents.len() == 3);
    }

    /// One source per account on every host, named after host and login.
    #[test]
    fn one_source_per_gh_account_and_host() {
        let (_dir, ctx) = context();
        let mut env = full(&ctx.paths);
        env.accounts = Some(vec![
            account("github.com", "XeS0r", true),
            account("github.com", "bot", false),
            account("github.unknown.com", "some-user", true),
        ]);
        let found = detect(&env, &ctx.paths, &own(&ctx.paths), &Known::default(), Areas::SOURCES);
        let names: Vec<(&str, &str, Option<&str>)> = found
            .github
            .iter()
            .map(|source| (source.name.as_str(), source.host.as_str(), source.user.as_deref()))
            .collect();
        assert_eq!(
            names,
            [
                ("github.com@XeS0r", "github.com", Some("XeS0r")),
                ("github.com@bot", "github.com", Some("bot")),
                ("github.unknown.com@some-user", "github.unknown.com", Some("some-user"))
            ]
        );
    }

    #[test]
    fn skips_the_proxy_and_names_known_sockets() {
        let (_dir, ctx) = context();
        let paths = &ctx.paths;
        let detect_agents = |env: &Fake| detect(env, paths, &own(paths), &Known::default(), Areas::AGENTS);
        let mut env = full(paths);
        // SSH_AUTH_SOCK is the proxy itself: not an upstream.
        env.vars.insert("SSH_AUTH_SOCK".into(), paths.agent_socket.display().to_string());
        env.sockets.push(paths.agent_socket.clone());
        let found = detect_agents(&env);
        assert!(found.agents.iter().all(|agent| agent.name != "ssh-agent"), "{found:?}");
        // No agent from SSH_AUTH_SOCK: no proposal for ssh-add.
        assert_eq!(auth_sock_agent(&found.agents), None);

        // SSH_AUTH_SOCK is 1Password's socket: named 1password, listed once, and the
        // proposal for ssh-add (whether it takes keys is the user's to decide).
        let one = paths.home.join(ONEPASSWORD_LINUX);
        let env = Fake {
            vars: [("SSH_AUTH_SOCK".to_owned(), one.display().to_string())].into(),
            sockets: vec![one],
            ..Fake::default()
        };
        let found = detect_agents(&env);
        assert_eq!(found.agents.len(), 1);
        assert_eq!(
            (found.agents[0].name.as_str(), found.agents[0].why.as_str()),
            ("1password", "SSH_AUTH_SOCK")
        );
        assert_eq!(auth_sock_agent(&found.agents).as_deref(), Some("1password"));

        // A socket of one ssh-agent run gets a warning; a missing socket is ignored.
        let env = Fake {
            vars: [("SSH_AUTH_SOCK".to_owned(), "/tmp/ssh-AbC123/agent.4711".to_owned())].into(),
            sockets: vec!["/tmp/ssh-AbC123/agent.4711".into()],
            ..Fake::default()
        };
        assert!(detect_agents(&env).agents[0].warning.as_deref().unwrap().contains("-a PATH"));
        let env = Fake { vars: [("SSH_AUTH_SOCK".to_owned(), "/gone".to_owned())].into(), ..Fake::default() };
        assert!(detect_agents(&env).agents.is_empty());

        // macOS: 1Password's socket in the group container.
        let mac = paths.home.join(ONEPASSWORD_MACOS);
        let env = Fake { sockets: vec![mac], os: Some(TargetOs::MacOs), ..Fake::default() };
        assert_eq!(
            detect_agents(&env).agents[0].socket,
            "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
        );
    }

    /// The tree as shown, with the questions where they are asked.
    #[test]
    fn review_draws_a_tree_and_asks_per_item() {
        let (_dir, ctx) = context();
        let mut env = full(&ctx.paths);
        env.accounts = Some(vec![
            account("github.com", "XeS0r", true),
            account("github.unknown.com", "some-user", true),
        ]);
        let found = detect(&env, &ctx.paths, &own(&ctx.paths), &Known::default(), Areas::ALL);
        // ssh-agent, 1password, gpg-agent, ssh-add to, gpg, XeS0r, some-user (renamed).
        let mut answers = Answers::new(&["a", "s", "", "a", "a", "a", "c", "work"]);
        let mut report = Report::default();
        let found = review(found, Areas::ALL, &Known::default(), Some(&mut answers), &mut report).unwrap();
        assert!(answers.0.is_empty());
        assert_eq!(
            report.text,
            "\n  ssh agents\n\
             \x20 ├─ ✓ ssh-agent     ~/agents/ssh.sock    (SSH_AUTH_SOCK)\n\
             \x20 ├─ ✓ 1password     ~/.1password/agent.sock\n\
             \x20 ├─ ✓ gpg-agent     gpgconf:agent-ssh-socket\n\
             \x20 └─ ssh-add to      ssh-agent    (where new keys from ssh-add go)\n\
             \x20      other agents: gpg-agent\n\
             \n  gpg\n\
             \x20 └─ ✓ gpg-agent     /run/user/1000/gnupg/S.gpg-agent.extra\n\
             \n  GitHub (gh)\n\
             \x20 ├─ ✓ XeS0r         github.com\n\
             \x20 │    source        github.com@XeS0r\n\
             \x20 └─ ✓ some-user     github.unknown.com\n\
             \x20      source        github.unknown.com@some-user\n"
        );
        assert_eq!(answers.1[0], "  │    [a]ccept, [c]hange, [s]kip: ");
        assert_eq!(answers.1[3], "       [a]ccept, [c]hange, [s]kip: ");
        assert_eq!(answers.1[7], "       name [github.unknown.com@some-user]: ");
        assert_eq!(found.agents.len(), 2);
        assert_eq!(found.add_to.as_deref(), Some("ssh-agent"));
        let names: Vec<&str> = found.github.iter().map(|source| source.name.as_str()).collect();
        assert_eq!(names, ["github.com@XeS0r", "work"]);
    }

    /// ssh-add goes to the agent from SSH_AUTH_SOCK, renamed or not; without one there is
    /// no proposal, and only an answer sets one.
    #[test]
    fn ssh_add_follows_the_auth_sock_agent() {
        let (_dir, ctx) = context();
        let env = full(&ctx.paths);
        let review_with = |answers: &[&'static str], known: &Known| {
            let found = detect(&env, &ctx.paths, &own(&ctx.paths), known, Areas::AGENTS);
            let mut answers = Answers::new(answers);
            let mut report = Report::default();
            let found = review(found, Areas::AGENTS, known, Some(&mut answers), &mut report).unwrap();
            assert!(answers.0.is_empty(), "{:?}", answers.1);
            (found, report.text, answers.1)
        };
        // Renamed: still the proposal.
        let (found, _, _) = review_with(&["c", "main", "", "a", "a", ""], &Known::default());
        assert_eq!(found.add_to.as_deref(), Some("main"));
        // Taken by name from another find while renaming: asked again.
        let (found, text, _) = review_with(&["c", "1password", "main", "", "a", "a", ""], &Known::default());
        assert!(text.contains("agent 1password exists already"), "{text}");
        assert_eq!(found.agents[0].name, "main");
        // Skipped: no proposal, Enter skips, c picks one of the agents (asked again until
        // it is one).
        let (found, text, questions) = review_with(&["s", "a", "a", ""], &Known::default());
        assert!(
            text.contains("  └─ ssh-add to      none         (where new keys from ssh-add go)\n"),
            "{text}"
        );
        assert!(text.contains("other agents: 1password, gpg-agent\n"), "{text}");
        assert_eq!(questions.last().unwrap(), "       [c]hange, [s]kip: ");
        assert_eq!(found.add_to, None);
        let (found, text, _) = review_with(&["s", "a", "a", "c", "nope", "1password"], &Known::default());
        assert!(text.contains("\"nope\" is not one of the agents (1password, gpg-agent)"), "{text}");
        assert_eq!(found.add_to.as_deref(), Some("1password"));
        // Without a terminal: the proposal, or none.
        let found = detect(&env, &ctx.paths, &own(&ctx.paths), &Known::default(), Areas::AGENTS);
        let found = review(found, Areas::AGENTS, &Known::default(), None, &mut Report::default()).unwrap();
        assert_eq!(found.add_to.as_deref(), Some("ssh-agent"));
        let mut only = full(&ctx.paths);
        only.vars.clear();
        let found = detect(&only, &ctx.paths, &own(&ctx.paths), &Known::default(), Areas::AGENTS);
        let found = review(found, Areas::AGENTS, &Known::default(), None, &mut Report::default()).unwrap();
        assert_eq!((found.agents.len(), found.add_to), (2, None));
    }

    /// A changed source name is checked at once: valid, and not taken.
    #[test]
    fn changed_source_names_are_checked() {
        let (_dir, ctx) = context();
        let mut env = full(&ctx.paths);
        env.accounts = Some(vec![account("github.com", "a", true), account("github.com", "b", false)]);
        let known = Known { source_names: vec!["mine".into()], ..Known::default() };
        let found = detect(&env, &ctx.paths, &own(&ctx.paths), &known, Areas::SOURCES);
        let mut answers = Answers::new(&["c", "a b", "mine", "github.com@b", "x@y", "a"]);
        let mut report = Report::default();
        let found = review(found, Areas::SOURCES, &known, Some(&mut answers), &mut report).unwrap();
        assert!(answers.0.is_empty(), "{:?}", answers.1);
        assert!(report.text.contains("\"a b\" is not a valid source name"), "{}", report.text);
        assert!(report.text.contains("source mine exists already"), "{}", report.text);
        assert!(report.text.contains("source github.com@b exists already"), "{}", report.text);
        let names: Vec<&str> = found.github.iter().map(|source| source.name.as_str()).collect();
        assert_eq!(names, ["x@y", "github.com@b"]);
    }

    /// A changed socket is checked as the configuration check does, at once; the agent
    /// it was found as is no longer the proposal for ssh-add.
    #[test]
    fn changed_sockets_are_checked() {
        let (_dir, ctx) = context();
        let env = full(&ctx.paths);
        let known = Known::default().with_sockets(&ctx.paths, &own(&ctx.paths), TargetOs::Linux);
        let found = detect(&env, &ctx.paths, &own(&ctx.paths), &known, Areas::AGENTS);
        let long = format!("/{}", "x".repeat(120));
        let mut answers = Answers::new(&[
            "c",
            "",
            "gpgconf:foo",
            "~/.local/state/credential-bridge/agent.sock",
            long.as_str().to_owned().leak(),
            "~/agents/other.sock",
            "a",
            "a",
            "",
        ]);
        let mut report = Report::default();
        let found = review(found, Areas::AGENTS, &known, Some(&mut answers), &mut report).unwrap();
        assert!(answers.0.is_empty(), "{:?}", answers.1);
        let text = &report.text;
        assert!(text.contains("gpgconf:foo is not a gpgconf socket name"), "{text}");
        assert!(text.contains("is the proxy's own socket"), "{text}");
        assert!(text.contains("bytes long"), "{text}");
        assert_eq!(found.agents[0].socket, "~/agents/other.sock");
        // Pointed elsewhere: not the agent from SSH_AUTH_SOCK any more, no proposal.
        assert!(text.contains("  └─ ssh-add to      none "), "{text}");
        assert_eq!(found.add_to, None);
    }

    /// The found socket typed out in full (`/home/…` for `~/…`) is still the same agent:
    /// it keeps its mark and stays the proposal for ssh-add.
    #[test]
    fn the_same_socket_written_otherwise_stays_the_found_one() {
        let (_dir, ctx) = context();
        let env = full(&ctx.paths);
        let known = Known::default().with_sockets(&ctx.paths, &own(&ctx.paths), TargetOs::Linux);
        let found = detect(&env, &ctx.paths, &own(&ctx.paths), &known, Areas::AGENTS);
        let full_path = ctx.paths.home.join("agents/ssh.sock").display().to_string();
        let mut answers = Answers::new(&["c", "", full_path.leak(), "a", "a", ""]);
        let found = review(found, Areas::AGENTS, &known, Some(&mut answers), &mut Report::default()).unwrap();
        assert!(answers.0.is_empty(), "{:?}", answers.1);
        assert_eq!(found.agents[0].why, FROM_AUTH_SOCK);
        assert_eq!(found.add_to.as_deref(), Some("ssh-agent"));
    }

    /// agent detect on a file with agents but no add_to: the configured agent in
    /// SSH_AUTH_SOCK is the proposal, and the configured agents can be chosen.
    #[test]
    fn add_to_for_configured_agents() {
        let (_dir, ctx) = context();
        let home = ctx.paths.home.display();
        write_config(
            &ctx,
            &format!(
                "version = 2\n[[agent.upstream]]\nname = \"main\"\nsocket = \"{home}/agents/ssh.sock\"\n"
            ),
        );
        let env = full(&ctx.paths);
        let args = DetectArgs { yes: true, write: crate::cli::WriteArgs { dry_run: false } };
        detect_with(&ctx, Areas::AGENTS, &args, &env, None, &mut Report::default()).unwrap();
        let config = crate::commands::load_config(&ctx).unwrap();
        assert_eq!(config.agent.unwrap().add_to.as_deref(), Some("main"));

        // Nothing new found: still asked, among the configured agents.
        write_config(
            &ctx,
            &format!(
                "version = 2\n[[agent.upstream]]\nname = \"main\"\nsocket = \"{home}/agents/ssh.sock\"\n\
                 [[agent.upstream]]\nname = \"op\"\nsocket = \"{home}/.1password/agent.sock\"\n"
            ),
        );
        let mut env = full(&ctx.paths);
        env.gpgconf.clear();
        let mut answers = Answers::new(&["c", "op"]);
        let mut report = Report::default();
        detect_with(
            &ctx,
            Areas::AGENTS,
            &DetectArgs { yes: false, ..args },
            &env,
            Some(&mut answers),
            &mut report,
        )
        .unwrap();
        assert!(report.text.contains("  ├─ none found"), "{}", report.text);
        assert!(report.text.contains("  └─ ssh-add to      main "), "{}", report.text);
        assert!(report.text.contains("other agents: op\n"), "{}", report.text);
        let config = crate::commands::load_config(&ctx).unwrap();
        assert_eq!(config.agent.unwrap().add_to.as_deref(), Some("op"));
    }

    /// The detect commands add only what the configuration does not have yet.
    #[test]
    fn detect_commands_add_only_what_is_new() {
        let (_dir, ctx) = context();
        let home = ctx.paths.home.display();
        write_config(
            &ctx,
            &format!(
                "version = 2\n[agent]\nadd_to = \"main\"\n[[agent.upstream]]\nname = \"main\"\n\
                 socket = \"{home}/agents/ssh.sock\"\n\
                 [source.mine]\ntype = \"github\"\nauth = \"gh\"\nuser = \"XeS0r\"\n"
            ),
        );
        let mut env = full(&ctx.paths);
        env.accounts = Some(vec![
            account("github.com", "XeS0r", true),
            account("github.unknown.com", "some-user", true),
        ]);
        let args = DetectArgs { yes: true, write: crate::cli::WriteArgs { dry_run: false } };

        let mut report = Report::default();
        detect_with(&ctx, Areas::SOURCES, &args, &env, None, &mut report).unwrap();
        let text = std::fs::read_to_string(&ctx.config_path).unwrap();
        assert!(
            text.contains(
                "[source.\"github.unknown.com@some-user\"]\ntype = \"github\"\nauth = \"gh\"\nhost = \"github.unknown.com\"\nuser = \"some-user\"\n"
            ),
            "{text}"
        );
        assert!(!text.contains("github.com@XeS0r"), "XeS0r has a source already: {text}");
        let mut again = Report::default();
        detect_with(&ctx, Areas::SOURCES, &args, &env, None, &mut again).unwrap();
        assert!(again.text.contains("nothing new to add"), "{}", again.text);

        // The configured agent is left out, add_to is set already.
        let mut report = Report::default();
        detect_with(&ctx, Areas::AGENTS, &args, &env, None, &mut report).unwrap();
        assert!(!report.text.contains("ssh-add to"), "{}", report.text);
        let config = crate::commands::load_config(&ctx).unwrap();
        let names: Vec<&str> =
            config.agent.as_ref().unwrap().upstreams.iter().map(|upstream| upstream.name.as_str()).collect();
        assert_eq!(names, ["main", "1password", "gpg-agent"]);
        assert_eq!(config.agent.unwrap().add_to.as_deref(), Some("main"));
    }
}
