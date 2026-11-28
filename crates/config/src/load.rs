//! Parsing and validation.
//!
//! Parsing runs in stages: TOML syntax and version check on the generic
//! TOML table, then the schema (serde, unknown keys rejected), then conversion into the
//! model, which collects every problem it finds, and finally the semantic checks of
//! [`crate::validate`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use credential_bridge_proto::ipc::git::{Permissions, TokenScope};
use credential_bridge_proto::ipc::gpg::GpgPolicy;
use serde::Deserialize;

use crate::duration::parse_duration;
use crate::error::{ConfigError, Problem};
use crate::key_entry::KeyEntry;
use crate::known_hosts;
use crate::model::{
    AgentConfig, Config, Confirm, DaemonConfig, GitRule, GpgConfig, GpgConfirm, HopConfirm, Hops,
    KeepassxcConfig, KeySelection, KnownHost, Profile, Remember, Server, ServerKeys, Signing, SocketSpec,
    Source, SourceKind, SshPolicy, TokenConfirm, Upstream, VaultConfig,
};
use crate::paths::Paths;
use crate::pattern::UrlPattern;
use crate::secret_ref::SecretRef;
use crate::{CONFIG_VERSION, UNREGISTERED_PROFILE, validate};

/// Path reported by [`Config::parse`], which has no file.
const STRING_PATH: &str = "<string>";

/// Prefix of [`SocketSpec::Gpgconf`] sockets.
pub(crate) const GPGCONF_PREFIX: &str = "gpgconf:";

/// Default `[gpg] socket`.
const DEFAULT_GPG_SOCKET: &str = "agent-extra-socket";

/// Whether `login` can be a GitHub login as gh names accounts: ASCII letters, digits
/// and hyphens, not at either end and not two in a row, at most 39 characters. GitHub
/// Enterprise logins may also hold `_` (from SAML/LDAP names), so it is allowed too.
pub(crate) fn valid_github_login(login: &str) -> bool {
    !login.is_empty()
        && login.len() <= 39
        && login.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !login.starts_with('-')
        && !login.ends_with('-')
        && !login.contains("--")
}

/// The keygrip in `text`: 40 hex digits, returned upper case.
pub(crate) fn parse_keygrip(text: &str) -> Option<String> {
    let text = text.trim();
    (text.len() == 40 && text.bytes().all(|b| b.is_ascii_hexdigit())).then(|| text.to_ascii_uppercase())
}

/// Default GitHub host.
pub(crate) const GITHUB_HOST: &str = "github.com";

impl Config {
    /// Reads, parses and validates `path`.
    ///
    /// A missing file yields `Config` with only `daemon` defaults from `paths` (no agent,
    /// no profiles: token-only mode where every server gets nothing).
    ///
    /// Errors: [`ConfigError::Io`] for other read errors, and everything
    /// [`Config::parse`] returns, with `path` filled in.
    pub fn load(path: &Path, paths: &Paths) -> Result<Config, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(text) => parse_at(&text, paths, path),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Config::empty(paths)),
            Err(source) => Err(ConfigError::Io { path: path.to_owned(), source }),
        }
    }

    /// Parses and validates configuration text. `paths` supplies the home directory for
    /// `~/` expansion and the `[daemon]` defaults.
    ///
    /// Order of checks: TOML syntax ([`ConfigError::Syntax`]; a document without any key
    /// is an empty configuration); then [`ConfigError::Version`]; then the schema
    /// ([`ConfigError::Syntax`], unknown keys and wrong types are errors); then all
    /// semantic rules, collected into one [`ConfigError::Invalid`]:
    ///
    /// - names (agent, profile, server) match `[A-Za-z0-9._-]+`, source names may also
    ///   contain `@` (`host@login`);
    /// - references resolve (`profile`, `source`, `add_to`, upstream names in `ssh.keys`);
    /// - single keys in `ssh.keys` are SHA256 fingerprints or public key lines;
    /// - URL patterns, secret references, host keys and durations parse;
    /// - `per = "owner"` only for `owner/*` patterns;
    /// - rule `permissions` only for App sources and within `max_permissions`;
    /// - a rule's host equals its source's host;
    /// - `[gpg]` present if a profile allows gpg;
    /// - no git rules,
    ///   gpg, signing, `hops.git` or `hops.gpg` in `profile.unregistered`, and no server
    ///   with `profile = "unregistered"`;
    /// - socket paths absolute after expansion and at most
    ///   [`crate::paths::max_socket_path_len`] bytes on this system;
    /// - `[vault.keepassxc]` paths absolute after expansion, `key_file` only with
    ///   `database`, and on macOS `database` set if a `keepassxc://` reference is used;
    /// - every server has exactly one of `known_host` (a single host name or
    ///   `[host]:port`, with `known_hosts_files` absolute after expansion if given) and
    ///   `host_keys` (non-empty, no key pinned twice or for two servers).
    pub fn parse(text: &str, paths: &Paths) -> Result<Config, ConfigError> {
        parse_at(text, paths, Path::new(STRING_PATH))
    }

    /// Re-runs the semantic checks of [`Config::parse`] on a (possibly hand-built)
    /// configuration. Empty when valid. `ctl check` uses this to list every problem.
    pub fn validate(&self) -> Vec<Problem> {
        validate::check(self, &BTreeSet::new())
    }

    /// What loads but is most likely a mistake: two servers that follow the same
    /// `known_host` in the same known_hosts files (each of their keys belongs to both,
    /// so neither is recognised). Not an error: the file stays loadable, `ctl check`
    /// and every ctl change show these as warnings.
    pub fn warnings(&self) -> Vec<Problem> {
        validate::warnings(self)
    }
}

/// `[daemon]` of the configuration at `path`, for ctl where the file may not load (`ctl
/// service alive`, which runs on every ssh call, and every command that only talks to the
/// daemon): read with a minimal parse that ignores the rest of the file, so a mistake
/// elsewhere (which [`Config::load`] would reject) does not send ctl to the wrong socket
/// or audit log. Paths are handled as [`Config::load`] does (`~/` expanded); the default
/// from `paths` is used for a key that is absent, not a string or not absolute, and for
/// all of them when the file is missing or unreadable or not valid TOML (then nothing in
/// it can be trusted; `ctl check` names the error).
pub fn daemon_settings(path: &Path, paths: &Paths) -> DaemonConfig {
    let Ok(text) = std::fs::read_to_string(path) else { return DaemonConfig::from_paths(paths) };
    daemon_settings_in(&text, paths)
}

/// [`daemon_settings`] for configuration text.
fn daemon_settings_in(text: &str, paths: &Paths) -> DaemonConfig {
    let table = text.parse::<toml::Table>().ok();
    let daemon = table.as_ref().and_then(|table| table.get("daemon")).and_then(toml::Value::as_table);
    let pick = |key: &str, default: &PathBuf| {
        match daemon.and_then(|daemon| daemon.get(key)) {
            Some(toml::Value::String(value)) => Some(paths.expand_home(Path::new(value))),
            _ => None,
        }
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| default.clone())
    };
    DaemonConfig {
        socket: pick("socket", &paths.agent_socket),
        forward_socket: pick("forward_socket", &paths.forward_socket),
        control_socket: pick("control_socket", &paths.control_socket),
        audit_log: pick("audit_log", &paths.audit_log),
    }
}

/// [`Config::parse`] with `path` in the errors.
pub(crate) fn parse_at(text: &str, paths: &Paths, path: &Path) -> Result<Config, ConfigError> {
    let syntax = |err: toml::de::Error| ConfigError::Syntax {
        path: path.to_owned(),
        message: err.to_string().trim_end().to_owned(),
    };
    let table: toml::Table = text.parse().map_err(syntax)?;
    if table.is_empty() {
        return Ok(Config::empty(paths));
    }
    match table.get("version") {
        None => return Err(ConfigError::Version { path: path.to_owned(), version: 0 }),
        Some(toml::Value::Integer(version)) if *version == i64::from(CONFIG_VERSION) => {}
        Some(toml::Value::Integer(version)) => {
            return Err(ConfigError::Version { path: path.to_owned(), version: *version });
        }
        Some(_) => {
            return Err(ConfigError::Syntax {
                path: path.to_owned(),
                message: format!("version must be an integer, e.g. version = {CONFIG_VERSION}"),
            });
        }
    }
    let raw: RawConfig = toml::from_str(text).map_err(syntax)?;
    // `[agent.NAME]` in file order: the order keys are offered in.
    let agent_order: Vec<String> = text
        .parse::<toml_edit::DocumentMut>()
        .ok()
        .and_then(|doc| {
            doc.get("agent")
                .and_then(toml_edit::Item::as_table_like)
                .map(|agent| agent.iter().map(|(name, _)| name.to_owned()).collect())
        })
        .unwrap_or_default();

    let mut converter =
        Converter { paths, problems: Vec::new(), broken_sources: BTreeSet::new(), agent_order };
    let config = converter.config(raw);
    let mut problems = converter.problems;
    let checked = validate::check(&config, &converter.broken_sources);
    // A value that failed to convert was replaced by a stand-in; drop follow-up
    // problems about the same spot so each mistake is reported once.
    let reported: Vec<String> = problems.iter().map(|p| p.location.clone()).collect();
    problems.extend(checked.into_iter().filter(|p| !reported.iter().any(|loc| related(loc, &p.location))));
    if problems.is_empty() {
        Ok(config)
    } else {
        Err(ConfigError::Invalid { path: path.to_owned(), problems })
    }
}

/// Whether one location is the other or lies inside it (`a.b` and `a.b[0].c`).
fn related(a: &str, b: &str) -> bool {
    let inside = |outer: &str, inner: &str| {
        inner.strip_prefix(outer).is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '[']))
    };
    inside(a, b) || inside(b, a)
}

// ── Schema ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    /// Checked before deserializing.
    #[allow(dead_code)]
    version: i64,
    daemon: Option<RawDaemon>,
    #[serde(rename = "agent-proxy")]
    agent_proxy: Option<RawAgentProxy>,
    /// `[agent.NAME]` tables, read one by one in file order.
    agent: Option<toml::Table>,
    gpg: Option<RawGpg>,
    #[serde(default)]
    vault: RawVault,
    #[serde(default)]
    source: BTreeMap<String, RawSource>,
    #[serde(default)]
    profile: BTreeMap<String, RawProfile>,
    #[serde(default)]
    server: BTreeMap<String, RawServer>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDaemon {
    socket: Option<String>,
    forward_socket: Option<String>,
    control_socket: Option<String>,
    audit_log: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAgentProxy {
    add_to: Option<String>,
}

/// `[agent.NAME]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAgentEntry {
    socket: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGpg {
    socket: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVault {
    #[serde(default)]
    keepassxc: RawKeepassxc,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKeepassxc {
    database: Option<String>,
    key_file: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    #[serde(rename = "type")]
    kind: String,
    auth: Option<String>,
    host: Option<String>,
    api_url: Option<String>,
    app_id: Option<u64>,
    private_key: Option<String>,
    max_permissions: Option<Permissions>,
    token: Option<String>,
    helper: Option<String>,
    cache: Option<bool>,
    user: Option<String>,
    confirm: Option<toml::Value>,
}

impl RawSource {
    /// The optional keys that are set (all but `type` and `auth`).
    fn present_keys(&self) -> Vec<&'static str> {
        [
            ("host", self.host.is_some()),
            ("api_url", self.api_url.is_some()),
            ("app_id", self.app_id.is_some()),
            ("private_key", self.private_key.is_some()),
            ("max_permissions", self.max_permissions.is_some()),
            ("token", self.token.is_some()),
            ("helper", self.helper.is_some()),
            ("cache", self.cache.is_some()),
            ("user", self.user.is_some()),
        ]
        .into_iter()
        .filter_map(|(key, set)| set.then_some(key))
        .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    ssh: Option<RawSsh>,
    gpg: Option<toml::Value>,
    hops: Option<RawHops>,
    signing: Option<String>,
    #[serde(default)]
    git: Vec<RawRule>,
}

/// `gpg = { allow = ["sign"], keys = ["<keygrip>"] }`; the list form `gpg = ["sign"]`
/// is read on its own (see `Loader::gpg`), so a mistake in either form gets a message
/// of its own.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGpgTable {
    allow: Option<Vec<String>>,
    keys: Option<Vec<String>>,
    confirm: Option<toml::Value>,
}

/// `gpg.confirm` per operation: `{ sign = "never", decrypt = "always" }`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGpgConfirm {
    sign: Option<String>,
    decrypt: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSsh {
    keys: Option<RawKeys>,
    confirm: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawKeys {
    Word(String),
    List(Vec<toml::Value>),
}

/// An entry of `ssh.keys` written as a table: `{ key = "SHA256:…", confirm = "always" }`
/// or `{ upstream = "fido", confirm = "8h" }`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKeyTable {
    key: Option<String>,
    upstream: Option<String>,
    confirm: Option<String>,
}

/// The table form of a token `confirm`: `{ for = "8h", remember = "owner" }`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTokenConfirm {
    #[serde(rename = "for")]
    duration: Option<String>,
    remember: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHops {
    ssh: Option<bool>,
    git: Option<bool>,
    gpg: Option<bool>,
    confirm: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    url: String,
    source: String,
    #[serde(default)]
    permissions: Permissions,
    #[serde(default)]
    per: TokenScope,
    confirm: Option<toml::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    known_host: Option<String>,
    known_hosts_files: Option<Vec<String>>,
    host_keys: Option<Vec<String>>,
    profile: String,
    #[serde(default = "default_true")]
    git_config: bool,
}

fn default_true() -> bool {
    true
}

// ── Conversion ─────────────────────────────────────────────────────────────────────

/// Turns the schema into the model, recording problems of single values.
struct Converter<'a> {
    paths: &'a Paths,
    problems: Vec<Problem>,
    /// Sources that could not be converted; rules naming them are not checked further.
    broken_sources: BTreeSet<String>,
    /// The names in `[agent]`, in file order.
    agent_order: Vec<String>,
}

impl Converter<'_> {
    fn problem(&mut self, location: impl Into<String>, message: impl Into<String>) {
        self.problems.push(Problem::new(location, message));
    }

    /// The agents: `[agent-proxy]` and `[agent.NAME]`. `None` if the file has neither.
    fn agent(&mut self, agent: Option<toml::Table>, proxy: Option<RawAgentProxy>) -> Option<AgentConfig> {
        if agent.is_none() && proxy.is_none() {
            return None;
        }
        let mut entries = agent.unwrap_or_default();
        let mut upstreams = Vec::new();
        let order = std::mem::take(&mut self.agent_order);
        for name in order
            .iter()
            .chain(entries.keys().filter(|name| !order.contains(*name)).cloned().collect::<Vec<_>>().iter())
        {
            let Some(value) = entries.remove(name) else { continue };
            let loc = format!("agent.{name}");
            if !matches!(value, toml::Value::Table(_)) {
                let hint = if name == "add_to" { "; add_to belongs in [agent-proxy]" } else { "" };
                self.problem(&loc, format!("{loc} must be a table: [agent.{name}] with socket = …{hint}"));
                continue;
            }
            match value.try_into::<RawAgentEntry>() {
                Ok(entry) => {
                    upstreams.push(Upstream { name: name.clone(), socket: self.socket_spec(&entry.socket) })
                }
                Err(error) => self.problem(&loc, error.message().to_owned()),
            }
        }
        Some(AgentConfig { add_to: proxy.and_then(|proxy| proxy.add_to), upstreams })
    }

    fn config(&mut self, raw: RawConfig) -> Config {
        let daemon = self.daemon(raw.daemon.unwrap_or_default());
        let agent = self.agent(raw.agent, raw.agent_proxy);
        let gpg = raw.gpg.map(|gpg| GpgConfig {
            socket: gpg
                .socket
                .map_or_else(|| SocketSpec::Gpgconf(DEFAULT_GPG_SOCKET.to_owned()), |s| self.socket_spec(&s)),
        });
        let vault = VaultConfig {
            keepassxc: KeepassxcConfig {
                database: raw.vault.keepassxc.database.map(|path| self.path(&path)),
                key_file: raw.vault.keepassxc.key_file.map(|path| self.path(&path)),
            },
        };
        let mut sources = BTreeMap::new();
        for (name, mut raw) in raw.source {
            let cache = raw.cache.unwrap_or(true);
            let confirm = raw
                .confirm
                .take()
                .and_then(|value| self.token_confirm(&format!("source.{name}.confirm"), value));
            match self.source(&name, raw) {
                Some(kind) => {
                    sources.insert(name.clone(), Source { name, kind, cache, confirm });
                }
                None => {
                    self.broken_sources.insert(name);
                }
            }
        }
        let mut raw_profiles = raw.profile;
        let unregistered = match raw_profiles.remove(UNREGISTERED_PROFILE) {
            Some(raw) => self.profile(UNREGISTERED_PROFILE, raw, &Profile::unregistered()),
            None => Profile::unregistered(),
        };
        let registered = Profile {
            name: String::new(),
            ssh: None,
            gpg: GpgPolicy::default(),
            gpg_confirm: GpgConfirm::default(),
            hops: Hops::default(),
            signing: None,
            git: Vec::new(),
        };
        let profiles = raw_profiles
            .into_iter()
            .map(|(name, raw)| {
                let profile = self.profile(&name, raw, &registered);
                (name, profile)
            })
            .collect();
        let servers = raw
            .server
            .into_iter()
            .map(|(name, raw)| {
                let server = self.server(&name, raw);
                (name, server)
            })
            .collect();
        Config { daemon, agent, gpg, vault, sources, profiles, unregistered, servers }
    }

    fn path(&self, text: &str) -> PathBuf {
        self.paths.expand_home(Path::new(text))
    }

    fn daemon(&self, raw: RawDaemon) -> DaemonConfig {
        let pick = |value: Option<String>, default: &PathBuf| {
            value.map_or_else(|| default.clone(), |v| self.path(&v))
        };
        DaemonConfig {
            socket: pick(raw.socket, &self.paths.agent_socket),
            forward_socket: pick(raw.forward_socket, &self.paths.forward_socket),
            control_socket: pick(raw.control_socket, &self.paths.control_socket),
            audit_log: pick(raw.audit_log, &self.paths.audit_log),
        }
    }

    fn socket_spec(&self, text: &str) -> SocketSpec {
        match text.strip_prefix(GPGCONF_PREFIX) {
            Some(name) => SocketSpec::Gpgconf(name.to_owned()),
            None => SocketSpec::Path(self.path(text)),
        }
    }

    fn secret_ref(&mut self, location: String, text: &str) -> Option<SecretRef> {
        match text.parse() {
            Ok(reference) => Some(reference),
            Err(err) => {
                self.problem(location, err.to_string());
                None
            }
        }
    }

    /// The source kind, or `None` after recording why it is invalid.
    fn source(&mut self, name: &str, raw: RawSource) -> Option<SourceKind> {
        let loc = format!("source.{name}");
        let (allowed, label): (&[&str], String) = match (raw.kind.as_str(), raw.auth.as_deref()) {
            ("github", Some("gh")) => (&["host", "user"], "type = \"github\", auth = \"gh\"".into()),
            ("github", Some("pat")) => {
                (&["host", "token", "cache"], "type = \"github\", auth = \"pat\"".into())
            }
            ("github", Some("app")) => (
                &["host", "api_url", "app_id", "private_key", "max_permissions", "cache"],
                "type = \"github\", auth = \"app\"".into(),
            ),
            ("github", None) => {
                self.problem(format!("{loc}.auth"), "missing auth: \"gh\", \"pat\" or \"app\"");
                return None;
            }
            ("github", Some(other)) => {
                self.problem(
                    format!("{loc}.auth"),
                    format!(
                        "unknown auth {other:?} for type = \"github\": expected \"gh\", \"pat\" or \"app\""
                    ),
                );
                return None;
            }
            (kind @ ("gitlab" | "forgejo" | "gitea"), None | Some("token")) => {
                (&["host", "token", "cache"], format!("type = {kind:?}"))
            }
            (kind @ ("gitlab" | "forgejo" | "gitea"), Some(other)) => {
                self.problem(
                    format!("{loc}.auth"),
                    format!("unknown auth {other:?} for type = {kind:?}: expected \"token\""),
                );
                return None;
            }
            ("helper", None) => (&["helper"], "type = \"helper\"".into()),
            ("helper", Some(_)) => {
                self.problem(format!("{loc}.auth"), "type = \"helper\" takes no auth");
                return None;
            }
            (other, _) => {
                self.problem(
                    format!("{loc}.type"),
                    format!(
                        "unknown type {other:?}: expected \"github\", \"gitlab\", \"forgejo\", \"gitea\" or \"helper\""
                    ),
                );
                return None;
            }
        };
        let mut ok = true;
        for key in raw.present_keys() {
            if !allowed.contains(&key) {
                let why = if key == "cache" {
                    ": the bridge caches no tokens of gh and helper sources"
                } else {
                    ""
                };
                self.problem(format!("{loc}.{key}"), format!("{key} is not used with {label}{why}"));
                ok = false;
            }
        }
        let require = |this: &mut Self, key: &str, value: Option<String>| {
            if value.is_none() {
                this.problem(format!("{loc}.{key}"), format!("{label} needs {key}"));
            }
            value
        };
        let host = raw.host.map(|h| h.to_ascii_lowercase());
        let kind = match (raw.kind.as_str(), raw.auth.as_deref()) {
            ("github", Some("gh")) => {
                let user = raw.user.filter(|user| {
                    let valid = valid_github_login(user);
                    if !valid {
                        self.problem(
                            format!("{loc}.user"),
                            format!(
                                "{user:?} is not a GitHub login (letters, digits and single hyphens; \
                                 gh auth status lists yours)"
                            ),
                        );
                    }
                    valid
                });
                Some(SourceKind::GithubGh { host: host.unwrap_or_else(github_host), user })
            }
            ("github", Some("pat")) => {
                let token = require(self, "token", raw.token);
                let token = token.and_then(|t| self.secret_ref(format!("{loc}.token"), &t));
                token.map(|token| SourceKind::GithubPat { host: host.unwrap_or_else(github_host), token })
            }
            ("github", Some("app")) => {
                let host = host.unwrap_or_else(github_host);
                let api_url = raw
                    .api_url
                    .map_or_else(|| default_api_url(&host), |url| url.trim_end_matches('/').to_owned());
                let app_id = raw.app_id;
                if app_id.is_none() {
                    self.problem(format!("{loc}.app_id"), format!("{label} needs app_id"));
                }
                let max_permissions = raw.max_permissions;
                if max_permissions.is_none() {
                    self.problem(
                        format!("{loc}.max_permissions"),
                        format!("{label} needs max_permissions, e.g. {{ contents = \"read\" }}"),
                    );
                }
                let key = require(self, "private_key", raw.private_key);
                let key = key.and_then(|k| self.secret_ref(format!("{loc}.private_key"), &k));
                match (app_id, key, max_permissions) {
                    (Some(app_id), Some(private_key), Some(max_permissions)) => {
                        Some(SourceKind::GithubApp { host, api_url, app_id, private_key, max_permissions })
                    }
                    _ => None,
                }
            }
            (kind, _) if kind != "helper" => {
                if host.is_none() {
                    self.problem(format!("{loc}.host"), format!("{label} needs host"));
                }
                let token = require(self, "token", raw.token);
                let token = token.and_then(|t| self.secret_ref(format!("{loc}.token"), &t));
                match (host, token) {
                    (Some(host), Some(token)) if kind == "gitlab" => {
                        Some(SourceKind::GitlabToken { host, token })
                    }
                    (Some(host), Some(token)) => Some(SourceKind::ForgejoToken { host, token }),
                    _ => None,
                }
            }
            _ => require(self, "helper", raw.helper).map(|helper| SourceKind::Helper { helper }),
        };
        kind.filter(|_| ok)
    }

    /// `gpg`: the operations, and with the table form the keygrips (upper case, each
    /// once).
    fn gpg(&mut self, loc: &str, raw: Option<toml::Value>) -> (GpgPolicy, GpgConfirm) {
        let (allow, keys, confirm, at) = match raw {
            None => (Vec::new(), None, None, format!("{loc}.gpg")),
            Some(value @ toml::Value::Array(_)) => match value.try_into::<Vec<String>>() {
                Ok(allow) => (allow, None, None, format!("{loc}.gpg")),
                Err(_) => {
                    self.problem(format!("{loc}.gpg"), "gpg must be a list of \"sign\" and \"decrypt\"");
                    return (GpgPolicy::default(), GpgConfirm::default());
                }
            },
            Some(value @ toml::Value::Table(_)) => {
                let table: RawGpgTable = match value.try_into() {
                    Ok(table) => table,
                    Err(error) => {
                        self.problem(format!("{loc}.gpg"), error.message().to_owned());
                        return (GpgPolicy::default(), GpgConfirm::default());
                    }
                };
                if table.allow.is_none() {
                    self.problem(
                        format!("{loc}.gpg.allow"),
                        "gpg needs allow: [\"sign\"], [\"decrypt\"] or both (credential-bridge-ctl profile gpg add \
                         PROFILE sign|decrypt sets it)",
                    );
                }
                (table.allow.unwrap_or_default(), table.keys, table.confirm, format!("{loc}.gpg.allow"))
            }
            Some(_) => {
                self.problem(
                    format!("{loc}.gpg"),
                    "gpg must be [\"sign\", \"decrypt\"] or { allow = [...], keys = [...] }",
                );
                return (GpgPolicy::default(), GpgConfirm::default());
            }
        };
        let mut gpg = GpgPolicy::default();
        for word in allow {
            match word.as_str() {
                "sign" => gpg.sign = true,
                "decrypt" => gpg.decrypt = true,
                other => self.problem(
                    at.clone(),
                    format!("unknown gpg operation {other:?}: expected \"sign\" or \"decrypt\""),
                ),
            }
        }
        if let Some(texts) = keys {
            let mut keygrips: Vec<String> = Vec::new();
            for text in texts {
                match parse_keygrip(&text) {
                    Some(keygrip) if !keygrips.contains(&keygrip) => keygrips.push(keygrip),
                    Some(_) => {}
                    None => self.problem(
                        format!("{loc}.gpg.keys"),
                        format!(
                            "{text:?} is not a keygrip: 40 hex digits, as gpg -K --with-keygrip shows \
                             (credential-bridge-ctl profile gpg key add also takes fingerprints, \
                             key IDs and e-mail addresses)"
                        ),
                    ),
                }
            }
            if keygrips.is_empty() {
                self.problem(
                    format!("{loc}.gpg.keys"),
                    "keys = [] allows no key: leave keys out for every key, or allow nothing",
                );
            }
            gpg.keys = Some(keygrips);
        }
        let gpg_confirm = confirm.map_or_else(GpgConfirm::default, |value| self.gpg_confirm(loc, value));
        gpg.confirm_sign = gpg.sign && gpg_confirm.sign != Confirm::Never;
        gpg.confirm_decrypt = gpg.decrypt && gpg_confirm.decrypt != Confirm::Never;
        (gpg, gpg_confirm)
    }

    /// `gpg.confirm`: one value for both operations, or `{ sign, decrypt }` (a missing
    /// one is `"never"`).
    fn gpg_confirm(&mut self, loc: &str, value: toml::Value) -> GpgConfirm {
        let at = format!("{loc}.gpg.confirm");
        match value {
            toml::Value::String(text) => {
                let confirm = self.confirm(&at, &text, Confirm::Never);
                GpgConfirm { sign: confirm, decrypt: confirm }
            }
            value @ toml::Value::Table(_) => match value.try_into::<RawGpgConfirm>() {
                Ok(raw) => GpgConfirm {
                    sign: raw.sign.map_or(Confirm::Never, |text| {
                        self.confirm(&format!("{at}.sign"), &text, Confirm::Never)
                    }),
                    decrypt: raw.decrypt.map_or(Confirm::Never, |text| {
                        self.confirm(&format!("{at}.decrypt"), &text, Confirm::Never)
                    }),
                },
                Err(error) => {
                    self.problem(at, error.message().to_owned());
                    GpgConfirm::default()
                }
            },
            _ => {
                self.problem(
                    at,
                    "confirm must be \"always\", \"never\", a duration, or { sign = …, decrypt = … }",
                );
                GpgConfirm::default()
            }
        }
    }

    /// A token `confirm` of a source or rule at `at`; `None` after recording a problem.
    fn token_confirm(&mut self, at: &str, value: toml::Value) -> Option<TokenConfirm> {
        match value {
            toml::Value::String(text) => {
                let before = self.problems.len();
                let confirm = self.confirm(at, &text, Confirm::Never);
                (self.problems.len() == before).then_some(TokenConfirm { confirm, remember: Remember::Repo })
            }
            value @ toml::Value::Table(_) => {
                let raw: RawTokenConfirm = match value.try_into() {
                    Ok(raw) => raw,
                    Err(error) => {
                        self.problem(at, error.message().to_owned());
                        return None;
                    }
                };
                let remember = match raw.remember.as_deref() {
                    None | Some("repo") => Remember::Repo,
                    Some("owner") => Remember::Owner,
                    Some("rule") => Remember::Rule,
                    Some(other) => {
                        self.problem(
                            format!("{at}.remember"),
                            format!("unknown remember {other:?}: expected \"repo\", \"owner\" or \"rule\""),
                        );
                        return None;
                    }
                };
                let Some(text) = raw.duration else {
                    self.problem(
                        format!("{at}.for"),
                        "confirm needs for: how long an approval holds, e.g. \"8h\"",
                    );
                    return None;
                };
                let before = self.problems.len();
                let confirm = self.confirm(&format!("{at}.for"), &text, Confirm::Never);
                if self.problems.len() != before {
                    return None;
                }
                if !matches!(confirm, Confirm::Remember(_)) {
                    self.problem(
                        format!("{at}.for"),
                        format!(
                            "for = {text:?} remembers nothing, so remember has no meaning: write confirm = \"{text}\""
                        ),
                    );
                    return None;
                }
                Some(TokenConfirm { confirm, remember })
            }
            _ => {
                self.problem(
                    at,
                    "confirm must be \"always\", \"never\", a duration, or { for = …, remember = … }",
                );
                None
            }
        }
    }

    /// One entry of `ssh.keys` at `at`: a string, or a table with `key` or `upstream`
    /// and an optional `confirm`. `None` after recording a problem.
    fn key_item(&mut self, at: &str, value: toml::Value) -> Option<(KeyEntry, Option<Confirm>)> {
        match value {
            toml::Value::String(text) => match KeyEntry::parse(&text) {
                Ok(entry) => Some((entry, None)),
                Err(message) => {
                    self.problem(at, message);
                    None
                }
            },
            value @ toml::Value::Table(_) => {
                let raw: RawKeyTable = match value.try_into() {
                    Ok(raw) => raw,
                    Err(error) => {
                        self.problem(at, error.message().to_owned());
                        return None;
                    }
                };
                let entry = match (raw.key, raw.upstream) {
                    (Some(key), None) => match KeyEntry::parse(&key) {
                        Ok(entry @ KeyEntry::Key(_)) => entry,
                        Ok(KeyEntry::Upstream(_)) => {
                            self.problem(
                                format!("{at}.key"),
                                format!("{key:?} is no SHA256 fingerprint or public key line; an upstream goes in upstream ="),
                            );
                            return None;
                        }
                        Err(message) => {
                            self.problem(format!("{at}.key"), message);
                            return None;
                        }
                    },
                    // As in the string form: trimmed, and no fingerprint or key line.
                    (None, Some(upstream)) => match KeyEntry::parse(&upstream) {
                        Ok(entry @ KeyEntry::Upstream(_)) => entry,
                        _ => {
                            self.problem(
                                format!("{at}.upstream"),
                                format!("{upstream:?} is no upstream name; a single key goes in key ="),
                            );
                            return None;
                        }
                    },
                    _ => {
                        self.problem(
                            at,
                            "a keys entry needs exactly one of key = \"SHA256:…\" and upstream = \"NAME\"",
                        );
                        return None;
                    }
                };
                let confirm =
                    raw.confirm.map(|text| self.confirm(&format!("{at}.confirm"), &text, Confirm::Never));
                Some((entry, confirm))
            }
            _ => {
                self.problem(at, "a keys entry is a string or { key|upstream = …, confirm = … }");
                None
            }
        }
    }

    /// The profile `name`; what `raw` leaves out comes from `defaults` (`ssh`, `hops`,
    /// and `confirm` for a written `ssh`, `"never"` without a default `ssh`).
    fn profile(&mut self, name: &str, raw: RawProfile, defaults: &Profile) -> Profile {
        let loc = format!("profile.{name}");
        let default_confirm = defaults.ssh.as_ref().map_or(Confirm::Never, |ssh| ssh.confirm);
        let ssh = match raw.ssh {
            None => defaults.ssh.clone(),
            Some(ssh) => {
                let mut entry_confirm: Vec<(KeyEntry, Confirm)> = Vec::new();
                let keys = match ssh.keys {
                    Some(RawKeys::Word(word)) if word == "all" => KeySelection::All,
                    Some(RawKeys::Word(word)) => {
                        self.problem(
                            format!("{loc}.ssh.keys"),
                            format!(
                                "keys must be \"all\" or a list of upstream names and SHA256 \
                                 fingerprints, not {word:?}"
                            ),
                        );
                        KeySelection::List(Vec::new())
                    }
                    Some(RawKeys::List(values)) => {
                        let mut entries: Vec<KeyEntry> = Vec::new();
                        for (index, value) in values.into_iter().enumerate() {
                            let at = format!("{loc}.ssh.keys[{index}]");
                            let Some((entry, confirm)) = self.key_item(&at, value) else { continue };
                            if let Some(confirm) = confirm {
                                if entry_confirm.iter().any(|(known, _)| *known == entry) {
                                    self.problem(at, format!("{entry} has a confirm of its own twice"));
                                    continue;
                                }
                                entry_confirm.push((entry.clone(), confirm));
                            }
                            if !entries.contains(&entry) {
                                entries.push(entry);
                            }
                        }
                        KeySelection::List(entries)
                    }
                    None => {
                        self.problem(
                            format!("{loc}.ssh.keys"),
                            "ssh needs keys: \"all\", a list of upstream names and SHA256 \
                             fingerprints, or [] for none",
                        );
                        KeySelection::List(Vec::new())
                    }
                };
                let confirm = match ssh.confirm {
                    None => default_confirm,
                    Some(text) => self.confirm(&format!("{loc}.ssh.confirm"), &text, default_confirm),
                };
                Some(SshPolicy { keys, confirm, entry_confirm })
            }
        };
        let (gpg, gpg_confirm) = self.gpg(&loc, raw.gpg);
        let defaults = defaults.hops;
        let hops = match raw.hops {
            None => defaults,
            Some(h) => Hops {
                ssh: h.ssh.unwrap_or(defaults.ssh),
                git: h.git.unwrap_or(defaults.git),
                gpg: h.gpg.unwrap_or(defaults.gpg),
                confirm: match h.confirm.as_deref() {
                    None => defaults.confirm,
                    Some("separate") => HopConfirm::Separate,
                    Some("shared") => HopConfirm::Shared,
                    Some(other) => {
                        self.problem(
                            format!("{loc}.hops.confirm"),
                            format!("unknown hops.confirm {other:?}: expected \"separate\" or \"shared\""),
                        );
                        defaults.confirm
                    }
                },
            },
        };
        let signing = raw.signing.and_then(|word| match word.as_str() {
            "ssh" => Some(Signing::Ssh),
            other => {
                self.problem(
                    format!("{loc}.signing"),
                    format!("unknown signing {other:?}: expected \"ssh\""),
                );
                None
            }
        });
        let git = raw
            .git
            .into_iter()
            .enumerate()
            .map(|(i, rule)| {
                let url = UrlPattern::parse(&rule.url).unwrap_or_else(|err| {
                    self.problem(format!("{loc}.git[{i}].url"), err.to_string());
                    UrlPattern::unparsed(&rule.url)
                });
                let confirm = rule
                    .confirm
                    .and_then(|value| self.token_confirm(&format!("{loc}.git[{i}].confirm"), value));
                GitRule { url, source: rule.source, permissions: rule.permissions, per: rule.per, confirm }
            })
            .collect();
        Profile { name: name.to_owned(), ssh, gpg, gpg_confirm, hops, signing, git }
    }

    /// `confirm`: `"always"`, `"never"` or a duration; `fallback` after recording a
    /// problem.
    fn confirm(&mut self, location: &str, text: &str, fallback: Confirm) -> Confirm {
        match text {
            "always" => Confirm::Always,
            "never" => Confirm::Never,
            _ => match parse_duration(text) {
                Ok(duration) => Confirm::Remember(duration),
                Err(_) => {
                    self.problem(
                        location,
                        format!(
                            "invalid confirm {text:?}: expected \"always\", \"never\" or a duration \
                             such as \"8h\" or \"1h30m\" (at most 365d)"
                        ),
                    );
                    fallback
                }
            },
        }
    }

    fn server(&mut self, name: &str, raw: RawServer) -> Server {
        let loc = format!("server.{name}");
        let keys = match (raw.known_host, raw.host_keys) {
            (Some(_), Some(_)) => {
                self.problem(
                    &loc,
                    "known_host and host_keys exclude each other: follow known_hosts (known_host) or pin \
                     keys (host_keys), not both",
                );
                ServerKeys::Pinned(Vec::new())
            }
            (None, None) => {
                self.problem(
                    &loc,
                    "needs known_host (the server's name in known_hosts) or host_keys (pinned keys); \
                     run credential-bridge-ctl server add",
                );
                ServerKeys::Pinned(Vec::new())
            }
            (Some(known_host), None) => {
                let files = match raw.known_hosts_files {
                    Some(files) => files.iter().map(|file| self.path(file)).collect(),
                    None => known_hosts::default_files(&self.paths.home),
                };
                // ssh lowercases the name before it looks it up or hashes it.
                ServerKeys::KnownHost(KnownHost { name: known_host.to_ascii_lowercase(), files })
            }
            (None, Some(host_keys)) => {
                if raw.known_hosts_files.is_some() {
                    self.problem(
                        format!("{loc}.known_hosts_files"),
                        "known_hosts_files needs known_host; pinned host_keys read no known_hosts file",
                    );
                }
                let keys = host_keys
                    .iter()
                    .enumerate()
                    .filter_map(|(i, text)| match ssh_key::PublicKey::from_openssh(text) {
                        Ok(key) => Some(key),
                        Err(err) => {
                            self.problem(
                                format!("{loc}.host_keys[{i}]"),
                                format!("not a public key in OpenSSH format (\"ssh-ed25519 AAAA…\"): {err}"),
                            );
                            None
                        }
                    })
                    .collect();
                ServerKeys::Pinned(keys)
            }
        };
        Server { name: name.to_owned(), keys, profile: raw.profile, git_config: raw.git_config }
    }
}

fn github_host() -> String {
    GITHUB_HOST.to_owned()
}

/// `https://api.github.com` for github.com, else the GitHub Enterprise layout.
fn default_api_url(host: &str) -> String {
    if host == GITHUB_HOST { "https://api.github.com".to_owned() } else { format!("https://{host}/api/v3") }
}

#[cfg(test)]
mod tests;
