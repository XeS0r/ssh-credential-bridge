//! The accounts gh is logged in to, for `init`, `check` and `source add`
//! (`gh auth status --hostname <host> --json hosts`). Only logins and which one is
//! active are read, never a token.

use std::process::{Command, Stdio};

use super::in_path;

/// One gh account on a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GhAccount {
    /// The GitHub login.
    pub login: String,
    /// Whether gh uses it for the host now (`gh auth switch` changes it).
    pub active: bool,
}

/// The accounts gh has for `host`, the active one first. `None` if gh is missing, has
/// no account there, or is too old for `--json hosts` (gh 2.40 brought several accounts
/// per host).
pub(crate) fn gh_accounts(host: &str) -> Option<Vec<GhAccount>> {
    let json = auth_status(Some(host))?;
    parse_accounts(&json, host).filter(|accounts| !accounts.is_empty())
}

/// The accounts gh has on every host, as `(host, account)`: github.com first, then the
/// other hosts by name, the active account of each host first. `None` if gh is missing,
/// has no account, or is too old for `--json hosts`.
pub(crate) fn all_gh_accounts() -> Option<Vec<(String, GhAccount)>> {
    let json = auth_status(None)?;
    parse_all_accounts(&json).filter(|accounts| !accounts.is_empty())
}

/// The output of `gh auth status --json hosts`, for `host` or every host; `None` if gh
/// is missing or fails.
///
/// `--no-refresh` keeps gh from refreshing an expiring token just for listing (a refresh
/// is gh's business when the token is used). gh before 2.103 does not know the flag and
/// fails on it; it has no expiring tokens either, so it is asked again without.
fn auth_status(host: Option<&str>) -> Option<String> {
    if !in_path("gh") {
        return None;
    }
    let run = |no_refresh: bool| {
        let mut command = Command::new("gh");
        command.args(["auth", "status"]);
        if no_refresh {
            command.arg("--no-refresh");
        }
        command.args(["--json", "hosts"]);
        if let Some(host) = host {
            command.arg(format!("--hostname={host}"));
        }
        command
            .env("GH_NO_UPDATE_NOTIFIER", "1")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
    };
    run(true).or_else(|| run(false))
}

/// [`all_gh_accounts`] from the output of `gh auth status --json hosts`.
pub(crate) fn parse_all_accounts(json: &str) -> Option<Vec<(String, GhAccount)>> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let mut hosts: Vec<&String> = value.get("hosts")?.as_object()?.keys().collect();
    hosts.sort_by_key(|host| (host.as_str() != "github.com", host.to_ascii_lowercase()));
    let mut all = Vec::new();
    for host in hosts {
        for account in parse_accounts(json, host)? {
            all.push((host.clone(), account));
        }
    }
    Some(all)
}

/// The accounts for `host` in the output of `gh auth status --json hosts`: every entry
/// with a login, whatever its `state` (a network error says nothing about the account),
/// the active one first. `None` if the text is no such JSON.
pub(crate) fn parse_accounts(json: &str, host: &str) -> Option<Vec<GhAccount>> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let entries = value.get("hosts")?.as_object()?;
    let mut accounts: Vec<GhAccount> = entries
        .get(host)
        .and_then(serde_json::Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|entry| {
                    let login = entry.get("login")?.as_str()?.to_owned();
                    let active = entry.get("active").and_then(serde_json::Value::as_bool).unwrap_or(false);
                    Some(GhAccount { login, active })
                })
                .collect()
        })
        .unwrap_or_default();
    accounts.sort_by_key(|account| !account.active);
    accounts.dedup_by(|a, b| a.login == b.login);
    Some(accounts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gh_auth_status_json() {
        // As gh 2.105 prints it (with errors from a host that cannot be reached).
        let json = r#"{"hosts":{"github.com":[
            {"state":"error","error":"lookup failed","active":false,"host":"github.com","login":"andre","tokenSource":"keyring","gitProtocol":"https"},
            {"state":"success","active":true,"host":"github.com","login":"andre-work","tokenSource":"keyring","gitProtocol":"https"}
        ],"ghe.example.com":[{"state":"success","active":true,"host":"ghe.example.com","login":"aw"}]}}"#;
        let accounts = parse_accounts(json, "github.com").unwrap();
        assert_eq!(
            accounts,
            [
                GhAccount { login: "andre-work".into(), active: true },
                GhAccount { login: "andre".into(), active: false }
            ]
        );
        assert_eq!(parse_accounts(json, "ghe.example.com").unwrap().len(), 1);
        assert_eq!(parse_accounts(json, "other.example").unwrap(), []);
        assert_eq!(parse_accounts(r#"{"hosts":{}}"#, "github.com").unwrap(), []);
        assert_eq!(parse_accounts("not json", "github.com"), None);
        let all: Vec<(String, String)> = parse_all_accounts(json)
            .unwrap()
            .into_iter()
            .map(|(host, account)| (host, account.login))
            .collect();
        assert_eq!(
            all,
            [
                ("github.com".to_owned(), "andre-work".to_owned()),
                ("github.com".to_owned(), "andre".to_owned()),
                ("ghe.example.com".to_owned(), "aw".to_owned())
            ]
        );
        let later = r#"{"hosts":{"b.example":[{"login":"x","active":true}],"a.example":[{"login":"y","active":true}]}}"#;
        let order: Vec<String> =
            parse_all_accounts(later).unwrap().into_iter().map(|(host, _)| host).collect();
        assert_eq!(order, ["a.example", "b.example"]);
        assert_eq!(parse_all_accounts("[]"), None);
    }
}
