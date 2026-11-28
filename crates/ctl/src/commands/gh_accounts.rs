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
    if !in_path("gh") {
        return None;
    }
    // --no-refresh: only listing; a token refresh is gh's business when it is used.
    let output = Command::new("gh")
        .args(["auth", "status", "--no-refresh", "--json", "hosts"])
        .arg(format!("--hostname={host}"))
        .env("GH_NO_UPDATE_NOTIFIER", "1")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_accounts(&String::from_utf8_lossy(&output.stdout), host).filter(|accounts| !accounts.is_empty())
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
    }
}
