//! The worker-side state machine for one tunnel: filters client units and pairs them
//! with server turns.

use crate::GpgError;
use crate::GpgPolicy;
use crate::assuan::{
    ClientLine, ERR_FORBIDDEN, ERR_NO_SECRET_KEY, ERR_NOT_FOUND, NO_SECRET_KEY_TEXT, NOT_FOUND_TEXT,
    err_line, ok_line, parse_client_line,
};
use crate::filter::{DenyReason, Verdict, check_command};
use crate::framing::{Turn, TurnEnd};
use crate::keys::{ListAnswer, filter_list, leading_list, listed, parse_keygrip, wants_list, words};
pub use credential_bridge_proto::ipc::gpg::GpgOperation;

/// Where the tunnel is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Waiting for gpg-agent's greeting.
    Greeting,
    /// Waiting for a client command.
    Idle,
    /// A command was forwarded; waiting for its turn.
    AwaitingTurn,
    /// The last turn ended with `INQUIRE`; waiting for the inquiry answer.
    Inquiring,
    /// `BYE` was sent or an error ended the tunnel.
    Closed,
}

/// What to do with a client unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnitAction {
    /// Write these bytes to gpg-agent, then collect a turn. Wiped when dropped: an
    /// inquiry answer may hold a secret.
    Forward(zeroize::Zeroizing<Vec<u8>>),
    /// Do not contact gpg-agent; send these bytes back as the turn (`OK` for an option
    /// answered locally).
    Reply(Vec<u8>),
    /// The filter denied the command: send these bytes (its `ERR` line) back as the turn.
    Deny(Vec<u8>),
    /// The command needs an approval first (`confirm`); nothing goes to gpg-agent. Send
    /// the unit again with `approved` ([`FilterSession::client_unit_approved`]) or
    /// answer it yourself.
    NeedsApproval {
        /// The operation.
        operation: GpgOperation,
        /// The keygrip selected with `SIGKEY`/`SETKEY` in this connection, if any.
        keygrip: Option<String>,
    },
}

/// The verb of a command unit as the audit log shows it, upper case. `None` for an
/// inquiry answer or anything that is not a command line. Parsed with
/// [`parse_client_line`], as the filter parses it, so the verb is a short word of ASCII
/// letters, digits, `_` and `-`.
pub fn command_verb(unit: &[u8]) -> Option<String> {
    let line = unit.split(|&b| b == b'\n').next()?;
    match parse_client_line(line).ok()? {
        ClientLine::Command { verb, .. } => Some(verb.to_ascii_uppercase()),
        _ => None,
    }
}

/// What a key list makes of an allowed command.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyRule {
    /// Forward it as it is.
    Forward,
    /// Forward this line instead (`HAVEKEY` with only the listed keys).
    Rewrite(Vec<u8>),
    /// Answer as gpg-agent answers `HAVEKEY` for a key it does not hold.
    NoSecretKey,
    /// Answer as gpg-agent answers `KEYINFO` for a key it does not hold.
    NotFound,
    /// Deny it ([`DenyReason::KeyNotPermitted`]).
    Deny,
    /// Deny it ([`DenyReason::MalformedKey`]).
    Malformed,
}

/// One tunnel's filter state.
#[derive(Debug, Clone)]
pub struct FilterSession {
    /// The profile's rights.
    policy: GpgPolicy,
    /// Current state.
    state: SessionState,
    /// Whether the forwarded command is `BYE`, so its `OK` closes the tunnel.
    bye_pending: bool,
    /// With `keys`: the listed key gpg-agent accepted with `SIGKEY`/`SETKEY`; `PKSIGN`
    /// and `PKDECRYPT` need one.
    selected: Option<String>,
    /// The key selection the forwarded command makes once gpg-agent answers `OK`
    /// (`Some(None)`: `RESET` clears it).
    selecting: Option<Option<String>>,
    /// The list answer of the forwarded command to trim ([`FilterSession::filter_output`]).
    list_answer: Option<ListAnswer>,
    /// The list answer of the last turn, until [`FilterSession::filter_output`] takes it.
    trim: Option<ListAnswer>,
    /// The operation the last unit asked an approval for ([`UnitAction::NeedsApproval`]);
    /// only the next unit may come back approved, and only for that operation.
    asked: Option<GpgOperation>,
}

impl FilterSession {
    /// A new tunnel in state [`SessionState::Greeting`].
    pub fn new(policy: GpgPolicy) -> Self {
        Self {
            policy,
            state: SessionState::Greeting,
            bye_pending: false,
            selected: None,
            selecting: None,
            list_answer: None,
            trim: None,
            asked: None,
        }
    }

    /// Decides on a client unit.
    ///
    /// Errors: [`GpgError::Protocol`] if the unit does not fit the state (a command
    /// while inquiring, data while idle, anything while awaiting a turn or closed).
    pub fn client_unit(&mut self, unit: &[u8]) -> Result<UnitAction, GpgError> {
        self.client_unit_approved(unit, false)
    }

    /// [`FilterSession::client_unit`] for a unit the caller approved after
    /// [`UnitAction::NeedsApproval`]. `approved` counts only for the very next unit
    /// after that answer and only for the same operation; otherwise the unit is asked
    /// for again.
    pub fn client_unit_approved(&mut self, unit: &[u8], approved: bool) -> Result<UnitAction, GpgError> {
        let asked = self.asked.take();
        match self.state {
            SessionState::Idle => self.command_unit(unit, asked.filter(|_| approved)),
            SessionState::Inquiring => self.inquiry_unit(unit),
            SessionState::Greeting => Err(GpgError::Protocol("input before the greeting")),
            SessionState::AwaitingTurn => Err(GpgError::Protocol("input while a reply is pending")),
            SessionState::Closed => Err(GpgError::Protocol("input after the tunnel closed")),
        }
    }

    /// A unit in state [`SessionState::Idle`]: exactly one command line.
    fn command_unit(&mut self, unit: &[u8], approved: Option<GpgOperation>) -> Result<UnitAction, GpgError> {
        let line = unit.strip_suffix(b"\n").ok_or(GpgError::Malformed("unit without final LF"))?;
        if line.contains(&b'\n') {
            return Err(GpgError::Protocol("more than one command in a unit"));
        }
        let ClientLine::Command { verb, args } = parse_client_line(line)? else {
            return Err(GpgError::Protocol("expected a command"));
        };
        let deny = |reason: DenyReason| {
            let verb = verb.to_ascii_uppercase();
            let text = format!("Forbidden <credential-bridge: {verb} {}>", reason.describe());
            Ok(UnitAction::Deny(err_line(ERR_FORBIDDEN, &text)))
        };
        match check_command(&self.policy, verb, args) {
            Verdict::Allow => {
                let mut forward = zeroize::Zeroizing::new(unit.to_vec());
                let keys = self.policy.keys.clone();
                match self.key_rule(keys.as_deref(), verb, args) {
                    KeyRule::Forward => {}
                    KeyRule::Rewrite(line) => forward = zeroize::Zeroizing::new(line),
                    KeyRule::NoSecretKey => {
                        return Ok(UnitAction::Reply(err_line(ERR_NO_SECRET_KEY, NO_SECRET_KEY_TEXT)));
                    }
                    KeyRule::NotFound => {
                        return Ok(UnitAction::Reply(err_line(ERR_NOT_FOUND, NOT_FOUND_TEXT)));
                    }
                    KeyRule::Deny => return deny(DenyReason::KeyNotPermitted),
                    KeyRule::Malformed => return deny(DenyReason::MalformedKey),
                }
                let operation = match verb.to_ascii_uppercase().as_str() {
                    "PKSIGN" if self.policy.confirm_sign => Some(GpgOperation::Sign),
                    "PKDECRYPT" if self.policy.confirm_decrypt => Some(GpgOperation::Decrypt),
                    _ => None,
                };
                if let Some(operation) = operation.filter(|operation| approved != Some(*operation)) {
                    // An approval must name the key: without one selected there is nothing
                    // to show, and a remembered answer would cover any key.
                    let Some(keygrip) = self.selected.clone() else { return deny(DenyReason::NoKeySelected) };
                    self.asked = Some(operation);
                    return Ok(UnitAction::NeedsApproval { operation, keygrip: Some(keygrip) });
                }
                self.bye_pending = verb.eq_ignore_ascii_case("BYE");
                self.state = SessionState::AwaitingTurn;
                Ok(UnitAction::Forward(forward))
            }
            Verdict::AnswerOk => Ok(UnitAction::Reply(ok_line())),
            Verdict::Deny(reason) => deny(reason),
        }
    }

    /// What `keys` makes of an allowed command (without `keys` everything passes); remembers
    /// the key selection (for dialogs as for `keys`) and the list answer it leads to.
    fn key_rule(&mut self, keys: Option<&[String]>, verb: &str, args: &[u8]) -> KeyRule {
        let verb = verb.to_ascii_uppercase();
        if matches!(verb.as_str(), "SIGKEY" | "SETKEY" | "RESET") {
            let mut arguments = words(args);
            let keygrip = match (arguments.next().and_then(parse_keygrip), arguments.next()) {
                (Some(keygrip), None) if verb != "RESET" => Some(keygrip),
                _ => None,
            };
            return match (verb.as_str(), keys) {
                ("RESET", _) => {
                    self.selecting = Some(None);
                    KeyRule::Forward
                }
                // gpg sends the keygrip alone; gpg-agent takes the first word and ignores
                // the rest, so anything else would select a key the bridge cannot name.
                (_, _) if keygrip.is_none() => {
                    self.selected = None;
                    KeyRule::Malformed
                }
                // One argument, the keygrip; anything else selects no listed key.
                (_, Some(keys)) if !keygrip.as_ref().is_some_and(|keygrip| listed(keys, keygrip)) => {
                    self.selected = None;
                    KeyRule::Deny
                }
                _ => {
                    self.selecting = Some(keygrip);
                    KeyRule::Forward
                }
            };
        }
        let Some(keys) = keys else { return KeyRule::Forward };
        match verb.as_str() {
            "PKSIGN" | "PKDECRYPT" if self.selected.is_none() => KeyRule::Deny,
            "HAVEKEY" if wants_list(args) => {
                self.list_answer = Some(ListAnswer::Havekey);
                KeyRule::Forward
            }
            // `HAVEKEY <keygrip>…`: OK if gpg-agent holds any of them; asked only for
            // the listed ones.
            // Without a keygrip gpg-agent answers with its own error.
            "HAVEKEY" if words(args).next().is_none() => KeyRule::Forward,
            "HAVEKEY" => {
                let asked: Vec<String> = words(args).filter_map(parse_keygrip).collect();
                let kept: Vec<&String> = asked.iter().filter(|keygrip| listed(keys, keygrip)).collect();
                if kept.is_empty() {
                    KeyRule::NoSecretKey
                } else if kept.len() == words(args).count() {
                    KeyRule::Forward
                } else {
                    let line = kept.iter().map(|keygrip| keygrip.as_str()).collect::<Vec<_>>().join(" ");
                    KeyRule::Rewrite(format!("HAVEKEY {line}\n").into_bytes())
                }
            }
            // Only a leading `--list` lists; after a keygrip gpg-agent ignores it and
            // answers for that key, which must stay hidden like any other query.
            "KEYINFO" if leading_list(args) => {
                self.list_answer = Some(ListAnswer::Keyinfo);
                KeyRule::Forward
            }
            // gpg-agent takes the first word after the leading options and ignores the
            // rest; a listed key further on must not let a hidden first one through.
            "KEYINFO" => match words(args).find(|word| !word.starts_with(b"--")) {
                Some(word) if parse_keygrip(word).is_some_and(|keygrip| listed(keys, &keygrip)) => {
                    KeyRule::Forward
                }
                Some(_) => KeyRule::NotFound,
                None => KeyRule::Forward,
            },
            _ => KeyRule::Forward,
        }
    }

    /// The bytes of the last turn as the server may see them: with `keys`, a list answer
    /// (`KEYINFO --list`, `HAVEKEY --list`) holds only the listed keys; everything else
    /// is returned as it is.
    ///
    /// Errors: [`GpgError`] for a list answer that does not parse.
    pub fn filter_output(
        &mut self,
        bytes: zeroize::Zeroizing<Vec<u8>>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, GpgError> {
        match (self.trim.take(), &self.policy.keys) {
            (Some(answer), Some(keys)) => filter_list(&bytes, answer, keys),
            _ => Ok(bytes),
        }
    }

    /// A unit in state [`SessionState::Inquiring`]: `D` lines, then `END` or `CAN` as
    /// the last line.
    fn inquiry_unit(&mut self, unit: &[u8]) -> Result<UnitAction, GpgError> {
        let body = unit.strip_suffix(b"\n").ok_or(GpgError::Malformed("unit without final LF"))?;
        let mut lines = body.split(|&b| b == b'\n').peekable();
        while let Some(line) = lines.next() {
            let last = lines.peek().is_none();
            match (parse_client_line(line)?, last) {
                (ClientLine::Data(_), false) => {}
                (ClientLine::End | ClientLine::Cancel, true) => {}
                _ => return Err(GpgError::Protocol("inquiry answer must be D lines and END or CAN")),
            }
        }
        self.state = SessionState::AwaitingTurn;
        Ok(UnitAction::Forward(zeroize::Zeroizing::new(unit.to_vec())))
    }

    /// Records a server turn (the greeting first) and advances the state.
    ///
    /// Errors: [`GpgError::Protocol`] for a turn nobody waits for, or an `INQUIRE` as
    /// the greeting.
    pub fn server_turn(&mut self, turn: &Turn) -> Result<(), GpgError> {
        self.state = match (self.state, turn.end) {
            (SessionState::Greeting, TurnEnd::Ok) => SessionState::Idle,
            (SessionState::Greeting, TurnEnd::Err) => SessionState::Closed,
            (SessionState::Greeting, TurnEnd::Inquire) => {
                self.state = SessionState::Closed;
                return Err(GpgError::Protocol("INQUIRE as greeting"));
            }
            (SessionState::AwaitingTurn, TurnEnd::Inquire) => SessionState::Inquiring,
            (SessionState::AwaitingTurn, TurnEnd::Ok) if self.bye_pending => SessionState::Closed,
            (SessionState::AwaitingTurn, TurnEnd::Ok) => {
                if let Some(selection) = self.selecting.take() {
                    self.selected = selection;
                }
                self.trim = self.list_answer.take();
                SessionState::Idle
            }
            (SessionState::AwaitingTurn, TurnEnd::Err) => SessionState::Idle,
            _ => {
                self.state = SessionState::Closed;
                return Err(GpgError::Protocol("server turn without a pending command"));
            }
        };
        self.bye_pending = false;
        // A command that failed or asks back selects nothing and lists nothing.
        self.selecting = None;
        self.list_answer = None;
        Ok(())
    }

    /// The current state.
    pub fn state(&self) -> SessionState {
        self.state
    }

    /// The policy in force.
    pub fn policy(&self) -> &GpgPolicy {
        &self.policy
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::TurnCollector;

    fn turn(bytes: &[u8]) -> Turn {
        TurnCollector::new().push(bytes).unwrap().unwrap()
    }

    fn open(policy: GpgPolicy) -> FilterSession {
        let mut session = FilterSession::new(policy);
        assert_eq!(session.state(), SessionState::Greeting);
        assert!(session.client_unit(b"NOP\n").is_err());
        session.server_turn(&turn(b"OK Pleased to meet you\n")).unwrap();
        assert_eq!(session.state(), SessionState::Idle);
        session
    }

    const SIGN: GpgPolicy =
        GpgPolicy { sign: true, decrypt: false, keys: None, confirm_sign: false, confirm_decrypt: false };

    #[test]
    fn forwards_allowed_commands() {
        let mut session = open(SIGN);
        let sigkey = format!("SIGKEY {A}\n");
        assert_eq!(
            session.client_unit(sigkey.as_bytes()).unwrap(),
            UnitAction::Forward(sigkey.as_bytes().to_vec().into())
        );
        assert_eq!(session.state(), SessionState::AwaitingTurn);
        assert!(matches!(session.client_unit(b"NOP\n"), Err(GpgError::Protocol(_))));
        session.server_turn(&turn(b"OK\n")).unwrap();
        assert_eq!(session.state(), SessionState::Idle);
        assert_eq!(*session.policy(), SIGN);
    }

    #[test]
    fn denies_locally() {
        let mut session = open(SIGN);
        let UnitAction::Deny(reply) = session.client_unit(b"pkdecrypt\n").unwrap() else { panic!() };
        assert!(reply.starts_with(b"ERR 67109115 Forbidden <credential-bridge: PKDECRYPT not allowed"));
        assert_eq!(session.state(), SessionState::Idle);
        let UnitAction::Deny(reply) = session.client_unit(b"SCD SERIALNO\n").unwrap() else { panic!() };
        assert!(reply.starts_with(b"ERR 67109115 "));
        assert_eq!(session.client_unit(b"OPTION display=:0\n").unwrap(), UnitAction::Reply(b"OK\n".to_vec()));
        assert_eq!(session.state(), SessionState::Idle);
    }

    #[test]
    fn verbs_for_the_audit_log() {
        assert_eq!(command_verb(b"PKSIGN\n").as_deref(), Some("PKSIGN"));
        assert_eq!(command_verb(b"getinfo version\n").as_deref(), Some("GETINFO"));
        // libassuan separates the verb with a tab too.
        assert_eq!(command_verb(b"option\tdisplay=:0\n").as_deref(), Some("OPTION"));
        assert_eq!(command_verb(b"D abc\nEND\n"), None);
        assert_eq!(command_verb(b"END\n"), None);
        assert_eq!(command_verb(b"CAN\n"), None);
        assert_eq!(command_verb(b"# comment\n"), None);
        assert_eq!(command_verb(b"\n"), None);
        // Not a valid verb for the filter either.
        let long = format!("{}\n", "X".repeat(100));
        assert_eq!(command_verb(long.as_bytes()), None);
    }

    #[test]
    fn inquiry_round_trip() {
        let mut session = open(GpgPolicy {
            sign: true,
            decrypt: true,
            keys: None,
            confirm_sign: false,
            confirm_decrypt: false,
        });
        session.client_unit(b"PKDECRYPT\n").unwrap();
        session.server_turn(&turn(b"S INQUIRE_MAXLEN 4096\nINQUIRE CIPHERTEXT\n")).unwrap();
        assert_eq!(session.state(), SessionState::Inquiring);
        assert!(matches!(session.client_unit(b"PKSIGN\n"), Err(GpgError::Protocol(_))));
        assert!(matches!(session.client_unit(b"D x\n"), Err(GpgError::Protocol(_))));
        assert!(matches!(session.client_unit(b"END\nD x\n"), Err(GpgError::Protocol(_))));
        assert!(matches!(session.client_unit(b"D x\nRESET\nEND\n"), Err(GpgError::Protocol(_))));
        let answer = b"D (7:enc-val\nD )\nEND\n";
        assert_eq!(session.client_unit(answer).unwrap(), UnitAction::Forward(answer.to_vec().into()));
        session.server_turn(&turn(b"D (5:value)\nOK\n")).unwrap();
        assert_eq!(session.state(), SessionState::Idle);

        session.client_unit(b"PKSIGN\n").unwrap();
        session.server_turn(&turn(b"INQUIRE PINENTRY_LAUNCHED 1 tty 1.0\n")).unwrap();
        assert_eq!(session.client_unit(b"CAN\n").unwrap(), UnitAction::Forward(b"CAN\n".to_vec().into()));
        session.server_turn(&turn(b"ERR 99 Canceled\n")).unwrap();
        assert_eq!(session.state(), SessionState::Idle);
    }

    const A: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    const B: &str = "89ABCDEF0123456789ABCDEF0123456789ABCDEF";

    fn only_a() -> FilterSession {
        open(GpgPolicy {
            sign: true,
            decrypt: true,
            keys: Some(vec![A.to_owned()]),
            confirm_sign: false,
            confirm_decrypt: false,
        })
    }

    fn forwards(session: &mut FilterSession, unit: &str, answer: &str) {
        assert_eq!(
            session.client_unit(unit.as_bytes()).unwrap(),
            UnitAction::Forward(unit.as_bytes().to_vec().into()),
            "{unit}"
        );
        session.server_turn(&turn(answer.as_bytes())).unwrap();
    }

    fn denied(session: &mut FilterSession, unit: &str) -> String {
        match session.client_unit(unit.as_bytes()).unwrap() {
            UnitAction::Deny(reply) => String::from_utf8(reply).unwrap(),
            other => panic!("{unit}: {other:?}"),
        }
    }

    #[test]
    fn signs_and_decrypts_only_with_listed_keys() {
        let mut session = only_a();
        // No key selected yet: nothing to sign with.
        assert!(denied(&mut session, "PKSIGN\n").contains("PKSIGN key not allowed by the profile"));
        assert!(denied(&mut session, &format!("SIGKEY {B}\n")).contains("SIGKEY key not allowed"));
        assert!(denied(&mut session, "SETKEY nonsense\n").contains("SETKEY needs exactly one keygrip"));
        assert!(denied(&mut session, &format!("SIGKEY {A} {B}\n")).contains("needs exactly one keygrip"));
        // gpg-agent refuses the key: still nothing selected.
        forwards(&mut session, &format!("SIGKEY {}\n", A.to_ascii_lowercase()), "ERR 1 bad\n");
        denied(&mut session, "PKSIGN\n");
        forwards(&mut session, &format!("SIGKEY {A}\n"), "OK\n");
        forwards(&mut session, "PKSIGN\n", "D (sig)\nOK\n");
        forwards(&mut session, &format!("setkey {A}\n"), "OK\n");
        forwards(&mut session, "PKDECRYPT\n", "INQUIRE CIPHERTEXT\n");
        session.client_unit(b"D x\nEND\n").unwrap();
        session.server_turn(&turn(b"D (5:value)\nOK\n")).unwrap();
        // An unlisted key unselects; so does RESET.
        denied(&mut session, &format!("SIGKEY {B}\n"));
        denied(&mut session, "PKSIGN\n");
        forwards(&mut session, &format!("SIGKEY {A}\n"), "OK\n");
        forwards(&mut session, "RESET\n", "OK\n");
        denied(&mut session, "PKDECRYPT\n");
        // Without a key list every key may be used.
        let mut all = open(GpgPolicy {
            sign: true,
            decrypt: false,
            keys: None,
            confirm_sign: false,
            confirm_decrypt: false,
        });
        forwards(&mut all, &format!("SIGKEY {B}\n"), "OK\n");
        forwards(&mut all, "PKSIGN\n", "OK\n");
        forwards(&mut all, "PKSIGN\n", "OK\n");
    }

    #[test]
    fn other_keys_look_missing() {
        let mut session = only_a();
        // As gpg-agent 2.4.8 answers for keys it does not hold.
        let missing = UnitAction::Reply(b"ERR 67108881 No secret key <GPG Agent>\n".to_vec());
        let not_found = UnitAction::Reply(b"ERR 67108891 Not found <GPG Agent>\n".to_vec());
        assert_eq!(session.client_unit(format!("HAVEKEY {B}\n").as_bytes()).unwrap(), missing);
        assert_eq!(session.client_unit(format!("KEYINFO {B}\n").as_bytes()).unwrap(), not_found);
        assert_eq!(session.client_unit(format!("KEYINFO --data {B}\n").as_bytes()).unwrap(), not_found);
        assert_eq!(session.client_unit(b"KEYINFO junk\n").unwrap(), not_found);
        // gpg-agent answers about the first keygrip and ignores the rest.
        assert_eq!(session.client_unit(format!("KEYINFO {B} {A}\n").as_bytes()).unwrap(), not_found);
        // A --list after the keygrip does not list; gpg-agent answers for B alone.
        assert_eq!(session.client_unit(format!("KEYINFO {B} --list\n").as_bytes()).unwrap(), not_found);
        assert_eq!(
            session.client_unit(format!("KEYINFO --data {B} --ssh-list\n").as_bytes()).unwrap(),
            not_found
        );
        assert_eq!(
            session.client_unit(format!("KEYINFO --ssh-fpr {B} {A}\n").as_bytes()).unwrap(),
            not_found
        );
        assert_eq!(session.state(), SessionState::Idle);
        forwards(&mut session, &format!("HAVEKEY {A}\n"), "OK\n");
        forwards(
            &mut session,
            &format!("KEYINFO --ssh-fpr {A}\n"),
            &format!("S KEYINFO {A} D - - - P - - -\nOK\n"),
        );
        // Several keys: asked only for the listed one.
        assert_eq!(
            session.client_unit(format!("HAVEKEY {B} {A}\n").as_bytes()).unwrap(),
            UnitAction::Forward(format!("HAVEKEY {A}\n").into_bytes().into())
        );
        session.server_turn(&turn(b"OK\n")).unwrap();
        // No keygrip at all: gpg-agent's own answer.
        forwards(&mut session, "HAVEKEY\n", "ERR 1 syntax\n");
    }

    #[test]
    fn lists_hold_only_listed_keys() {
        let mut session = only_a();
        forwards(
            &mut session,
            "KEYINFO --list\n",
            &format!("S KEYINFO {A} D - - - P - - -\nS KEYINFO {B} D - - - P - - -\nOK\n"),
        );
        let answer = format!("S KEYINFO {A} D - - - P - - -\nS KEYINFO {B} D - - - P - - -\nOK\n");
        let out = session.filter_output(answer.into_bytes().into()).unwrap();
        assert_eq!(String::from_utf8_lossy(&out), format!("S KEYINFO {A} D - - - P - - -\nOK\n"));
        // Only the turn of the list command is trimmed.
        let other = format!("S KEYINFO {B} x\nOK\n");
        assert_eq!(*session.filter_output(other.clone().into_bytes().into()).unwrap(), other.into_bytes());
        // A failed list command trims nothing later.
        forwards(&mut session, "HAVEKEY --list=1000\n", "ERR 1 no\n");
        forwards(&mut session, "NOP\n", "OK\n");
        let text = format!("S KEYINFO {B} x\nOK\n");
        assert_eq!(*session.filter_output(text.clone().into_bytes().into()).unwrap(), text.into_bytes());
        // Without a key list nothing is trimmed.
        let mut all = open(GpgPolicy {
            sign: true,
            decrypt: false,
            keys: None,
            confirm_sign: false,
            confirm_decrypt: false,
        });
        forwards(&mut all, "KEYINFO --list\n", "OK\n");
        let text = format!("S KEYINFO {B} x\nOK\n");
        assert_eq!(*all.filter_output(text.clone().into_bytes().into()).unwrap(), text.into_bytes());
    }

    #[test]
    fn confirm_asks_before_sign_and_decrypt() {
        let mut session = open(GpgPolicy {
            sign: true,
            decrypt: true,
            keys: None,
            confirm_sign: true,
            confirm_decrypt: false,
        });
        // The selected key is named, also without a key list.
        forwards(&mut session, &format!("SIGKEY {}\n", A.to_ascii_lowercase()), "OK\n");
        let asked = session.client_unit(b"PKSIGN\n").unwrap();
        assert_eq!(
            asked,
            UnitAction::NeedsApproval { operation: GpgOperation::Sign, keygrip: Some(A.to_owned()) }
        );
        assert_eq!(session.state(), SessionState::Idle, "nothing went to gpg-agent");
        assert_eq!(
            session.client_unit_approved(b"PKSIGN\n", true).unwrap(),
            UnitAction::Forward(b"PKSIGN\n".to_vec().into())
        );
        session.server_turn(&turn(b"D sig\nOK\n")).unwrap();
        // An approval holds for the next unit only, and only for the same operation.
        assert!(matches!(
            session.client_unit_approved(b"PKSIGN\n", true).unwrap(),
            UnitAction::NeedsApproval { .. }
        ));
        forwards(&mut session, "NOP\n", "OK\n");
        assert!(matches!(
            session.client_unit_approved(b"PKSIGN\n", true).unwrap(),
            UnitAction::NeedsApproval { .. }
        ));
        // PKDECRYPT needs none here.
        forwards(&mut session, "PKDECRYPT\n", "OK\n");
        // RESET clears the selected key: without one there is nothing to approve.
        forwards(&mut session, "RESET\n", "OK\n");
        assert!(
            denied(&mut session, "PKSIGN\n")
                .contains("PKSIGN needs a key selected with SIGKEY or SETKEY first")
        );
        // gpg-agent would take the first word of `SIGKEY <grip> extra` and select a key
        // the bridge cannot name: refused also without a key list, and it unselects.
        forwards(&mut session, &format!("SIGKEY {A}\n"), "OK\n");
        assert!(
            denied(&mut session, &format!("SIGKEY {B} extra\n")).contains("SIGKEY needs exactly one keygrip")
        );
        assert!(denied(&mut session, &format!("SIGKEY {B}\textra\n")).contains("needs exactly one keygrip"));
        assert!(denied(&mut session, "PKSIGN\n").contains("needs a key selected"));
        // A denied command is never asked for: the key list comes first.
        let mut listed = open(GpgPolicy {
            sign: true,
            decrypt: true,
            keys: Some(vec![A.to_owned()]),
            confirm_sign: true,
            confirm_decrypt: true,
        });
        assert!(matches!(listed.client_unit(b"PKDECRYPT\n").unwrap(), UnitAction::Deny(_)));
        forwards(&mut listed, &format!("SETKEY {A}\n"), "OK\n");
        assert_eq!(
            listed.client_unit(b"PKDECRYPT\n").unwrap(),
            UnitAction::NeedsApproval { operation: GpgOperation::Decrypt, keygrip: Some(A.to_owned()) }
        );
        // An approval for decrypt does not carry over to sign.
        assert!(matches!(
            listed.client_unit_approved(b"PKSIGN\n", true).unwrap(),
            UnitAction::NeedsApproval { operation: GpgOperation::Sign, .. }
        ));
    }

    #[test]
    fn rejects_bad_units() {
        let mut session = open(SIGN);
        for unit in [b"RESET".as_slice(), b"RESET\nNOP\n", b"D x\n", b"END\n", b"\n", b"# c\n"] {
            assert!(session.client_unit(unit).is_err(), "{unit:?}");
            assert_eq!(session.state(), SessionState::Idle);
        }
    }

    #[test]
    fn bye_closes() {
        let mut session = open(SIGN);
        session.client_unit(b"BYE\n").unwrap();
        session.server_turn(&turn(b"OK closing connection\n")).unwrap();
        assert_eq!(session.state(), SessionState::Closed);
        assert!(session.client_unit(b"NOP\n").is_err());
    }

    #[test]
    fn unexpected_turns() {
        let mut session = open(SIGN);
        assert!(session.server_turn(&turn(b"OK\n")).is_err());
        assert_eq!(session.state(), SessionState::Closed);

        let mut session = FilterSession::new(SIGN);
        session.server_turn(&turn(b"ERR 1 no\n")).unwrap();
        assert_eq!(session.state(), SessionState::Closed);

        let mut session = FilterSession::new(SIGN);
        assert!(session.server_turn(&turn(b"INQUIRE X\n")).is_err());
    }
}
