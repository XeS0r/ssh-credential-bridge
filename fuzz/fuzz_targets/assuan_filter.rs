//! The gpg tunnel as a server drives it: Assuan lines from the shim, the command filter,
//! the shim's framer and the worker's filter session, with gpg-agent's turns mixed in.
//!
//! Input: the first byte selects the policy (bit 2: a key list of two keygrips; bits 3
//! and 4: confirm for sign and decrypt, approved when bit 5 is set); the rest
//! is split at `0xFF` into chunks
//! that alternate between bytes from the server (client side of Assuan) and bytes from
//! gpg-agent (server side).
#![no_main]

use credential_bridge_gpg::GpgPolicy;
use credential_bridge_gpg::assuan::{ClientLine, parse_client_line, parse_server_line, unescape_data};
use credential_bridge_gpg::filter::{Verdict, check_command};
use credential_bridge_gpg::framing::{ClientFramer, Turn, TurnCollector, TurnEnd};
use credential_bridge_gpg::session::{FilterSession, SessionState, UnitAction};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&first, rest)) = data.split_first() else { return };
    let keys = (first & 4 != 0).then(|| {
        vec!["0123456789ABCDEF0123456789ABCDEF01234567".to_owned(), "FEDCBA9876543210FEDCBA9876543210FEDCBA98".to_owned()]
    });
    let approve = first & 32 != 0;
    let policy = GpgPolicy { sign: first & 1 != 0, decrypt: first & 2 != 0, keys, confirm_sign: first & 8 != 0, confirm_decrypt: first & 16 != 0 };

    // The parsers on their own, line by line.
    for line in rest.split(|&b| b == b'\n') {
        if let Ok(ClientLine::Command { verb, args }) = parse_client_line(line) {
            let _ = check_command(&policy, verb, args);
        }
        if let Ok(ClientLine::Data(data)) = parse_client_line(line) {
            let _ = unescape_data(data);
        }
        let _ = parse_server_line(line);
    }
    let _ = Turn::parse(rest);

    // A whole tunnel: framer (shim) → session (worker) ← collector (gpg-agent).
    let mut framer = ClientFramer::new();
    let mut session = FilterSession::new(policy.clone());
    let mut collector = TurnCollector::new();
    for (index, chunk) in rest.split(|&b| b == 0xFF).enumerate() {
        if index % 2 == 1 {
            // gpg-agent's side: the greeting first, then answers.
            let Ok(Some(turn)) = collector.push(chunk) else { continue };
            if session.server_turn(&turn).is_err() {
                return;
            }
            let end = turn.end;
            // A trimmed list answer is still a valid turn with the same end.
            if let Ok(bytes) = session.filter_output(turn.bytes) {
                let trimmed = Turn::parse(&bytes).expect("a trimmed answer parses");
                assert_eq!(trimmed.end, end);
            }
            framer.turn_ended(end == TurnEnd::Inquire);
            continue;
        }
        if framer.push(chunk).is_err() {
            return;
        }
        while let Ok(Some(unit)) = framer.next_unit() {
            let before = session.state();
            let mut action = session.client_unit(&unit);
            // The core asks; on an approval it sends the same unit again.
            if approve && matches!(action, Ok(UnitAction::NeedsApproval { .. })) {
                action = session.client_unit_approved(&unit, true);
                assert!(!matches!(action, Ok(UnitAction::NeedsApproval { .. })), "an approval is taken once");
            }
            match action {
                Ok(UnitAction::Forward(forwarded)) => {
                    // Units are forwarded unchanged, but for HAVEKEY narrowed to listed keys.
                    let havekey = forwarded.get(..8).is_some_and(|start| start.eq_ignore_ascii_case(b"HAVEKEY "));
                    assert!(*forwarded == *unit || (policy.keys.is_some() && havekey), "units are forwarded unchanged");
                    // Only an allowed command or an inquiry answer reaches gpg-agent.
                    if before == SessionState::Idle {
                        let line = &forwarded[..forwarded.len() - 1];
                        let Ok(ClientLine::Command { verb, args }) = parse_client_line(line) else {
                            panic!("forwarded a unit that is not a command");
                        };
                        assert_eq!(check_command(&policy, verb, args), Verdict::Allow);
                    } else {
                        assert_eq!(before, SessionState::Inquiring);
                    }
                    break;
                }
                Ok(UnitAction::Reply(_) | UnitAction::Deny(_) | UnitAction::NeedsApproval { .. }) => {
                    framer.turn_ended(false)
                }
                Err(_) => return,
            }
        }
    }
});
