//! Single keys (`gpg = { allow = […], keys = […] }`): which keygrips a server may use and
//! learn about.
//!
//! gpg-agent names keys by keygrip. With a key list the session ([`crate::session`])
//! lets `SIGKEY`/`SETKEY` select only listed keys and `PKSIGN`/`PKDECRYPT` run only with
//! such a key selected; `HAVEKEY` and `KEYINFO` answer for other keys as gpg-agent does
//! for a key it does not hold, and their `--list` forms list only the listed keys
//! ([`filter_list`]). Without a list nothing here applies.

use zeroize::Zeroizing;

use crate::GpgError;
use crate::assuan::{ServerLine, data_lines, parse_server_line, unescape_data};

/// Bytes in a keygrip; `HAVEKEY --list` sends them raw, one after the other.
const KEYGRIP_BYTES: usize = 20;

/// The keygrip in `text`: 40 hex digits, returned upper case. `None` for anything else.
pub fn parse_keygrip(text: &[u8]) -> Option<String> {
    (text.len() == 2 * KEYGRIP_BYTES && text.iter().all(u8::is_ascii_hexdigit))
        .then(|| String::from_utf8_lossy(text).to_ascii_uppercase())
}

/// Whether `keygrip` (upper case) is in `keys`.
pub fn listed(keys: &[String], keygrip: &str) -> bool {
    keys.iter().any(|key| key.eq_ignore_ascii_case(keygrip))
}

/// The words of a command's arguments, split at spaces and tabs as libassuan does.
pub fn words(args: &[u8]) -> impl Iterator<Item = &[u8]> {
    args.split(|&b| b == b' ' || b == b'\t').filter(|word| !word.is_empty())
}

/// Whether the arguments ask for a list: `--list` (also `--list=N`) or, for `KEYINFO`,
/// `--ssh-list`.
pub fn wants_list(args: &[u8]) -> bool {
    words(args).any(is_list_option)
}

/// Like [`wants_list`], but only the leading options count, as `KEYINFO` in gpg-agent
/// reads them: `KEYINFO <keygrip> --list` asks for that one key.
pub fn leading_list(args: &[u8]) -> bool {
    words(args).take_while(|word| word.starts_with(b"--")).any(is_list_option)
}

fn is_list_option(word: &[u8]) -> bool {
    word == b"--list" || word.starts_with(b"--list=") || word == b"--ssh-list"
}

/// Which list answer [`filter_list`] trims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListAnswer {
    /// `KEYINFO --list`: one `S KEYINFO <keygrip> …` line per key, or with `--data` the
    /// same text in `D` lines, one key per text line.
    Keyinfo,
    /// `HAVEKEY --list`: the keygrips as raw bytes in `D` lines.
    Havekey,
}

/// `turn` (a complete answer ending in `OK`) with every key not in `keys` left out.
/// Lines other than `S KEYINFO` and `D` pass unchanged; the data of all `D` lines is
/// joined, trimmed and written as new `D` lines where the first one was.
///
/// Errors: [`GpgError`] for a line that does not parse, or a `HAVEKEY` list whose
/// length is no multiple of a keygrip.
pub fn filter_list(turn: &[u8], answer: ListAnswer, keys: &[String]) -> Result<Zeroizing<Vec<u8>>, GpgError> {
    let mut out = Zeroizing::new(Vec::with_capacity(turn.len()));
    let mut data: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    // Where the new D lines go: after the lines before the first D line.
    let mut data_at = None;
    for line in turn.split_inclusive(|&b| b == b'\n') {
        let text = line.strip_suffix(b"\n").unwrap_or(line);
        match parse_server_line(text)? {
            ServerLine::Data(escaped) => {
                data_at.get_or_insert(out.len());
                data.extend_from_slice(&unescape_data(escaped)?);
            }
            ServerLine::Status { keyword: "KEYINFO", args } => {
                let keygrip = words(args).next().and_then(parse_keygrip);
                if keygrip.is_some_and(|keygrip| listed(keys, &keygrip)) {
                    out.extend_from_slice(line);
                }
            }
            _ => out.extend_from_slice(line),
        }
    }
    let Some(at) = data_at else { return Ok(out) };
    let kept = match answer {
        ListAnswer::Havekey => {
            if !data.len().is_multiple_of(KEYGRIP_BYTES) {
                return Err(GpgError::Protocol("HAVEKEY --list answer is no list of keygrips"));
            }
            let mut kept = Vec::with_capacity(data.len());
            for keygrip in data.chunks(KEYGRIP_BYTES) {
                let hex: String = keygrip.iter().map(|b| format!("{b:02X}")).collect();
                if listed(keys, &hex) {
                    kept.extend_from_slice(keygrip);
                }
            }
            kept
        }
        ListAnswer::Keyinfo => {
            let mut kept = Vec::with_capacity(data.len());
            for line in data.split_inclusive(|&b| b == b'\n') {
                let keygrip = words(line.strip_suffix(b"\n").unwrap_or(line)).next().and_then(parse_keygrip);
                if keygrip.is_some_and(|keygrip| listed(keys, &keygrip)) {
                    kept.extend_from_slice(line);
                }
            }
            kept
        }
    };
    let lines = data_lines(&kept);
    let mut result = Zeroizing::new(Vec::with_capacity(out.len() + lines.len()));
    result.extend_from_slice(&out[..at]);
    result.extend_from_slice(&lines);
    result.extend_from_slice(&out[at..]);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assuan::escape_data;

    const A: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
    const B: &str = "89ABCDEF0123456789ABCDEF0123456789ABCDEF";
    const C: &str = "FEDCBA9876543210FEDCBA9876543210FEDCBA98";

    fn raw(hex: &str) -> Vec<u8> {
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn keygrips_and_list_arguments() {
        assert_eq!(parse_keygrip(A.to_ascii_lowercase().as_bytes()).as_deref(), Some(A));
        assert_eq!(parse_keygrip(&A.as_bytes()[1..]), None);
        assert_eq!(parse_keygrip(b"0123456789ABCDEF0123456789ABCDEF0123456Z"), None);
        assert!(listed(&[A.to_owned()], &A.to_ascii_lowercase()));
        assert!(wants_list(b"--list"));
        assert!(wants_list(b"--data --list=1000"));
        assert!(wants_list(b"--ssh-list"));
        assert!(!wants_list(b"--with-ssh 0123"));
        assert!(leading_list(b"--data --list"));
        assert!(!leading_list(b"0123 --list"));
        assert!(!leading_list(b"--with-ssh 0123 --ssh-list"));
        assert_eq!(words(b"  a\tb  c ").collect::<Vec<_>>(), [b"a".as_slice(), b"b", b"c"]);
    }

    #[test]
    fn keyinfo_lists_only_listed_keys() {
        let keys = [A.to_owned(), C.to_owned()];
        let turn = format!("S KEYINFO {A} D - - - P - - -\nS KEYINFO {B} D - - - P - - -\n# c\nOK\n");
        let out = filter_list(turn.as_bytes(), ListAnswer::Keyinfo, &keys).unwrap();
        assert_eq!(String::from_utf8_lossy(&out), format!("S KEYINFO {A} D - - - P - - -\n# c\nOK\n"));

        // --data: the same text in D lines, split anywhere.
        let text = format!("{A} D - - - P - - -\n{B} D - - - P - - -\n{C} T 1 - - P - - -\n");
        let escaped = escape_data(text.as_bytes());
        let (one, two) = escaped.split_at(30);
        let mut turn = b"D ".to_vec();
        turn.extend_from_slice(one);
        turn.extend_from_slice(b"\nD ");
        turn.extend_from_slice(two);
        turn.extend_from_slice(b"\nOK\n");
        let out = filter_list(&turn, ListAnswer::Keyinfo, &keys).unwrap();
        let expected = format!("{A} D - - - P - - -\n{C} T 1 - - P - - -\n");
        let mut want = data_lines(expected.as_bytes());
        want.extend_from_slice(b"OK\n");
        assert_eq!(*out, want);
    }

    #[test]
    fn havekey_lists_only_listed_keys() {
        let mut data = raw(A);
        data.extend(raw(B));
        data.extend(raw(C));
        let mut turn = data_lines(&data);
        turn.extend_from_slice(b"OK\n");
        let out = filter_list(&turn, ListAnswer::Havekey, &[C.to_owned()]).unwrap();
        let mut want = data_lines(&raw(C));
        want.extend_from_slice(b"OK\n");
        assert_eq!(*out, want);
        // Nothing listed: no D line at all.
        let out = filter_list(&turn, ListAnswer::Havekey, &[]).unwrap();
        assert_eq!(*out, b"OK\n".to_vec());
        let mut odd = data_lines(&data[..19]);
        odd.extend_from_slice(b"OK\n");
        assert!(filter_list(&odd, ListAnswer::Havekey, &[]).is_err());
        // An answer without data stays as it is.
        assert_eq!(*filter_list(b"OK\n", ListAnswer::Havekey, &[]).unwrap(), b"OK\n".to_vec());
    }
}
