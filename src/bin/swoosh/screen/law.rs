//! The screen law's three mechanical predicates, case-and-period, width and retired words, applied by a
//! line's shape so no line is an exception. [`Screen::write`](super::Screen::write) holds every block a
//! test writes to them; [`read`] holds a screen given as plain text, its shapes recognised from the text,
//! and [`holds`] a run's captured output the same way.

use core::fmt;

use super::{Shape, WIDTH};

/// Names that keep their own case after `error:` or `warning:`.
const NAMES: &[&str] = &["Touch ID"];

/// A word this long cannot be wrapped and still be pasted whole: a key, an invite, a link, a path. A command
/// holding one may run past 80, since a command split across lines breaks its copy and paste. A quoted span
/// is one word, spaces and all.
const UNBREAKABLE: usize = 40;

/// Which rule a line broke: every rule but [`Rule::Width`] and [`Rule::Retired`] is the case-and-period
/// predicate's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rule {
    /// Two sentences never share a line.
    TwoSentences,
    /// The clause after `error:` or `warning:` starts lowercase, unless it starts with a name.
    HeadCase,
    /// The clause after `error:` or `warning:` never ends in a period.
    HeadPeriod,
    /// A command to type never ends in a period.
    CommandPeriod,
    /// A sentence ends in `.`, `:` or `…`.
    SentenceEnd,
    /// No line past 80 scalars, unless it is an unbreakable token alone.
    Width,
    /// No line prints a word the glossary retired; the entry of [`RETIRED`] it holds.
    Retired(&'static str),
}

/// A line that broke the law, and the rule it broke.
#[derive(Debug)]
pub(crate) struct Breach {
    /// The rule it broke.
    pub(crate) rule: Rule,
    line: String,
}

impl fmt::Display for Breach {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} breached by {:?}", self.rule, self.line)
    }
}

/// Hold one block's lines, case and period first, retired words last.
pub(super) fn hold<'l>(lines: impl IntoIterator<Item = (Shape, &'l str)>) -> Result<(), Breach> {
    let lines: Vec<_> = lines.into_iter().collect();
    case_and_period(&lines)?;
    width(&lines)?;
    for &(shape, line) in &lines {
        // A token alone (a key, a link, an invite) is the reader's to paste, never a word of ours.
        if shape == Shape::Token {
            continue;
        }
        if let Some(word) = retired_in(line) {
            return breach(Rule::Retired(word), line);
        }
    }
    Ok(())
}

/// Hold what a test captured a run printing, its stdout or its stderr, as [`read`] holds a screen: the
/// bytes a person sees, so a line composed at print or passed through from elsewhere is held too.
pub(crate) fn holds(captured: &str) -> Result<(), Breach> {
    read(captured)
}

/// Hold a screen given as plain text. A line is a command when it is indented and its first word is
/// `swoosh` or a flag; a line at [`ROW_INDENT`] under a row that starts with its clock is that row's
/// file, on a line of its own, and reads as a row; any other line is prose, which the predicates read by
/// its text.
pub(crate) fn read(screen: &str) -> Result<(), Breach> {
    let mut under_row = false;
    hold(screen.lines().map(|line| {
        let body = line.trim_start();
        let indent = line.len() - body.len();
        let first = body.split_whitespace().next().unwrap_or_default();
        let shape = if indent > 0 && (first == "swoosh" || first.starts_with("--")) {
            Shape::Command
        } else if under_row && indent == ROW_INDENT {
            Shape::Fact
        } else {
            Shape::Prose
        };
        under_row = clocked(line);
        (shape, line)
    }))
}

/// Where a row that starts with its clock (`00:47  `) puts what continues it on the next line.
const ROW_INDENT: usize = "00:47  ".len();

/// Whether `line` is a row that starts with its clock: `HH:MM` and two spaces.
fn clocked(line: &str) -> bool {
    let bytes = line.as_bytes();
    bytes.len() > ROW_INDENT
        && bytes[..5].iter().enumerate().all(|(at, byte)| match at {
            2 => *byte == b':',
            _ => byte.is_ascii_digit(),
        })
        && &bytes[5..ROW_INDENT] == b"  "
}

fn case_and_period(lines: &[(Shape, &str)]) -> Result<(), Breach> {
    let mut at = 0;
    while let Some(&(shape, line)) = lines.get(at) {
        at += 1;
        let body = line.trim_start();
        match shape {
            Shape::Fact | Shape::Token => continue,
            Shape::Command if line.trim_end().ends_with('.') => {
                return breach(Rule::CommandPeriod, line);
            }
            Shape::Command => continue,
            Shape::Prose => {}
        }
        two_sentences(line)?;
        if let Some(clause) = ["error: ", "warning: "]
            .iter()
            .find_map(|head| body.strip_prefix(head))
        {
            if starts_upper(clause) && !NAMES.iter().any(|name| clause.starts_with(name)) {
                return breach(Rule::HeadCase, line);
            }
            if clause.trim_end().ends_with('.') {
                return breach(Rule::HeadPeriod, line);
            }
            continue;
        }
        if !starts_upper(body) {
            continue;
        }
        // A sentence wrapped at 80 runs on while a line leaves it open and the next, at the same indent,
        // starts lowercase.
        let indent = line.len() - body.len();
        let mut last = line;
        while !ends(last) {
            let Some(&(Shape::Prose, next)) = lines.get(at) else {
                break;
            };
            let next_body = next.trim_start();
            if next.len() - next_body.len() != indent || !starts_lower(next_body) {
                break;
            }
            two_sentences(next)?;
            last = next;
            at += 1;
        }
        if !ends(last) {
            return breach(Rule::SentenceEnd, last);
        }
    }
    Ok(())
}

fn width(lines: &[(Shape, &str)]) -> Result<(), Breach> {
    for &(shape, line) in lines {
        if shape == Shape::Token || line.chars().count() <= WIDTH {
            continue;
        }
        let body = line.trim();
        let alone = !body.contains(char::is_whitespace);
        let unbreakable = (body.starts_with("swoosh ") || body.starts_with("--"))
            && words(body)
                .into_iter()
                .any(|word| word.chars().count() >= UNBREAKABLE);
        if !alone && !unbreakable {
            return breach(Rule::Width, line);
        }
    }
    Ok(())
}

/// The words the glossary retired, the one list printed lines and help are both held to, by how each is
/// found; each list but [`within`](Self::within) is its entries a comma and a space apart. A line is read
/// as words, its runs of letters and digits in any case, so `origin` is not found in `original`, and `peer`
/// is found in `--peer` unless [`ALLOWED`] allows it.
struct Retired {
    /// Whole words and phrases, the last word in any plain inflection ([`inflects`]); the engines among
    /// them, since a path is `direct` or `relayed through <host>`.
    words: &'static str,
    /// Nouns, singular or plural only: their verb forms are ordinary words.
    nouns: &'static str,
    /// Words cut only in a context: each after the lead its line's text starts with.
    within: &'static [(&'static str, &'static str)],
    /// Words cut only before a number: `update 3`, never the verb.
    counted: &'static str,
    /// Text as written, in any case, no letter, digit, `_` or `-` touching its start, nor its end when it
    /// ends in one; one that ends in `.` is a dotted name's head, so a letter or digit follows it.
    literals: &'static str,
    /// Commands the product no longer has, their words right after `swoosh` as a shell splits them. Listed
    /// here alone, never as a literal holding `swoosh`, which the source scan would read as a command named.
    verbs: &'static str,
}

/// See [`Retired`].
const RETIRED: Retired = Retired {
    words: "statement, fleet, sheer, delegable, sealed, identity, protect, fetch, signet, family, household, \
            badge, membership, member, capability, bearer, bound, delegate, attenuate, petname, node, node id, \
            NodeId, peer, host, overlay, gate, family-gated, posture, pin, pinned, standing, roster, \
            coordination node, hub, resident, control socket, denylist, issuer, mint, origin, metered, \
            self-rooted, adopt, enroll, root act, device list, dial, menu, keyless shell, sshh, iperf, narrow, \
            iroh, quic, quirk, noise",
    nouns: "grant, revocation",
    within: &[
        ("lock", "plain"),
        ("label", "label"),
        ("trust", "trust"),
        ("error:", "admitted"),
        ("passphrase:", "passphrase"),
    ],
    counted: "update",
    literals: "lock.probe, the lock, revocations:, control., lookup., roster:, fleet:, sheer:, @file, \
               --until, --for, revoke-root prepare, revoke-root apply",
    verbs: "adopt, fleet, invite rm, grant revoke, grant attenuate, contact signet, identity, fetch, reach, \
            grant, revoke-root, passphrase",
};

/// What a line may print though a word of it is retired, each a name the product ships, blanked before
/// the scan so the word stays caught anywhere else: the flags and variables the product has, the prompt
/// for the root's passphrase, the internal routes `status` lists, and ssh's own file.
const ALLOWED: [&str; 10] = [
    "--home",
    "--peer",
    "SWOOSH_HOME",
    "SWOOSH_PEER",
    "root passphrase:",
    "control.serve",
    "control.sync",
    "control.renewal",
    "lookup.root",
    "known_hosts",
];

/// The words before a relay's host, which the transport names and may spell an engine's.
const RELAYED: &str = "relayed through ";

/// The first entry of [`RETIRED`] that `line` prints, past what [`ALLOWED`] allows, the host after
/// [`RELAYED`], and any path.
pub(crate) fn retired_in(line: &str) -> Option<&'static str> {
    let mut line = ALLOWED.iter().fold(line.to_owned(), |line, allowed| {
        line.replace(allowed, &" ".repeat(allowed.len()))
    });
    let mut from = 0;
    while let Some(at) = line[from..].find(RELAYED) {
        let start = from + at + RELAYED.len();
        let end = line[start..]
            .find(char::is_whitespace)
            .map_or(line.len(), |len| start + len);
        line.replace_range(start..end, &" ".repeat(end - start));
        from = end;
    }
    // A path is the person's own text: the names of its files and directories are not the product's words.
    let line: String = line
        .split_inclusive(char::is_whitespace)
        .map(|word| {
            if word.starts_with('/') || word.starts_with("~/") {
                " ".repeat(word.len())
            } else {
                word.to_owned()
            }
        })
        .collect();
    let words = tokens(&line);
    let has = |word: &str| words.iter().any(|found| found == word);
    fn first(entries: &'static str, found: impl Fn(&str) -> bool) -> Option<&'static str> {
        entries.split(", ").find(|&entry| found(entry))
    }
    first(RETIRED.words, |entry: &str| {
        let phrase = tokens(entry);
        let Some((last, head)) = phrase.split_last() else {
            return false;
        };
        words
            .windows(phrase.len())
            .any(|run| run[..head.len()] == *head && inflects(&run[head.len()], last))
    })
    .or_else(|| {
        first(RETIRED.nouns, |noun: &str| {
            has(noun) || has(&format!("{noun}s"))
        })
    })
    .or_else(|| {
        let text = line.trim_start();
        RETIRED
            .within
            .iter()
            .find(|(lead, word)| {
                text.strip_prefix(lead)
                    .is_some_and(|rest| !rest.starts_with(char::is_alphanumeric))
                    && has(*word)
            })
            .map(|(_, word)| *word)
    })
    .or_else(|| {
        first(RETIRED.counted, |word: &str| {
            words.windows(2).any(|pair| {
                pair[0] == word && pair[1].starts_with(|scalar: char| scalar.is_ascii_digit())
            })
        })
    })
    .or_else(|| first(RETIRED.literals, |text: &str| literal(&line, text)))
    .or_else(|| {
        let typed: Vec<&str> = line
            .split_whitespace()
            .map(|word| {
                word.trim_matches(|scalar: char| !scalar.is_alphanumeric() && scalar != '-')
            })
            .collect();
        first(RETIRED.verbs, |verb: &str| {
            let verb: Vec<&str> = verb.split(' ').collect();
            typed
                .windows(verb.len() + 1)
                .any(|run| run[0] == "swoosh" && run[1..] == *verb)
        })
    })
}

/// `text`'s words: its runs of letters and digits, lowercase.
fn tokens(text: &str) -> Vec<String> {
    text.split(|scalar: char| !scalar.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// Whether `word` is `stem` or a plain inflection of it: `-s`, `-ed`, `-ing`, `-es` after a sibilant, a
/// final `e` dropped before `-ed` or `-ing`, a final `y` as `-ies` or `-ied`, and a final consonant
/// doubled before `-ed` or `-ing` (`pinned`).
fn inflects(word: &str, stem: &str) -> bool {
    if word == stem {
        return true;
    }
    if let Some(rest) = word.strip_prefix(stem) {
        let doubled = stem
            .chars()
            .next_back()
            .filter(|last| !"aeiouy".contains(*last))
            .and_then(|last| rest.strip_prefix(last));
        if ["s", "ed", "ing"].contains(&rest)
            || (rest == "es" && stem.ends_with(['s', 'x', 'z', 'h']))
            || doubled.is_some_and(|end| end == "ed" || end == "ing")
        {
            return true;
        }
    }
    let swapped = |last: char, ends: [&str; 2]| {
        stem.strip_suffix(last)
            .and_then(|base| word.strip_prefix(base))
            .is_some_and(|end| ends.contains(&end))
    };
    swapped('e', ["ed", "ing"]) || swapped('y', ["ies", "ied"])
}

/// Whether `line` holds `text` as [`Retired::literals`] finds it.
fn literal(line: &str, text: &str) -> bool {
    let joined = |scalar: char| scalar.is_alphanumeric() || scalar == '_' || scalar == '-';
    // ASCII case only, so every index into the lowered line is one into the line.
    let (line, text) = (line.to_ascii_lowercase(), text.to_ascii_lowercase());
    line.match_indices(&text).any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let after = line[at + text.len()..].chars().next();
        let ends = if text.ends_with('.') {
            after.is_some_and(char::is_alphanumeric)
        } else {
            !(text.ends_with(joined) && after.is_some_and(joined))
        };
        !before.is_some_and(joined) && ends
    })
}

/// A command's words as a shell splits them, each as written: at whitespace outside quotes, where a `\`
/// takes the next character into the word, a `'...'` span is one piece with nothing special inside it, and
/// a `"..."` span one piece where a `\` takes the next character. Pieces with no whitespace between them
/// are one word, so the `'\''` a quoted path uses for its own quote joins its parts. A quote left open is
/// no span: the whole line then splits at whitespace, so it is never let run long on a quote.
fn words(command: &str) -> Vec<&str> {
    #[derive(Clone, Copy, PartialEq)]
    enum In {
        Bare,
        Single,
        Double,
    }
    let mut words = Vec::new();
    let mut at = In::Bare;
    let mut start = None;
    let mut letters = command.char_indices();
    while let Some((index, letter)) = letters.next() {
        if at == In::Bare && letter.is_whitespace() {
            if let Some(from) = start.take() {
                words.push(&command[from..index]);
            }
            continue;
        }
        start.get_or_insert(index);
        match (at, letter) {
            (In::Bare | In::Double, '\\') => {
                letters.next();
            }
            (In::Bare, '\'') => at = In::Single,
            (In::Bare, '"') => at = In::Double,
            (In::Single, '\'') | (In::Double, '"') => at = In::Bare,
            _ => {}
        }
    }
    if at != In::Bare {
        return command.split_whitespace().collect();
    }
    if let Some(from) = start {
        words.push(&command[from..]);
    }
    words
}

/// Two sentences never share a line: no `. ` before a capital.
fn two_sentences(line: &str) -> Result<(), Breach> {
    let shared = line
        .match_indices(". ")
        .any(|(at, _)| starts_upper(&line[at + 2..]));
    if shared {
        breach(Rule::TwoSentences, line)
    } else {
        Ok(())
    }
}

/// Whether a sentence ends here: a period, a colon before a command or a prompt, or an ellipsis on a wait.
fn ends(line: &str) -> bool {
    line.trim_end().ends_with(['.', ':', '…'])
}

fn starts_upper(text: &str) -> bool {
    text.chars().next().is_some_and(char::is_uppercase)
}

fn starts_lower(text: &str) -> bool {
    text.chars().next().is_some_and(char::is_lowercase)
}

fn breach(rule: Rule, line: &str) -> Result<(), Breach> {
    Err(Breach {
        rule,
        line: line.to_owned(),
    })
}

#[cfg(test)]
#[path = "law_tests.rs"]
mod tests;
