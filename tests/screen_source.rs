// A source scan panics on a tree it cannot read, which is the intent; exempt it from the unwrap lints.
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Two guards no running test can hold, read from `src/`. A string that names another line (`printed`,
//! `above`, `below`, `this line`) points at a line proven to print. And style takes only text fixed at build time, so a peer's text can never carry it.
//!
//! A third, of the same kind: a lock comes off a key file only where a person asked for that by name, so
//! every call that takes one off is counted, by file. And a fourth: the lock lines name the lock a removal
//! takes off, and say Touch ID the way a person does. And a fifth: the Touch ID dialog takes only words fixed
//! at build time. And a sixth: every command a shipped line or a help page names is one the binary has, with
//! flags it has. And a seventh: a revoke's lines that say it landed here are written only where a read-back
//! proof prints them. And an eighth: only the key file seam names the key store's file and error types, so
//! every refusal of a key file is worded there. And a ninth: every shipped literal holds one sentence a
//! line, its heads lowercase with no period.
//!
//! Test files, inline `mod tests` blocks and comments are skipped: only what ships is read.

use std::path::Path;
use std::process::Command;

/// What stands behind a string that names another line.
enum Kind {
    /// The test `(file, fn)` asserts that the line the text names prints by default, on the same stream.
    Proven(&'static str, &'static str),
}

/// Every string that names another line: its file under `src/`, the phrase, and what stands behind it.
const NAMED: &[(&str, &str, Kind)] = &[
    (
        "bin/swoosh/commands/proxy.rs",
        "the URL swoosh proxy printed",
        Kind::Proven(
            "src/bin/swoosh/commands/proxy_tests.rs",
            "an_admitted_proxy_prints_its_url_alone",
        ),
    ),
    // The root prints nothing for it, so the text never reaches a screen.
    (
        "bin/swoosh/commands/through_serve.rs",
        "was printed before",
        Kind::Proven(
            "tests/exchange_route.rs",
            "a_landed_join_beside_an_unreachable_serve_prints_its_error_once",
        ),
    ),
];

/// The words that name another line.
const NAMING: [&str; 4] = ["printed", "above", "below", "this line"];

#[test]
fn every_named_line_is_proven() {
    let mut matched = vec![0; NAMED.len()];
    for (file, text) in shipped() {
        for (line, literal) in scan(&text).literals {
            let literal = literal.to_lowercase();
            for (at, word) in NAMING.iter().flat_map(|word| words(&literal, word)) {
                // A row covers a hit when its phrase, in this file, spans the word.
                let rows: Vec<usize> = (0..NAMED.len())
                    .filter(|&row| NAMED[row].0 == file)
                    .filter(|&row| {
                        let phrase = NAMED[row].1.to_lowercase();
                        literal
                            .match_indices(&phrase)
                            .any(|(p, _)| p <= at && at + word.len() <= p + phrase.len())
                    })
                    .collect();
                assert_eq!(rows.len(), 1, "{file}:{line}: `{word}` in {literal:?}");
                matched[rows[0]] += 1;
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for ((file, phrase, kind), hits) in NAMED.iter().zip(matched) {
        match kind {
            Kind::Proven(test_file, test) => {
                assert!(hits > 0, "{file}: `{phrase}` is gone; drop its row");
                let source = std::fs::read_to_string(root.join(test_file)).unwrap();
                let lines: Vec<&str> = source.lines().collect();
                let at = lines
                    .iter()
                    .position(|line| line.contains(&format!("fn {test}(")));
                // The attributes right above the fn: a test that runs, never an ignored one.
                let attributes: Vec<&str> = at.map_or(Vec::new(), |at| {
                    lines[..at]
                        .iter()
                        .rev()
                        .map(|line| line.trim())
                        .take_while(|line| line.starts_with("#["))
                        .collect()
                });
                let runs = attributes
                    .iter()
                    .any(|line| *line == "#[test]" || line.starts_with("#[tokio::test"));
                let ignored = attributes.iter().any(|line| line.starts_with("#[ignore"));
                assert!(
                    runs && !ignored,
                    "{file}: `{phrase}` is proven by {test_file}::{test}, a test that runs"
                );
            }
        }
    }
}

#[test]
fn the_styling_type_takes_only_static_text() {
    let screen = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bin/swoosh/screen.rs"),
    )
    .unwrap();
    let code = scan(&screen).code;
    let paint: Vec<&str> = code
        .lines()
        .filter(|line| line.contains("fn paint("))
        .collect();
    assert_eq!(paint.len(), 1, "one way to style: {paint:?}");
    assert!(paint[0].contains("text: &'static str"), "{}", paint[0]);
    // What `paint` returns holds the text as it was given, so it too takes only static text.
    let painted = code.split("struct Painted {").nth(1).unwrap_or_default();
    let fields = painted.split('}').next().unwrap_or_default();
    assert!(fields.contains("text: &'static str,"), "Painted: {fields}");
    let style = code
        .lines()
        .find(|line| line.contains("struct Style("))
        .unwrap();
    assert!(
        style.contains("struct Style(styling::Style)"),
        "a private field: {style}"
    );

    // `leak` is the one way to make a `&'static str` of a peer's `String`.
    for (file, text) in shipped()
        .into_iter()
        .filter(|(file, _)| file.starts_with("bin/"))
    {
        let code = scan(&text).code;
        assert!(
            !code.contains(".leak(") && !code.contains("::leak"),
            "{file} leaks"
        );
    }
}

/// Every call that takes a lock off a key file, by file: each is reached only from a `--remove`. A lock that
/// came off as a step of adding another (a replace) would be one more here.
const LOCK_REMOVALS: &[(&str, usize)] = &[
    // `lock passphrase --remove`, and `lock touch-id --remove` opened by the passphrase.
    ("identity.rs", 2),
    // The seam every removal goes through: its own method, and the key store's it calls.
    ("key_file.rs", 2),
    // `root lock touch-id --remove`.
    ("root/lock.rs", 1),
    // `lock touch-id --remove` opened by the touch itself.
    ("touch.rs", 1),
];

#[test]
fn only_a_removal_takes_a_lock_off() {
    let mut found: Vec<(String, usize)> = shipped()
        .into_iter()
        .map(|(file, text)| {
            let calls = scan(&text).code.matches("remove_lock(").count();
            (file, calls)
        })
        .filter(|&(_, calls)| calls > 0)
        .collect();
    found.sort();
    let expected: Vec<(String, usize)> = LOCK_REMOVALS
        .iter()
        .map(|&(file, calls)| (file.to_owned(), calls))
        .collect();
    assert_eq!(found, expected, "a new call that takes a lock off");
}

/// The key store's file and error types are named only in `key_file.rs`, the seam whose refusals print
/// swoosh's words: a path (`keystore::KeyFile`, `keystore::Error`) or an import (`use keystore::{KeyFile}`)
/// anywhere else in shipped code is a site that can print the key store's own text. Red when one returns.
#[test]
fn only_key_file_names_keystore_keyfile() {
    let mut found: Vec<(String, &str)> = Vec::new();
    for (file, text) in shipped() {
        if file == "key_file.rs" {
            continue;
        }
        let code = scan(&text).code;
        for name in ["KeyFile", "Error"] {
            if keystore_names(&code, name) {
                found.push((file.clone(), name));
            }
        }
    }
    assert_eq!(
        found,
        Vec::<(String, &str)>::new(),
        "a key file site outside the seam"
    );
}

/// Whether `code` names `keystore::<name>`, by its path or in a `use keystore::{..}` group.
fn keystore_names(code: &str, name: &str) -> bool {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    let path = format!("keystore::{name}");
    let by_path = code
        .match_indices(&path)
        .any(|(at, _)| !code[at + path.len()..].starts_with(ident) && !code[..at].ends_with(ident));
    let by_group = code.match_indices("keystore::{").any(|(at, open)| {
        let rest = &code[at + open.len()..];
        let group = rest.split('}').next().unwrap_or("");
        group
            .split(',')
            .any(|item| item.split_whitespace().next() == Some(name))
    });
    by_path || by_group
}

/// No `#[error]` head prints a field that is also its source (`#[source]`, `#[from]`, or a field named
/// `source`): the chain prints a source after its head, so the head would say it twice. Red when a head
/// names one, as a placeholder (`{source}`, `{0}`) or in its arguments (`.0`, `.source`, a bare field).
#[test]
fn no_head_prints_its_own_source() {
    let mut found = Vec::new();
    for (file, text) in shipped() {
        let scanned = scan(&text);
        // A head's format literal is the first literal from its attribute's line on.
        let lines: Vec<usize> = text
            .lines()
            .enumerate()
            .filter(|(_, line)| line.trim_start().starts_with("#[error("))
            .map(|(index, _)| index + 1)
            .collect();
        let heads = heads(&scanned.code);
        assert_eq!(lines.len(), heads.len(), "{file}: a head the scan lost");
        for (line, head) in lines.into_iter().zip(heads) {
            let Some(head) = head else { continue };
            let format = scanned
                .literals
                .iter()
                .find(|(at, _)| *at >= line)
                .map_or("", |(_, literal)| literal.as_str());
            let printed = printed(format, &head.args);
            for source in head.sources {
                if printed.contains(&source) {
                    found.push(format!("{file}:{line}: {source}"));
                }
            }
        }
    }
    assert_eq!(found, Vec::<String>::new(), "a head that prints its source");
}

/// One `#[error(..)]` head that is not transparent: its arguments after the format literal, as code, and
/// the fields that are its source, by name or by position.
struct Head {
    /// The attribute's code, its literal taken out.
    args: String,
    /// Each source field: its name, or its position in a tuple.
    sources: Vec<String>,
}

/// Every `#[error(..)]` attribute in `code` (literals and comments out), in order: `None` for a transparent
/// one or one over an enum, which prints no head of its own.
fn heads(code: &str) -> Vec<Option<Head>> {
    let mut heads = Vec::new();
    let mut offset = 0;
    for line in code.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("#[error(") {
            heads.push(head(&code[offset + line.len() - trimmed.len()..]));
        }
        offset += line.len();
    }
    heads
}

/// The head whose attribute opens `code`, read up to the end of the item it sits on.
fn head(code: &str) -> Option<Head> {
    let open = "#[error".len();
    let close = closing(code, open)?;
    let args = &code[open + 1..close];
    if args.trim() == "transparent" {
        return None;
    }
    let item = skip_meta(&code[closing(code, 1)? + 1..]);
    let item = item.strip_prefix("struct ").unwrap_or(item).trim_start();
    if item.starts_with("enum ") {
        return None;
    }
    let body = item.find(['(', '{', ',', ';', '}']);
    let (fields, named) = match body.map(|at| (at, item.as_bytes()[at])) {
        Some((at, b'(')) => (&item[at + 1..closing(item, at)?], false),
        Some((at, b'{')) => (&item[at + 1..closing(item, at)?], true),
        _ => ("", false),
    };
    let sources = fields
        .split(top_comma())
        .enumerate()
        .filter_map(|(index, field)| {
            let marked = field.contains("#[source]") || field.contains("#[from]");
            if !named {
                return marked.then(|| index.to_string());
            }
            let name = skip_meta(field).split(':').next()?.trim();
            (marked || name == "source").then(|| name.to_owned())
        })
        .collect();
    Some(Head {
        args: args.to_owned(),
        sources,
    })
}

/// `text` past any leading attributes and a visibility (`pub`, `pub(crate)`).
fn skip_meta(mut text: &str) -> &str {
    loop {
        text = text.trim_start();
        if text.starts_with("#[") {
            match closing(text, 1) {
                Some(end) => text = &text[end + 1..],
                None => return text,
            }
        } else if let Some(after) = text
            .strip_prefix("pub")
            .filter(|after| !after.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
        {
            text = after.trim_start();
            if text.starts_with('(') {
                match closing(text, 0) {
                    Some(end) => text = &text[end + 1..],
                    None => return text,
                }
            }
        } else {
            return text;
        }
    }
}

/// The byte offset of the bracket that closes the one at `open` in `code`, literals and comments out.
fn closing(code: &str, open: usize) -> Option<usize> {
    let pair = match code.as_bytes().get(open)? {
        b'(' => (b'(', b')'),
        b'[' => (b'[', b']'),
        b'{' => (b'{', b'}'),
        _ => return None,
    };
    let mut depth = 0_i32;
    code.bytes()
        .enumerate()
        .skip(open)
        .find(|&(_, byte)| {
            depth += i32::from(byte == pair.0) - i32::from(byte == pair.1);
            depth == 0
        })
        .map(|(at, _)| at)
}

/// A matcher for the commas between fields, outside any bracket, so a field's type keeps its own (`Box<dyn
/// A + B>`, `(u8, u8)`).
fn top_comma() -> impl FnMut(char) -> bool {
    let mut depth = 0_i32;
    let mut last = ' ';
    move |c| {
        match c {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '>' if last != '-' => depth -= 1,
            _ => {}
        }
        last = c;
        c == ',' && depth == 0
    }
}

/// Every field a head prints: each named placeholder in its format literal that no named argument
/// defines, and each identifier in its arguments (a position only after a `.`, as `.0`).
fn printed(format: &str, args: &str) -> Vec<String> {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    let mut named = Vec::new();
    let mut printed = Vec::new();
    let mut rest = args;
    while let Some(start) = rest.find(ident) {
        let end = rest[start..]
            .find(|c: char| !ident(c))
            .map_or(rest.len(), |at| start + at);
        let token = &rest[start..end];
        let after = rest[end..].trim_start();
        if after.starts_with('=') && !after.starts_with("==") {
            named.push(token.to_owned());
        } else if !token.starts_with(|c: char| c.is_ascii_digit()) || rest[..start].ends_with('.') {
            printed.push(token.to_owned());
        }
        rest = &rest[end..];
    }
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '{' {
            continue;
        }
        if chars.peek() == Some(&'{') {
            chars.next();
            continue;
        }
        let inner: String = chars.by_ref().take_while(|&c| c != '}').collect();
        let name = inner.split(':').next().unwrap_or("").trim();
        if !name.is_empty() && !named.iter().any(|arg| arg == name) {
            printed.push(name.to_owned());
        }
    }
    printed
}

/// No act drops a lock as a step of adding another: the type that chose to (`Then`) and the end that said the
/// drop failed (`HalfDone`) are gone from the lock files, and neither comes back.
#[test]
fn no_lock_act_drops_the_other_lock() {
    for (file, text) in shipped()
        .into_iter()
        .filter(|(file, _)| ["identity.rs", "root/lock.rs", "touch.rs"].contains(&file.as_str()))
    {
        let code = scan(&text).code;
        for word in ["Then", "HalfDone"] {
            assert!(words(&code, word).is_empty(), "{file}: `{word}`");
        }
    }
}

/// The files that print a lock act's lines.
const LOCK_FILES: [&str; 5] = [
    "bin/swoosh/commands/lock.rs",
    "identity.rs",
    "passphrase.rs",
    "root/lock.rs",
    "touch.rs",
];

/// Every `--remove` a line prints names its method, since a bare one refuses or picks a lock the reader did
/// not name; and the lock files spell Touch ID as the reader says it, `touch-id` only inside a command, as
/// it is typed.
#[test]
fn a_lock_line_names_its_method_and_spells_touch_id() {
    for (file, text) in shipped() {
        for (line, literal) in scan(&text).literals {
            assert!(
                !literal.contains("swoosh lock --remove"),
                "{file}:{line}: a bare --remove in {literal:?}"
            );
            if !LOCK_FILES.contains(&file.as_str()) {
                continue;
            }
            for (at, _) in literal.match_indices("touch-id") {
                assert!(
                    literal[..at].ends_with("lock "),
                    "{file}:{line}: `touch-id` in prose in {literal:?}"
                );
            }
        }
    }
}

/// The words of a revoke's lines that say it landed here, each printed only from `Blocked`, the proof that
/// `revoked` read back what the revoke wrote. The proof is made nowhere else, so a line written outside its
/// file would print with no read-back.
const READ_BACK: [&str; 4] = [
    "revoked the link: ",
    "Your root revoked the device it stands for already.",
    " here for good.",
    "} for good.",
];

/// The one file that prints [`READ_BACK`]'s lines.
const READ_BACK_FILE: &str = "bin/swoosh/commands/reached.rs";

/// Each of [`READ_BACK`]'s words is in a literal of [`READ_BACK_FILE`] and of no other shipped file. Red when
/// a line that says a revoke landed is printed bare, before or without its read-back.
#[test]
fn a_landed_line_prints_only_from_its_read_back() {
    let mut seen = [false; READ_BACK.len()];
    for (file, text) in shipped() {
        for (line, literal) in scan(&text).literals {
            for (at, words) in READ_BACK.iter().enumerate() {
                if !literal.contains(words) {
                    continue;
                }
                assert_eq!(
                    file, READ_BACK_FILE,
                    "{file}:{line}: {literal:?} prints with no read-back"
                );
                seen[at] = true;
            }
        }
    }
    for (words, seen) in READ_BACK.iter().zip(seen) {
        assert!(
            seen,
            "{words:?} is no longer printed from its read-back: drop its row"
        );
    }
}

/// A root's key prints bare, `root:<key>`, never after the word `root`: `root root:` read as a stutter, and
/// named a `root:` line `status` no longer prints.
#[test]
fn no_line_says_root_root() {
    for (file, text) in shipped() {
        for (line, literal) in scan(&text).literals {
            assert!(
                !literal.contains("root root:"),
                "{file}:{line}: `root root:` in {literal:?}"
            );
        }
    }
}

/// `serve`'s `warning:` lines are drawn through the screen's head, so the line a run prints is the one a test
/// holds to the law. Red when a site composes one by hand.
#[test]
fn serve_draws_its_warnings_through_the_screen() {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bin/swoosh/commands/serve.rs"),
    )
    .unwrap();
    let mut drawn = 0;
    for line in text.lines().filter(|line| line.contains("\"warning:\"")) {
        assert!(
            line.contains(".head(Style::WARNING, \"warning:\""),
            "a warning composed by hand: {line}"
        );
        drawn += 1;
    }
    assert_eq!(drawn, 1, "one screen draws serve's warnings");
}

/// Every shipped literal that holds a space, read a line at a time (split at its `\n`), holds the two rules
/// of the screen law a fill cannot change: no line holds two sentences (`. ` before a capital), and a line
/// that starts `error: ` or `warning: ` starts its clause lowercase, unless with a name, and ends it with no
/// period. Width is a fill's to set, so the capture sites hold it. Red when a line such as `"Turned ssh off
/// here. It is not saved here."` comes back.
#[test]
fn every_literal_has_one_sentence_a_line() {
    let mut found = Vec::new();
    for (file, text) in shipped() {
        for (line, literal) in scan(&text).literals {
            if !literal.contains(' ') {
                continue;
            }
            for piece in literal.split('\n') {
                if let Some(rule) = broken(piece) {
                    found.push(format!("{file}:{line}: {rule} {piece:?}"));
                }
            }
        }
    }
    assert!(found.is_empty(), "lines that break the law: {found:#?}");
}

/// The rule of the screen law `piece` breaks, of the two that hold at source; the same predicates as
/// `screen/law.rs`, which the binary keeps to itself.
fn broken(piece: &str) -> Option<&'static str> {
    let upper = |text: &str| text.chars().next().is_some_and(char::is_uppercase);
    if piece
        .match_indices(". ")
        .any(|(at, _)| upper(&piece[at + 2..]))
    {
        return Some("TwoSentences");
    }
    let body = piece.trim_start();
    let clause = ["error: ", "warning: "]
        .iter()
        .find_map(|head| body.strip_prefix(head))?;
    // The names that keep their own case after a head, as the law lists them.
    if upper(clause) && !clause.starts_with("Touch ID") {
        return Some("HeadCase");
    }
    clause.trim_end().ends_with('.').then_some("HeadPeriod")
}

/// The Touch ID dialog names the command that asked, and only words fixed at build time reach it: the one
/// call that names the command takes `&'static str`, the static holds one, and no shipped file makes one of a
/// `String` (`leak`), so a peer's text or a typed word cannot become `'static`. And one call in all of `src/`
/// names the command: the binary's, with its command's path, before any verb runs.
#[test]
fn the_dialog_takes_only_static_words() {
    let shipped: Vec<(String, String)> = shipped()
        .into_iter()
        .map(|(file, text)| (file, scan(&text).code))
        .collect();
    let code = |name: &str| {
        shipped
            .iter()
            .find_map(|(file, code)| (file == name).then_some(code.as_str()))
            .unwrap()
    };
    let lines = |name, needle| -> Vec<&str> {
        code(name)
            .lines()
            .filter(|line| line.contains(needle))
            .collect()
    };
    assert_eq!(
        lines("touch.rs", "fn for_command("),
        ["pub fn for_command(path: &'static str) {"]
    );
    assert_eq!(
        lines("touch.rs", "static COMMAND:"),
        ["static COMMAND: OnceLock<&'static str> = OnceLock::new();"]
    );
    let mut calls = Vec::new();
    for (file, code) in &shipped {
        assert!(
            !code.contains(".leak(") && !code.contains("::leak"),
            "{file} leaks"
        );
        let named = code.matches("for_command(").count() - code.matches("fn for_command(").count();
        calls.extend(core::iter::repeat_n(file.as_str(), named));
    }
    assert_eq!(calls, ["bin/swoosh/main.rs"], "one call names the command");
    assert!(code("bin/swoosh/main.rs").contains("swoosh::touch::for_command(command.path());"));
}

/// Every `swoosh <verb> [<leaf>]` a shipped literal or a rendered `-h` or `--help` names is a command the
/// binary has, each `--flag` typed after it is one that command's help lists, a global included, and every
/// `swoosh root lock` a shipped literal names is a change, by its method, unless it is listed in
/// [`ROOT_LOCK_READS`]: bare and with a directory alone, it only shows. Red when a line names a verb the
/// binary lacks, as `swoosh tree` did once the verb was cut, a flag its command lacks, as
/// `swoosh share ssh anyone --once` would, or sends a change to the read.
#[test]
fn every_named_command_exists() {
    let (commands, pages) = command_tree();
    let flags = long_flags(&pages);
    let mut missing = Vec::new();
    let texts = pages
        .iter()
        .map(|(path, page)| (path.clone(), page.clone()));
    let literals: Vec<_> = shipped()
        .into_iter()
        .flat_map(|(file, text)| {
            scan(&text)
                .literals
                .into_iter()
                .map(move |(line, literal)| (file.clone(), line, literal))
        })
        .collect();
    let mut reads = Vec::new();
    for (file, line, literal) in &literals {
        let read = ROOT_LOCK_READS
            .iter()
            .any(|(at, phrase)| at == file && literal.contains(phrase));
        let words: Vec<&str> = literal.split_whitespace().collect();
        for at in 0..words.len() {
            // A bare `swoosh root lock` ends the literal or is followed by no method: either is the read.
            let method = words.get(at + 3).copied().unwrap_or_default();
            if words[at..].starts_with(&["swoosh", "root", "lock"])
                && !["passphrase", "touch-id"].contains(&method)
                && !read
            {
                reads.push(format!("{file}:{line}: swoosh root lock {method}"));
            }
        }
    }
    assert!(reads.is_empty(), "changes sent to the read: {reads:#?}");
    let literals = literals
        .into_iter()
        .map(|(file, line, literal)| (format!("{file}:{line}"), literal));
    for (site, text) in texts.chain(literals) {
        for named in named_commands(&text) {
            let verb = &named.path[0];
            // A group's next plain word must be one of its leaves; any other verb's is an argument.
            let group = commands
                .iter()
                .any(|path| path.starts_with(&format!("{verb} ")));
            let command = match named.path.get(1) {
                Some(leaf) if group => format!("{verb} {leaf}"),
                _ => verb.clone(),
            };
            if !commands.contains(&command) {
                missing.push(format!("{site}: swoosh {}", named.path.join(" ")));
                continue;
            }
            // A global flag is listed on every command's page, so the command's own page is its whole set.
            let page = format!("swoosh {command}");
            for flag in named.flags {
                if !flags.iter().any(|(at, name)| *at == page && *name == flag) {
                    missing.push(format!("{site}: swoosh {command} {flag}"));
                }
            }
        }
    }
    assert!(missing.is_empty(), "commands swoosh lacks: {missing:#?}");
}

/// Each long flag a page lists, by the page's command path: the `--word`s that open a row, before its value
/// and its help. A hidden flag is on no page, so a line that tells a person to type one is red too.
fn long_flags(pages: &[(String, String)]) -> Vec<(String, String)> {
    let mut flags = Vec::new();
    for (path, page) in pages {
        let rows = page.lines().map(str::trim_start);
        for row in rows.filter(|row| row.starts_with('-')) {
            for word in row
                .split_whitespace()
                .take_while(|word| word.starts_with('-'))
            {
                let flag = word.trim_end_matches(',');
                let flag = flag.split_once('=').map_or(flag, |(flag, _)| flag);
                if flag.starts_with("--") {
                    flags.push((path.clone(), flag.to_owned()));
                }
            }
        }
    }
    flags
}

/// The shipped lines that name `swoosh root lock` as the read on purpose, by file and a phrase only that line
/// holds: a word that is no method was meant as a directory, so its fix shows that directory.
const ROOT_LOCK_READS: &[(&str, &str)] = &[("bin/swoosh/commands/root/lock.rs", "Put a / in it:")];

/// The binary's commands, read off its own help (each verb under a heading of `swoosh --help`, each leaf in a
/// group's `Commands:`), and every `-h` and `--help` page, by the command's path.
fn command_tree() -> (Vec<String>, Vec<(String, String)>) {
    let help = |path: &[&str], flag: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_swoosh"))
            .args(path)
            .arg(flag)
            .env_remove("SWOOSH_HOME")
            .output()
            .unwrap();
        assert!(out.status.success(), "swoosh {path:?} {flag}");
        String::from_utf8(out.stdout).unwrap()
    };
    // A row is a name indented two under a heading that is not clap's own frame.
    let rows = |page: &str, under: fn(&str) -> bool| {
        let mut heading = false;
        let mut names = Vec::new();
        for line in page.lines() {
            if !line.starts_with(' ') && line.ends_with(':') {
                heading = under(line);
            } else if let Some(name) = line.strip_prefix("  ").filter(|_| heading) {
                let name = name.split_whitespace().next().unwrap_or_default();
                if name != "help" && name.starts_with(|c: char| c.is_ascii_lowercase()) {
                    names.push(name.to_owned());
                }
            }
        }
        names
    };
    let top = help(&[], "--help");
    let verbs = rows(&top, |line| {
        !["Usage:", "Options:", "Arguments:"].contains(&line)
    });
    let mut commands = Vec::new();
    let mut pages = vec![
        ("swoosh".to_owned(), top),
        ("swoosh".to_owned(), help(&[], "-h")),
    ];
    for verb in &verbs {
        let page = help(&[verb], "--help");
        for leaf in rows(&page, |line| line == "Commands:") {
            for flag in ["-h", "--help"] {
                pages.push((format!("swoosh {verb} {leaf}"), help(&[verb, &leaf], flag)));
            }
            commands.push(format!("{verb} {leaf}"));
        }
        pages.push((format!("swoosh {verb}"), help(&[verb], "-h")));
        pages.push((format!("swoosh {verb}"), page));
        commands.push(verb.clone());
    }
    (commands, pages)
}

/// Words that follow `swoosh` as a sentence's verb or a noun, never as a command.
const PROSE: &[&str] = &[
    "build",
    "cannot",
    "is",
    "looks",
    "needs",
    "never",
    "publishes",
    "uses",
    "version",
    "will",
];

/// A command a text names: the words after `swoosh` that reach it, and each `--flag` typed after them.
struct Named {
    path: Vec<String>,
    flags: Vec<String>,
}

/// The commands a text names, a line at a time, so a page's rows are never read as one command's flags.
/// The path is up to two words: a verb, and the plain word after it unless the verb ends a clause
/// (`swoosh serve's` names `serve`). `swoosh` as a sentence's subject (`swoosh needs`), after an article
/// (`the swoosh home`), or ending a clause names no command, and a placeholder (`{verb}`, `<service>`) is no
/// word. The flags run to where the command as typed ends: the line's end, a clause's end, the next
/// `swoosh`, or a `|`, `;`, `>` or `<`.
fn named_commands(text: &str) -> Vec<Named> {
    let bare = |word: &str| {
        let word = word.trim_matches(|c: char| !c.is_alphanumeric() && c != '-');
        word.strip_suffix("'s").unwrap_or(word).to_owned()
    };
    let plain = |word: &&&str| word.starts_with(|c: char| c.is_ascii_lowercase());
    let ends = |word: &str| word.ends_with([',', '.', ':', ';', ')', '`', '\'']);
    let flag = |word: &str| -> Option<String> {
        let name = word
            .trim_start_matches(['`', '(', '[', '\'', '"'])
            .strip_prefix("--")?;
        let end = name
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '-')
            .unwrap_or(name.len());
        let name = &name[..end];
        name.starts_with(|c: char| c.is_ascii_lowercase())
            .then(|| format!("--{name}"))
    };
    let mut named = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        for (at, word) in words.iter().enumerate() {
            if word.trim_start_matches(['`', '(', '\'']) != "swoosh" {
                continue;
            }
            let after_article = at
                .checked_sub(1)
                .and_then(|before| words.get(before))
                .is_some_and(|before| ["the", "a", "The", "A"].contains(before));
            let Some(verb) = words.get(at + 1) else {
                continue;
            };
            if after_article || PROSE.contains(&bare(verb).as_str()) || !plain(&verb) {
                continue;
            }
            let mut path = vec![bare(verb)];
            if let Some(leaf) = words.get(at + 2).filter(plain).filter(|_| !ends(verb)) {
                path.push(bare(leaf));
            }
            // A leaf or an argument is a plain word, never a flag, so the flags are read from the word after
            // the verb whichever it is.
            let mut flags = Vec::new();
            for word in words[at + 2..].iter().filter(|_| !ends(verb)) {
                if bare(word) == "swoosh" || word.starts_with(['|', ';', '>']) || *word == "<" {
                    break;
                }
                flags.extend(flag(word));
                if ends(word) {
                    break;
                }
            }
            named.push(Named { path, flags });
        }
    }
    named
}

/// Every shipped source file, by its path under `src/`, cut before an inline `mod tests` block.
fn shipped() -> Vec<(String, String)> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    let mut dirs = vec![src.clone()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.to_string_lossy().into_owned();
            if path.is_dir() {
                dirs.push(path);
            } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                let file = path
                    .strip_prefix(&src)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                files.push((file, shipped_part(text)));
            }
        }
    }
    files
}

/// `text` before its inline `mod tests {` block, which must run to the end of the file, so nothing
/// shipped hides past it.
fn shipped_part(mut text: String) -> String {
    let Some(start) = text
        .find("\nmod tests {")
        .or(text.find("\npub(crate) mod tests {"))
    else {
        return text;
    };
    let tail = scan(&text[start..]).code;
    let mut depth = 0_i32;
    let closed = tail.char_indices().find(|&(_, c)| {
        depth += i32::from(c == '{') - i32::from(c == '}');
        c == '}' && depth == 0
    });
    let (end, _) = closed.expect("the test block closes");
    assert!(
        tail[end + 1..].trim().is_empty(),
        "code past an inline test block"
    );
    text.truncate(start);
    text
}

/// Each whole-word `word` in `text`: its byte offset, and the word.
fn words<'w>(text: &str, word: &'w str) -> Vec<(usize, &'w str)> {
    let part = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    text.match_indices(word)
        .filter(|&(at, _)| {
            !part(text[..at].chars().next_back()) && !part(text[at + word.len()..].chars().next())
        })
        .map(|(at, _)| (at, word))
        .collect()
}

/// A source file split as the compiler reads it.
struct Scanned {
    /// Each string literal, by the line it starts on, its escapes read (a `\` line break joins).
    literals: Vec<(usize, String)>,
    /// What is neither a literal nor a comment.
    code: String,
}

/// Split `text` into its literals and its code, comments dropped. Panics on a literal or comment left
/// open, so a slip in the scan fails loudly instead of missing hits.
fn scan(text: &str) -> Scanned {
    let chars: Vec<char> = text.chars().collect();
    let at = |i: usize| chars.get(i).copied().unwrap_or('\0');
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    let (mut literals, mut code) = (Vec::new(), String::new());
    let (mut i, mut line) = (0, 1);
    while i < chars.len() {
        let from = line;
        if at(i) == '/' && at(i + 1) == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if at(i) == '/' && at(i + 1) == '*' {
            let mut depth = 0;
            loop {
                match (at(i), at(i + 1)) {
                    ('/', '*') => (depth, i) = (depth + 1, i + 2),
                    ('*', '/') => (depth, i) = (depth - 1, i + 2),
                    ('\0', _) => panic!("a comment left open at line {from}"),
                    (c, _) => (line, i) = (line + usize::from(c == '\n'), i + 1),
                }
                if depth == 0 {
                    break;
                }
            }
        } else if let Some((open, hashes, raw)) = opens(&chars, i) {
            let mut literal = String::new();
            i = open;
            loop {
                let closes = at(i) == '"' && (i + 1..=i + hashes).all(|j| at(j) == '#');
                match at(i) {
                    _ if closes => break,
                    '\0' => panic!("a literal left open at line {from}"),
                    '\\' if !raw => {
                        let escaped = at(i + 1);
                        i += 2;
                        match escaped {
                            // A `\` line break joins the lines, dropping the next one's indent.
                            '\n' => {
                                line += 1;
                                while at(i).is_whitespace() {
                                    line += usize::from(at(i) == '\n');
                                    i += 1;
                                }
                            }
                            // A line break stays one, so a literal reads a line at a time.
                            'n' => literal.push('\n'),
                            't' | 'r' => literal.push(' '),
                            other => literal.push(other),
                        }
                    }
                    c => {
                        line += usize::from(c == '\n');
                        literal.push(c);
                        i += 1;
                    }
                }
            }
            i += 1 + hashes;
            literals.push((from, literal));
        } else if at(i) == '\'' && (at(i + 1) == '\\' || at(i + 2) == '\'') {
            // A char literal, never a lifetime: `'"'` must not open a string.
            i += if at(i + 1) == '\\' { 3 } else { 2 };
            while at(i) != '\'' {
                i += 1;
            }
            i += 1;
        } else {
            let c = chars[i];
            line += usize::from(c == '\n');
            code.push(c);
            i += 1;
            // An identifier is read whole, so only one's first letter can open a prefixed literal.
            while ident(c) && ident(at(i)) {
                code.push(chars[i]);
                i += 1;
            }
        }
    }
    Scanned { literals, code }
}

/// Whether a string literal opens at `i`, `"`, `b"`, `c"`, `r#"` or `br#"`: where its text starts, the
/// hashes that close it, and whether it is raw, reading no escape.
fn opens(chars: &[char], i: usize) -> Option<(usize, usize, bool)> {
    let at = |i: usize| chars.get(i).copied().unwrap_or('\0');
    let mut j = i + usize::from(at(i) == 'b' || at(i) == 'c');
    let raw = at(j) == 'r';
    j += usize::from(raw);
    let hashes = chars[j.min(chars.len())..]
        .iter()
        .take_while(|&&c| c == '#')
        .count();
    (at(j + hashes) == '"' && (raw || hashes == 0)).then_some((j + hashes + 1, hashes, raw))
}
