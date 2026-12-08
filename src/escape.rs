//! Terminal escaping for text swoosh did not write.
//!
//! [`Escaped`] and [`EscapedPath`] cap output and mark a cut with `...`.
//! [`EscapedComplete`] uses the same escapes without a length cap; callers must
//! bound its input independently. Both forms escape controls and characters that
//! hide or reorder text. [`peer_cell`] escapes the same way and cuts to the room a
//! line has left, so peer text beside swoosh's words never wraps onto a line of its own.
//!
//! [`error_head`] is the one line a report shows by default: its outermost message, with a system error's
//! kind in swoosh's words ([`kind_words`]) after it. The causes under it are for the log.

use core::fmt;
use std::io;
use std::path::Path;

use crate::home::{LooseFile, NotAFile, Unlockable};

/// The longest an escaped text renders, in characters of output. Text from another machine is bounded
/// only by its frame, so the cap bounds what reaches a line.
pub const MAX_ESCAPED: usize = 256;

/// Letters that render as blank space on a terminal. `char::escape_debug` treats them as printable and
/// passes them raw, so a name made only of them would print as nothing and two such names would look
/// alike. They cannot forge a line or drive a terminal; they are escaped so a name is never invisible.
pub(crate) const BLANK_LETTERS: [char; 5] =
    ['\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}', '\u{2800}'];

/// Text as it may appear on a line: control characters escaped and the length capped.
///
/// `char::escape_debug` escapes C0 and C1 controls, DEL, the format characters that reorder or hide text
/// (a bidi override, a zero-width space), quotes and the backslash, and grapheme-extending marks (a
/// combining accent renders as `\u{...}`); letters that print as blank space render as `\u{...}` too.
/// Printable text is left alone.
///
/// Escapes are written whole: when the next complete escape would pass [`MAX_ESCAPED`], the render
/// writes the `...` cut marker and stops, so the cut never lands inside a sequence.
#[derive(Debug, Clone, Copy)]
pub struct Escaped<'a>(pub &'a str);

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_with_limit(f, Some(MAX_ESCAPED))
    }
}

/// Complete terminal escaping without an output-length cap.
///
/// Uses the same escape policy as [`Escaped`], but never adds a cut marker.
/// It borrows the input and writes directly to the formatter without allocating;
/// formatter errors are returned.
///
/// Use only for text whose input size the caller has already bounded. This wrapper
/// does not enforce that bound.
pub struct EscapedComplete<'a>(pub &'a str);

impl fmt::Display for EscapedComplete<'_> {
    /// Write the complete escaped input without allocating; return formatter errors.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Escaped(self.0).fmt_with_limit(f, None)
    }
}

impl Escaped<'_> {
    /// Apply the shared escape policy with an optional output-character budget.
    ///
    /// `Some(limit)` counts whole escapes and writes `...` before an escape would
    /// exceed the budget. `None` streams all escapes without counting or a cut marker.
    /// Both paths borrow the input, allocate nothing and return formatter errors.
    fn fmt_with_limit(&self, f: &mut fmt::Formatter<'_>, limit: Option<usize>) -> fmt::Result {
        let mut remaining = limit;
        for ch in self.0.chars() {
            let blank = BLANK_LETTERS.contains(&ch);
            if let Some(left) = remaining.as_mut() {
                // Charge only whole escapes; subtraction also handles a usize::MAX budget.
                let width = if blank {
                    ch.escape_unicode().len()
                } else {
                    ch.escape_debug().len()
                };
                if width > *left {
                    return f.write_str("...");
                }
                *left -= width;
            }
            escape(ch, f)?;
        }
        Ok(())
    }
}

/// Write one scalar as a line shows it: a blank letter as its code point, anything else as
/// `char::escape_debug` writes it, which leaves printable text alone.
fn escape(ch: char, out: &mut impl fmt::Write) -> fmt::Result {
    if BLANK_LETTERS.contains(&ch) {
        write!(out, "{}", ch.escape_unicode())
    } else {
        write!(out, "{}", ch.escape_debug())
    }
}

/// The most columns `text` can fill in any terminal, the bound [`peer_cell`] cuts by: one per ASCII
/// scalar, two per any other.
pub fn columns(text: &str) -> usize {
    text.chars()
        .map(|scalar| if scalar.is_ascii() { 1 } else { 2 })
        .sum()
}

/// The mark a cut [`peer_cell`] ends in. It is not ASCII, so it costs two columns like any other such
/// scalar.
pub const CELL_CUT: char = '…';

/// Peer text as it sits on a line beside swoosh's own words: escaped as [`Escaped`] escapes it, then cut
/// so it fills at most `budget` terminal columns, marked with [`CELL_CUT`].
///
/// The count is an upper bound, never a width table: an ASCII scalar costs one column and every other
/// scalar costs two, the most one fills in any terminal. So a cell of wide glyphs (CJK, full-width
/// letters) can never fill more room than it was given, wrap at the screen's edge, and start a forged
/// line with the text after it. A zero-width scalar costs two as well, so a flood of them is cut like any
/// other text. The price is that a name in a wide script shows fewer glyphs than a table would allow.
/// An escape is kept whole or cut whole, never split. A budget under two holds only the mark, which is
/// swoosh's own glyph: a cut cell is at least the mark.
///
/// A cut is logged at debug with the whole text, so `RUST_LOG=debug` shows what the line left out.
pub fn peer_cell(text: &str, budget: usize) -> String {
    let (cell, cut) = cut(text, budget);
    if cut {
        tracing::debug!(text = %EscapedComplete(text), "peer text was cut to the room its line leaves");
    }
    cell
}

/// [`peer_cell`]'s cell, and whether it was cut.
fn cut(text: &str, budget: usize) -> (String, bool) {
    cut_pieces(
        text.chars().map(|ch| {
            let mut piece = String::new();
            // Writing to a `String` cannot fail.
            let _ = escape(ch, &mut piece);
            piece
        }),
        budget,
    )
}

/// `pieces` joined and cut to `budget` columns as [`peer_cell`] cuts, and whether they were cut. A piece
/// is kept whole or cut whole, never split, so an escape never ends half written.
fn cut_pieces(pieces: impl Iterator<Item = String>, budget: usize) -> (String, bool) {
    let mut cell = String::new();
    let mut used = 0;
    // Where the cell could end with the cut mark still inside the budget, and its length then.
    let mut fits_cut = 0;
    for piece in pieces {
        let next = used + columns(&piece);
        if next > budget {
            cell.truncate(fits_cut);
            cell.push(CELL_CUT);
            return (cell, true);
        }
        cell.push_str(&piece);
        used = next;
        if used + 2 <= budget {
            fits_cut = cell.len();
        }
    }
    (cell, false)
}

/// Text [`escape`] already wrote, split back into its pieces: a scalar, or a whole escape. A backslash
/// there always opens an escape (one the text held is written `\\`), which runs one scalar on, or to its
/// `}` for a `\u{..}`.
fn escaped_pieces(escaped: &str) -> impl Iterator<Item = String> + '_ {
    let mut chars = escaped.chars();
    core::iter::from_fn(move || {
        let ch = chars.next()?;
        let mut piece = String::from(ch);
        if ch == '\\' {
            let Some(next) = chars.next() else {
                return Some(piece);
            };
            piece.push(next);
            if next == 'u' {
                for ch in chars.by_ref() {
                    piece.push(ch);
                    if ch == '}' {
                        break;
                    }
                }
            }
        }
        Some(piece)
    })
}

/// The widest line swoosh prints, in columns.
pub const LINE_WIDTH: usize = 80;

/// The least room peer text keeps beside swoosh's words; with less, it takes a detail line of its own,
/// so a true word the person can read is never shrunk to a mark.
pub const PEER_FLOOR: usize = 16;

/// The room peer text has on a detail line of its own: the line, less its indent of two and the last
/// column.
pub const DETAIL_ROOM: usize = LINE_WIDTH - 2 - 1;

/// The columns left for peer text on a line whose own words take `taken` columns: what a line holds, less
/// one, so a line that ends in peer text cut to this room never wraps.
pub fn room(taken: usize) -> usize {
    LINE_WIDTH.saturating_sub(taken + 1)
}

/// The columns left for peer text at the end of a refusal's head, after `error: ` and `words`.
pub fn head_room(words: &str) -> usize {
    room("error: ".len() + columns(words))
}

/// The label a peer's text takes on a detail line of its own, value after it. Alone on a line, peer text
/// would read as swoosh's own sentence; under a label it reads as a row whose value someone else wrote.
const REASON: &str = "  reason   ";

/// The room a value has on a [`reason_row`]: [`DETAIL_ROOM`], which already holds the label's indent,
/// less the rest of the label.
pub const REASON_ROOM: usize = DETAIL_ROOM + 2 - REASON.len();

/// Peer `text` on a detail line of its own, labelled as a row, `  reason   <text>`, and cut as a
/// [`peer_cell`] to [`REASON_ROOM`].
pub fn reason_row(text: &str) -> String {
    format!("{REASON}{}", peer_cell(text, REASON_ROOM))
}

/// [`reason_row`] for text already escaped where it entered, whose first line it labels and cuts to
/// [`REASON_ROOM`] by the same column count, an escape kept whole, without escaping it again (which
/// would double every backslash an escape wrote). Any further lines are swoosh's own and keep their place under it.
pub fn escaped_reason_row(escaped: &str) -> String {
    let (first, rest) = escaped
        .split_once('\n')
        .map_or((escaped, None), |(first, rest)| (first, Some(rest)));
    let (value, _) = cut_pieces(escaped_pieces(first), REASON_ROOM);
    match rest {
        Some(rest) => format!("{REASON}{value}\n{rest}"),
        None => format!("{REASON}{value}"),
    }
}

/// Peer `text` placed after swoosh's `words` on a line whose start takes `taken` columns, closed by
/// `close` (a `)`, or nothing): on the line, cut to its room, while that room is at least [`PEER_FLOOR`];
/// else as a [`reason_row`] under `words`, with `words` losing a trailing space or opening parenthesis.
pub fn beside(taken: usize, words: &str, text: &str, close: &str) -> String {
    let room = room(taken + columns(words) + columns(close));
    if room >= PEER_FLOOR {
        return format!("{words}{}{close}", peer_cell(text, room));
    }
    let words = words.trim_end_matches([' ', '(']);
    format!("{words}\n{}", reason_row(text))
}

/// A path as it may appear on a line: [`Escaped`] over its lossy text. A home's directory names, and the
/// names of the files in it, are whatever whoever made them chose.
#[derive(Debug, Clone, Copy)]
pub struct EscapedPath<'a>(pub &'a Path);

impl fmt::Display for EscapedPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Escaped(&self.0.to_string_lossy()).fmt(f)
    }
}

/// The room a row's value has after its label (`  file   `, `  copy   `, `  home   `, `  dir    `, each as
/// wide), less the line's last column, as [`room`] counts it.
const ROW_ROOM: usize = LINE_WIDTH - "  file   ".len() - 1;

/// `path` as a row's value: escaped, and cut to the room the row leaves, as every row of text swoosh did not
/// write is, so a path of wide glyphs cannot wrap onto a line of its own.
pub fn path_cell(path: &Path) -> String {
    peer_cell(&path.to_string_lossy(), ROW_ROOM)
}

/// A row for a path the person typed or must use, `  <label>  <path>`: escaped and whole, never cut or
/// capped, since the person may copy it. A path is bounded by the system's own limit, so the uncapped form is
/// safe here. Where the row would pass 80, or the path is not ASCII and so may be wider than it counts, the
/// label stands alone and the path takes its own line at indent four, as a screen stacks a row whose value
/// does not fit beside its label.
pub fn typed_path_row(label: &str, path: &Path) -> String {
    typed_path_rows(label.len() + "    ".len(), &[(label, path)])
}

/// The rows of one block, each a [`typed_path_row`], their values in one column: `column` counts from the
/// line's start to the value, the block's widest label and its indent and gap included. Either every row
/// fits beside its label or every row stacks, so no value sits beside its label above or below one that
/// stands alone.
pub fn typed_path_rows(column: usize, rows: &[(&str, &Path)]) -> String {
    let values: Vec<_> = rows
        .iter()
        .map(|(_, path)| EscapedComplete(&path.to_string_lossy()).to_string())
        .collect();
    let beside = values
        .iter()
        .all(|value| value.is_ascii() && column + value.len() <= LINE_WIDTH);
    let lines: Vec<_> = rows
        .iter()
        .zip(&values)
        .map(|((label, _), value)| {
            if beside {
                format!("{:<column$}{value}", format!("  {label}"))
            } else {
                format!("  {label}\n    {value}")
            }
        })
        .collect();
    lines.join("\n")
}

/// `path` as a printed command's operand, so the command runs as pasted: bare where it starts with `/` or `.` and
/// holds only characters no shell reads specially; else single-quoted, a `'` in it written `'\''`, so a
/// `~` anywhere (zsh's `extendedglob` reads one mid-word), or a leading `=` or `-`, is never expanded or
/// read as an option. `None` where the path is not text or holds a character the escaper writes as an escape (a control, one that hides or reorders text): the
/// row prints it escaped, and a command that would not run as printed is not printed. A quote or a
/// backslash, which the escaper also escapes, is plain text inside single quotes.
pub(crate) fn shell_operand(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    let plain = |c: char| {
        matches!(c, '\'' | '"' | '\\') || (!BLANK_LETTERS.contains(&c) && c.escape_debug().eq([c]))
    };
    if !text.chars().all(plain) {
        return None;
    }
    let bare = text.starts_with(['/', '.'])
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./:@%+=,-".contains(c));
    if bare {
        return Some(text.to_owned());
    }
    Some(format!("'{}'", text.replace('\'', r"'\''")))
}

/// A directory as a command swoosh prints names it: [`shell_operand`]'s form, so it runs as pasted, else, for
/// a path no command can name as printed, the placeholder `<dir>`. The row beside the command shows the path
/// escaped; its escaped form is never printed into a command, where a `;` or `|` in it would run on paste.
pub fn command_path(path: &Path) -> String {
    command_operand(path, "<dir>")
}

/// A file as a command swoosh prints names it: as [`command_path`], with the placeholder `<path>`.
pub fn command_file(path: &Path) -> String {
    command_operand(path, "<path>")
}

/// [`shell_operand`]'s form of `path`, else `placeholder`.
fn command_operand(path: &Path, placeholder: &str) -> String {
    shell_operand(path).unwrap_or_else(|| placeholder.to_owned())
}

/// An error and its full cause chain as one `outer: inner` string, the form a remote error takes before
/// it goes through [`Escaped`]: the causes carry another machine's text as much as the outer message does
/// (a refusal detail, the reason a peer gave for closing).
pub fn causes(error: &dyn core::error::Error) -> String {
    let mut chain = error.to_string();
    let mut next = error.source();
    while let Some(cause) = next {
        chain.push_str(": ");
        chain.push_str(&cause.to_string());
        next = cause.source();
    }
    chain
}

/// A report as `main` prints it, its whole chain flattened into one escaped message. A connect's cause
/// carries the reason the peer gave for closing and a gate's refusal carries the peer's own detail, and
/// iroh nests that text several causes deep, so the whole chain is the only boundary: it is escaped here,
/// where it leaves the reach, with its words as they were, and cut to the room an `error:` line leaves.
/// The chain runs swoosh's words first and the peer's deepest, so a cut takes the peer's text first.
pub fn escaped_report(error: eyre::Report) -> eyre::Report {
    eyre::eyre!("{}", peer_cell(&format!("{error:#}"), head_room("")))
}

/// Log `report`'s whole cause chain, the part [`error_head`] leaves off the line: at `debug` under the
/// `swoosh::cause` target, so `RUST_LOG=swoosh::cause=debug` shows only the chains and the default log
/// none. Every message outermost first, joined by `: `, each through [`Escaped`] rather than the
/// subscriber's escaping, which passes CR and LF: a cause can hold another machine's text, and it must not
/// forge a log line. The chain is rendered only when the event is on.
pub fn log_causes(report: &eyre::Report) {
    tracing::debug!(target: "swoosh::cause", chain = %EscapedChain(report), "error");
}

/// A report's chain as [`log_causes`] logs it: every message, outermost first, each through [`Escaped`],
/// joined by `: `.
struct EscapedChain<'a>(&'a eyre::Report);

impl fmt::Display for EscapedChain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, cause) in self.0.chain().enumerate() {
            if at > 0 {
                f.write_str(": ")?;
            }
            Escaped(&cause.to_string()).fmt(f)?;
        }
        Ok(())
    }
}

/// swoosh's words for a system error's kind, read after a head as the state of the thing it names
/// (`could not read <path>: permission denied`), or `None` for a kind it has none for, where the head
/// stands alone. One wording per kind, for any head. The words are picked by a kind computed on this
/// machine, so neither the system's text nor a peer's reaches a line through them.
pub fn kind_words(kind: io::ErrorKind) -> Option<&'static str> {
    Some(match kind {
        io::ErrorKind::NotFound => "not found",
        io::ErrorKind::PermissionDenied => "permission denied",
        io::ErrorKind::NotADirectory => "not a directory",
        io::ErrorKind::IsADirectory => "is a directory",
        io::ErrorKind::AlreadyExists => "already exists",
        io::ErrorKind::StorageFull => "the disk is full",
        io::ErrorKind::ReadOnlyFilesystem => "the disk is read-only",
        io::ErrorKind::AddrInUse => "already in use",
        io::ErrorKind::TimedOut => "timed out",
        _ => return None,
    })
}

/// [`kind_words`] as the end of a head: `: <words>`, or nothing for a kind with none.
#[derive(Debug, Clone, Copy)]
pub struct KindTail(pub io::ErrorKind);

impl fmt::Display for KindTail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match kind_words(self.0) {
            Some(words) => write!(f, ": {words}"),
            None => Ok(()),
        }
    }
}

/// `report` as a refusal's line shows it by default: its outermost message, with the innermost
/// `io::Error`'s kind in [`kind_words`]'s words joined to the head's first line. An `io::Error` carrying
/// a [`LooseFile`] or a [`NotAFile`] is the line whole: it names the file, the fault and any fix, and a
/// kind after it would repeat it. One carrying an [`Unlockable`] puts that reason after the head in place
/// of the kind: it tells a planted lock file from a fault, which a kind cannot. Every other cause stays off
/// the line; the caller logs the chain.
///
/// The innermost `io::Error` is the one that names what the system refused; any above it wrap it. One
/// that is the outermost message itself has no head of swoosh's to follow, so the line is that message.
pub fn error_head(report: &eyre::Report) -> String {
    let head = report.to_string();
    let Some((at, innermost)) = report
        .chain()
        .enumerate()
        .filter_map(|(at, cause)| cause.downcast_ref::<io::Error>().map(|found| (at, found)))
        .next_back()
    else {
        return head;
    };
    if let Some(inner) = innermost.get_ref()
        && let Some(whole) = inner
            .downcast_ref::<LooseFile>()
            .map(ToString::to_string)
            .or_else(|| inner.downcast_ref::<NotAFile>().map(ToString::to_string))
    {
        return whole;
    }
    if at == 0 {
        return head;
    }
    // The reason is a clause of the head's sentence, so it joins the first line; a head's detail lines
    // keep their place under it.
    let tail = match innermost
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Unlockable>())
    {
        Some(why) => format!(": {why}"),
        None => KindTail(innermost.kind()).to_string(),
    };
    match head.split_once('\n') {
        Some((first, rest)) => format!("{first}{tail}\n{rest}"),
        None => format!("{head}{tail}"),
    }
}

#[cfg(test)]
#[path = "escape_tests.rs"]
mod escape_tests;
