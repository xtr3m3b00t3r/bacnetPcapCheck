//! The report as a terminal would show it, played back like typing.
//!
//! VHS records a terminal, not a browser, so a recording shows the report as plain text. The text
//! comes from the rendered HTML report, never from a second copy of its wording: when the report
//! changes, the next render shows the change. `cargo xtask show-report <report.html>` prints it
//! line by line at a reading pace, so the terminal scrolls slowly while the text arrives.

use std::io::{self, Write};
use std::time::Duration;

/// Elements whose content is not report text.
const SKIPPED: [&str; 3] = ["script", "style", "svg"];

/// Elements whose content is raw text, not markup.
const RAW_TEXT: [&str; 2] = ["script", "style"];

/// Elements with no closing tag.
const VOID: [&str; 4] = ["input", "br", "meta", "link"];

/// The pace of the playback.
pub struct Pace {
    /// Pause after each character.
    pub char_delay: Duration,
    /// Extra pause at the end of each line, so the eye can catch up with the scroll.
    pub line_delay: Duration,
}

/// Prints `text` to `out` one character at a time at `pace`.
pub fn type_out(text: &str, pace: &Pace, out: &mut impl Write) -> io::Result<()> {
    let mut buf = [0u8; 4];
    for c in text.chars() {
        out.write_all(c.encode_utf8(&mut buf).as_bytes())?;
        out.flush()?;
        std::thread::sleep(if c == '\n' {
            pace.char_delay + pace.line_delay
        } else {
            pace.char_delay
        });
    }
    Ok(())
}

/// The visible text of a rendered report, wrapped to `width` columns.
pub fn report_text(html: &str, width: usize) -> String {
    wrap(&extract(html), width)
}

struct Tag<'a> {
    name: String,
    class: &'a str,
    closing: bool,
}

enum Token<'a> {
    Text(&'a str),
    Tag(Tag<'a>),
}

/// Splits markup into text and tags. The report's attributes never contain `>`.
fn tokens(markup: &str) -> Vec<Token<'_>> {
    let mut out = Vec::new();
    let mut rest = markup;
    while !rest.is_empty() {
        let Some(open) = rest.find('<') else {
            out.push(Token::Text(rest));
            break;
        };
        if open > 0 {
            out.push(Token::Text(&rest[..open]));
        }
        let Some(len) = rest[open..].find('>') else {
            break;
        };
        let inside = &rest[open + 1..open + len];
        rest = &rest[open + len + 1..];
        let (closing, inside) = match inside.strip_prefix('/') {
            Some(inside) => (true, inside),
            None => (false, inside),
        };
        let name_end = inside
            .find(|c: char| c.is_whitespace() || c == '/')
            .unwrap_or(inside.len());
        let name = inside[..name_end].to_ascii_lowercase();
        let class = inside
            .split_once(" class=\"")
            .and_then(|(_, after)| after.split_once('"'))
            .map_or("", |(class, _)| class);
        // Script and style content is raw text: a `<` in it is not a tag. Skip to the closing tag.
        let raw = !closing && RAW_TEXT.contains(&name.as_str());
        let close_at = raw
            .then(|| rest.find(&format!("</{name}")))
            .flatten()
            .unwrap_or(0);
        out.push(Token::Tag(Tag {
            name: name.clone(),
            class,
            closing,
        }));
        if raw {
            rest = &rest[close_at..];
        }
    }
    out
}

fn decode(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

/// One cell of a table row, and whether it holds a form control (the report's "done" checkbox).
struct Cell {
    text: String,
    control: bool,
}

#[derive(Default)]
struct Extract {
    lines: Vec<String>,
    /// Text of the block being read, and the prefix it is printed with.
    line: String,
    prefix: String,
    cell: Option<Cell>,
    row: Vec<Cell>,
    labels: Vec<String>,
    in_head: bool,
    rows: usize,
    /// The number of the next step while inside an ordered list.
    step: Option<usize>,
    /// Open elements, for the class on close and the heading check.
    stack: Vec<(String, String)>,
}

fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl Extract {
    /// A blank line, unless the output is empty or already ends in one.
    fn blank(&mut self) {
        if self.lines.last().is_some_and(|l| !l.is_empty()) {
            self.lines.push(String::new());
        }
    }

    fn flush(&mut self) {
        let text = squash(&std::mem::take(&mut self.line));
        let prefix = std::mem::take(&mut self.prefix);
        if !text.is_empty() {
            self.lines.push(format!("{prefix}{text}"));
        }
    }

    fn append(&mut self, text: &str) {
        match &mut self.cell {
            Some(cell) => cell.text.push_str(text),
            None => self.line.push_str(text),
        }
    }

    /// A fix-list row: number, severity and issue on one line, then each other cell on its own
    /// line under its column label. The checkbox column is dropped.
    fn emit_row(&mut self) {
        let shown: Vec<(String, String)> = std::mem::take(&mut self.row)
            .into_iter()
            .enumerate()
            .filter(|(_, cell)| !cell.control)
            .map(|(i, cell)| {
                (
                    self.labels.get(i).cloned().unwrap_or_default(),
                    squash(&cell.text),
                )
            })
            .collect();
        if shown.is_empty() {
            return;
        }
        self.rows += 1;
        let head = shown
            .iter()
            .take(2)
            .map(|(_, text)| text.as_str())
            .collect::<Vec<_>>()
            .join("  ");
        self.lines.push(format!("  {}. {head}", self.rows));
        for (label, text) in shown.iter().skip(2) {
            self.lines.push(format!("     {label}: {text}"));
        }
        self.blank();
    }

    fn open(&mut self, tag: &Tag) {
        match tag.name.as_str() {
            "tr" => self.row.clear(),
            "td" | "th" => {
                self.cell = Some(Cell {
                    text: String::new(),
                    control: false,
                });
            }
            "thead" => {
                self.in_head = true;
                self.labels.clear();
            }
            "input" => {
                if let Some(cell) = &mut self.cell {
                    cell.control = true;
                }
            }
            "ol" => self.step = Some(0),
            "li" => {
                self.flush();
                if let Some(step) = &mut self.step {
                    *step += 1;
                    self.prefix = format!("    {step}. ");
                } else if tag.class.contains("accordion__item") {
                    self.blank();
                }
            }
            "h2" => {
                self.flush();
                self.blank();
            }
            "footer" => {
                self.flush();
                self.blank();
            }
            "p" => {
                self.flush();
                if tag.class.contains("rpt-label") {
                    self.blank();
                }
                if [
                    "rpt-finding-meta",
                    "rpt-evidence",
                    "rpt-frames",
                    "rpt-label",
                ]
                .iter()
                .any(|c| tag.class.contains(c))
                {
                    self.prefix = "  ".to_string();
                }
            }
            _ => {}
        }
    }

    fn close(&mut self, tag: &Tag) {
        match tag.name.as_str() {
            "td" | "th" => {
                if let Some(cell) = self.cell.take() {
                    if self.in_head {
                        self.labels.push(squash(&cell.text));
                    } else {
                        self.row.push(cell);
                    }
                }
            }
            "thead" => self.in_head = false,
            "tr" if !self.in_head => self.emit_row(),
            "ol" => self.step = None,
            "span" => {
                // The header's product name is a title line; the footer's runs into its credit.
                if tag.class.contains("__product") {
                    self.flush();
                } else if tag.class.contains("__app") {
                    self.append(" · ");
                } else {
                    self.append(" ");
                }
            }
            "p" | "div" | "li" | "header" | "button" | "section" => {
                self.flush();
                if ["rpt-frames", "rpt-bluf__stats", "rpt-muted"]
                    .iter()
                    .any(|c| tag.class.contains(c))
                    || tag.name == "header"
                {
                    self.blank();
                }
            }
            _ => {}
        }
    }
}

/// The report's visible text as unwrapped lines. Understands the markup `render_html` writes:
/// headings, paragraphs, the fix-list table, the findings and their numbered steps.
fn extract(html: &str) -> String {
    let body = html.split_once("<body>").map_or(html, |(_, body)| body);
    let mut ex = Extract::default();
    let mut skipping: Option<String> = None;
    for token in tokens(body) {
        match token {
            Token::Text(text) => {
                if skipping.is_none() {
                    let text = decode(text);
                    let upper = ex.stack.last().is_some_and(|(name, _)| name == "h2");
                    ex.append(&if upper { text.to_uppercase() } else { text });
                }
            }
            Token::Tag(tag) => {
                if let Some(name) = &skipping {
                    if tag.closing && tag.name == *name {
                        skipping = None;
                    }
                    continue;
                }
                if SKIPPED.contains(&tag.name.as_str()) && !tag.closing {
                    skipping = Some(tag.name);
                    continue;
                }
                if tag.closing {
                    // A closing tag names no class: the opening tag's is on the stack.
                    let at = ex.stack.iter().rposition(|(name, _)| *name == tag.name);
                    let class = at.map_or(String::new(), |at| ex.stack[at].1.clone());
                    ex.close(&Tag {
                        class: &class,
                        ..tag
                    });
                    if let Some(at) = at {
                        ex.stack.truncate(at);
                    }
                } else {
                    ex.open(&tag);
                    if !VOID.contains(&tag.name.as_str()) {
                        ex.stack.push((tag.name.clone(), tag.class.to_string()));
                    }
                }
            }
        }
    }
    ex.flush();
    let mut lines = ex.lines;
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    lines.join("\n")
}

/// Word-wraps each line to `width` columns. A wrapped line hangs under its text: past the leading
/// spaces, a step number, or a `Label:` prefix.
fn wrap(text: &str, width: usize) -> String {
    let mut out = Vec::new();
    for line in text.lines() {
        let indent = hanging_indent(line);
        let mut current = " ".repeat(line.len() - line.trim_start().len());
        for word in line.split_whitespace() {
            let fits = current.chars().count() + 1 + word.chars().count() <= width;
            if !current.trim().is_empty() && !fits {
                out.push(std::mem::take(&mut current));
                current = " ".repeat(indent);
            } else if !current.trim().is_empty() {
                current.push(' ');
            }
            current.push_str(word);
        }
        out.push(current);
    }
    out.join("\n")
}

fn hanging_indent(line: &str) -> usize {
    let rest = line.trim_start();
    let lead = line.chars().count() - rest.chars().count();
    let step = rest
        .split_once(". ")
        .filter(|(n, _)| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        .map_or(0, |(n, _)| n.chars().count() + 2);
    let label = rest
        .split_once(": ")
        .filter(|(l, _)| !l.contains(' ') && l.chars().next().is_some_and(char::is_uppercase))
        .map_or(0, |(l, _)| l.chars().count() + 2);
    lead + step.max(label)
}
