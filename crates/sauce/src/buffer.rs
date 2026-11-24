//! The YAML buffer of `sauce edit`, as "Editing in one buffer" of `spec/design.md` gives it, for `string` secrets.

use std::fmt::{self, Write as _};

use saphyr_parser::{Event, Parser, ScalarStyle};
use sauce::format::Name;
use zeroize::Zeroizing;

/// One secret in the buffer.
pub struct Entry<'a> {
    pub name: &'a Name,
    /// The `note` of the declaration, on its own lines above the row.
    pub note: Option<&'a str>,
    /// The cells of the row in front of the machines, separated by two spaces.
    pub cells: String,
    /// The machines, as `sauce list` shows them, at the right end of the row.
    pub machines: String,
    /// The value, and `None` for a secret with no file yet, which is an empty entry.
    pub value: Option<&'a str>,
}

/// A value that `sauce` read from a saved buffer.
pub struct Found {
    pub name: Name,
    pub value: Zeroizing<String>,
    /// The line of the entry, from 1.
    pub line: usize,
}

/// What is wrong with a saved buffer, at a line from 1.
///
/// The message is fixed text and at most the name of a secret of the buffer, because a key that is not a name can be a value.
pub struct Problem {
    pub line: usize,
    pub message: String,
}

/// How an entry holds its string.
#[derive(Clone, Copy)]
enum Form {
    Plain,
    Block,
    Quoted,
}

impl fmt::Display for Problem {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "line {}: {}", self.line, self.message)
    }
}

impl Problem {
    pub fn at(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

/// The row of a secret that the buffer leaves out, as `sauce status` gives it: the name, why, and the command that changes it.
pub fn left_out(name: &Name, reason: &str, command: &str) -> String {
    format!("○ {name}  {reason}  {command}")
}

/// Writes the buffer that reads back byte for byte, and gives the names of the entries it leaves out, each with a comment in `left_out`.
pub fn render(
    pattern: &str,
    entries: &[Entry<'_>],
    left_out: &mut Vec<String>,
) -> (Zeroizing<String>, Vec<Name>) {
    let mut forms: Vec<Option<Form>> = entries
        .iter()
        .map(|entry| {
            Some(
                entry
                    .value
                    .map_or(Form::Plain, |value| form(entry.name, value)),
            )
        })
        .collect();
    let mut omitted = Vec::new();
    loop {
        let shown: Vec<(&Entry<'_>, Form)> = entries
            .iter()
            .zip(&forms)
            .filter_map(|(entry, form)| form.map(|form| (entry, form)))
            .collect();
        let text = write(pattern, &shown, left_out);
        let names: Vec<&Name> = shown.iter().map(|(entry, _)| entry.name).collect();
        let (found, _) = parse(&text, &names);
        let wrong: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter(|&(index, entry)| {
                forms[index].is_some()
                    && found
                        .iter()
                        .find(|found| found.name == *entry.name)
                        .map(|found| found.value.as_str())
                        != Some(entry.value.unwrap_or(""))
            })
            .map(|(index, _)| index)
            .collect();
        if wrong.is_empty() {
            return (text, omitted);
        }
        for index in wrong {
            let name = entries[index].name;
            forms[index] = if matches!(forms[index], Some(Form::Quoted)) {
                left_out.push(self::left_out(
                    name,
                    "cannot encode in YAML",
                    &format!("sauce set {name}"),
                ));
                omitted.push(name.clone());
                None
            } else {
                Some(Form::Quoted)
            };
        }
    }
}

/// Reads the values of a saved buffer, and gives every problem it finds next to the values it could read, so that one round of the editor shows all of them.
///
/// `names` are the secrets that the buffer holds; any other key is a problem.
/// Each scalar is a string, so `8080`, `no` and `0042` stay as they are written.
pub fn parse(text: &str, names: &[&Name]) -> (Vec<Found>, Vec<Problem>) {
    let mut events = Parser::new_from_str(text);
    let mut found = Vec::new();
    let mut problems = Vec::new();
    let mut next = || match events.next() {
        Some(Ok((event, span))) => Ok((event, span.start.line())),
        // The reason of the parser can quote the text, so the error gives a fixed reason and the line only.
        Some(Err(error)) => Err(Problem::at(error.marker().line(), "invalid YAML")),
        None => Ok((Event::StreamEnd, 0)),
    };
    let mut documents = 0;
    loop {
        let (event, line) = match next() {
            Ok(next) => next,
            Err(problem) => {
                problems.push(problem);
                break;
            }
        };
        match event {
            Event::StreamEnd => break,
            Event::StreamStart
            | Event::DocumentEnd
            | Event::Nothing
            | Event::SequenceEnd
            | Event::MappingEnd => {}
            Event::DocumentStart(_) => {
                documents += 1;
                if documents > 1 {
                    problems.push(Problem::at(line, "second YAML document not allowed"));
                }
            }
            Event::MappingStart(anchor, tag) if documents == 1 => {
                if anchor != 0 || tag.is_some() {
                    problems.push(Problem::at(line, "anchors and tags are not allowed"));
                }
                if let Err(problem) = entries(&mut next, names, &mut found, &mut problems) {
                    problems.push(problem);
                    break;
                }
            }
            Event::Scalar(text, ScalarStyle::Plain, 0, None) if text.is_empty() => {}
            Event::MappingStart(..)
            | Event::SequenceStart(..)
            | Event::Scalar(..)
            | Event::Alias(_) => {
                problems.push(Problem::at(line, "not a map of name: value"));
                if let Err(problem) = skip(&mut next, &event) {
                    problems.push(problem);
                    break;
                }
            }
        }
    }
    (found, problems)
}

/// The first form that the reader gives back as `value`, with a comment line after it as in the buffer.
fn form(name: &Name, value: &str) -> Form {
    let candidate = if value.contains('\n') {
        Form::Block
    } else {
        Form::Plain
    };
    let mut text = Zeroizing::new(String::new());
    push_entry(&mut text, name, value, candidate);
    text.push_str("# end\n");
    let (back, problems) = parse(&text, &[name]);
    if problems.is_empty() && back.first().map(|found| found.value.as_str()) == Some(value) {
        candidate
    } else {
        Form::Quoted
    }
}

/// Writes the buffer with one form for each entry.
fn write(pattern: &str, entries: &[(&Entry<'_>, Form)], left_out: &[String]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::new());
    let _ = writeln!(text, "# sauce edit '{pattern}'");
    let width = entries
        .iter()
        .map(|(entry, _)| row_width(entry))
        .max()
        .unwrap_or(0);
    // A `|+` block keeps the empty lines after it, so no empty line follows it.
    let mut keeps = false;
    for &(entry, form) in entries {
        if !keeps {
            text.push('\n');
        }
        if let Some(note) = entry.note {
            push_note(&mut text, note);
        }
        push_row(&mut text, entry, width);
        if let Some(value) = entry.value {
            push_entry(&mut text, entry.name, value, form);
            keeps = matches!(form, Form::Block) && value.ends_with("\n\n");
        } else {
            push_key(&mut text, entry.name);
            text.push('\n');
            keeps = false;
        }
    }
    if !left_out.is_empty() && !keeps {
        text.push('\n');
    }
    for row in left_out {
        let _ = writeln!(text, "# {row}");
    }
    text
}

/// `text` with each control character as U+FFFD, so that it stays on one comment line.
fn comment_text(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .collect()
}

/// The width of the row of `entry`: its cells, two spaces, and its machines, which [`comment_text`] keeps at the same number of characters.
fn row_width(entry: &Entry<'_>) -> usize {
    let cells = entry.cells.chars().count();
    let gap = if cells == 0 { 0 } else { 2 };
    cells + gap + entry.machines.chars().count()
}

/// The row above an entry, with the machines right-aligned to `width` so that they form a column.
fn push_row(text: &mut String, entry: &Entry<'_>, width: usize) {
    let padding = width - entry.cells.chars().count() - entry.machines.chars().count();
    let _ = writeln!(
        text,
        "# {}{}{}",
        entry.cells,
        " ".repeat(padding),
        comment_text(&entry.machines)
    );
}

/// One comment line for each line of `note`, split at every YAML line break, because a lone `\r` would end the comment for the reader.
///
/// Empty lines at the end are dropped, because a Nix `''` string ends in a newline.
fn push_note(text: &mut String, note: &str) {
    let note = note.trim_end_matches(['\n', '\r']);
    for line in note.split("\r\n").flat_map(|part| part.split(['\n', '\r'])) {
        if line.is_empty() {
            text.push_str("#\n");
        } else {
            let _ = writeln!(text, "# {}", comment_text(line));
        }
    }
}

/// One entry, `name: value` in `form`, with its line end.
fn push_entry(text: &mut String, name: &Name, value: &str, form: Form) {
    push_key(text, name);
    match form {
        Form::Plain => {
            text.push(' ');
            text.push_str(value);
            text.push('\n');
        }
        Form::Block => block(text, value),
        Form::Quoted => {
            text.push(' ');
            let quoted = Zeroizing::new(
                serde_json::to_string(value).expect("a string always serializes to JSON"),
            );
            text.push_str(&quoted);
            text.push('\n');
        }
    }
}

/// `name:`, or `? name` and `:` on the next line for a name longer than the 1024 characters of an implicit YAML key.
fn push_key(text: &mut String, name: &Name) {
    if name.as_str().len() > 1024 {
        let _ = write!(text, "? {name}\n:");
    } else {
        let _ = write!(text, "{name}:");
    }
}

/// A `|` block with the chomping that keeps the newlines at the end exact: `|-` for none, `|` for one and `|+` for more.
fn block(text: &mut String, value: &str) {
    let (indicator, body) = match value.strip_suffix('\n') {
        None => ("|-", value),
        Some(body) if body.ends_with('\n') => ("|+", body),
        Some(body) => ("|", body),
    };
    text.push(' ');
    text.push_str(indicator);
    text.push('\n');
    for line in body.split('\n') {
        if !line.is_empty() {
            text.push_str("  ");
            text.push_str(line);
        }
        text.push('\n');
    }
}

/// Reads the pairs of the top-level map, up to its end.
fn entries<'t>(
    next: &mut impl FnMut() -> Result<(Event<'t>, usize), Problem>,
    names: &[&Name],
    found: &mut Vec<Found>,
    problems: &mut Vec<Problem>,
) -> Result<(), Problem> {
    loop {
        let (key, line) = next()?;
        let key = match key {
            Event::MappingEnd => return Ok(()),
            Event::Scalar(key, _, anchor, tag) => {
                if anchor != 0 || tag.is_some() {
                    problems.push(Problem::at(line, "anchors and tags are not allowed"));
                }
                key.into_owned()
            }
            other => {
                problems.push(Problem::at(line, "a key must be a name"));
                skip(next, &other)?;
                let (value, _) = next()?;
                skip(next, &value)?;
                continue;
            }
        };
        let (value, _) = next()?;
        let name = key
            .parse::<Name>()
            .ok()
            .filter(|name| names.contains(&name));
        let Some(name) = name else {
            // A key in the wrong place can be a value, so the error does not quote it.
            problems.push(Problem::at(line, "not a secret in this buffer"));
            skip(next, &value)?;
            continue;
        };
        if found.iter().any(|found| found.name == name) {
            problems.push(Problem::at(line, format!("duplicate {name}")));
            skip(next, &value)?;
            continue;
        }
        match value {
            Event::Scalar(value, _, 0, None) => found.push(Found {
                name,
                value: Zeroizing::new(value.into_owned()),
                line,
            }),
            Event::Scalar(..) | Event::Alias(_) => {
                problems.push(Problem::at(
                    line,
                    format!("{name} has an anchor, alias or tag"),
                ));
            }
            other => {
                problems.push(Problem::at(line, format!("{name} is not a string")));
                skip(next, &other)?;
            }
        }
    }
}

/// Reads past the list or map that `event` starts.
fn skip<'t>(
    next: &mut impl FnMut() -> Result<(Event<'t>, usize), Problem>,
    event: &Event<'t>,
) -> Result<(), Problem> {
    let mut depth: usize = match event {
        Event::MappingStart(..) | Event::SequenceStart(..) => 1,
        _ => return Ok(()),
    };
    while depth > 0 {
        match next()?.0 {
            Event::MappingStart(..) | Event::SequenceStart(..) => depth += 1,
            Event::MappingEnd | Event::SequenceEnd => depth -= 1,
            Event::StreamEnd => return Ok(()),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use sauce::format::Name;

    use super::{Entry, left_out, parse, render};

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    /// Each value comes back from the buffer that `render` writes, whatever its form, and no line of a note reaches the YAML.
    #[test]
    fn every_string_comes_back_from_the_buffer() {
        let values = [
            "example-password",
            "8080",
            "no",
            "0042",
            "a: b",
            "#x",
            " x",
            "\"x\"",
            "SIP_USER=1001\nSIP_REALM=sip.example.com\n",
            "no newline\nat the end",
            "two newlines\n\n",
            "  indented\nfirst line\n",
            "tab\tand \u{7} bell",
            "",
        ];
        // Names of 1024 characters and more test the limit of an implicit YAML key.
        let long = |index: usize| match index {
            9 | 13 => 2000,
            10 => 1020,
            _ => 0,
        };
        let names: Vec<Name> = (0..values.len())
            .map(|index| name(&format!("t/{index}{}", "x".repeat(long(index)))))
            .collect();
        // Each YAML line break starts a new comment line, and a lone `\r` would otherwise end the comment and make the rest a key.
        let note = "first\n\nsecond\rt/0: injected\r\nlast\u{85}t/1: x\r\n\r\n";
        let entries: Vec<Entry<'_>> = names
            .iter()
            .zip(values)
            .enumerate()
            .map(|(index, (name, value))| Entry {
                name,
                note: Some(note),
                cells: if index % 2 == 0 {
                    String::new()
                } else {
                    String::from("generated alphanum, 40<48")
                },
                machines: String::from(if index % 2 == 0 {
                    "notes"
                } else {
                    "notes,offsite"
                }),
                value: (!value.is_empty()).then_some(value),
            })
            .collect();
        let mut left_out = vec![left_out(&name("t/x"), "key pair", "sauce rotate t/x")];
        let (text, omitted) = render("t/*", &entries, &mut left_out);
        assert_eq!(left_out.len(), 1);
        assert_eq!(omitted, Vec::<Name>::new());
        assert!(text.starts_with(&format!(
            "# sauce edit 't/*'\n\n# first\n#\n# second\n# t/0: injected\n# last\u{FFFD}t/1: x\n# {}notes\nt/0: ",
            " ".repeat(35)
        )));
        assert!(text.contains("\n# generated alphanum, 40<48  notes,offsite\nt/1: "));
        assert!(text.ends_with("\n# ○ t/x  key pair  sauce rotate t/x\n"));
        let wanted: Vec<&Name> = names.iter().collect();
        let (found, problems) = parse(&text, &wanted);
        assert!(problems.is_empty());
        for (name, value) in names.iter().zip(values) {
            let back = found.iter().find(|found| found.name == *name).unwrap();
            assert_eq!(back.value.as_str(), value, "{name}");
        }
        assert!(text.contains("t/1: 8080\n"));
        assert!(text.contains("t/4: \"a: b\"\n"));
        assert!(text.contains("t/8: |\n  SIP_USER=1001\n"));
        assert!(text.contains(&format!("\n? {}\n: |-\n", names[9])));
        assert!(text.contains(&format!("\n{}: ", names[10])));
    }

    #[test]
    fn a_saved_buffer_gives_every_problem_with_its_line() {
        let (known, other) = (name("a/b"), name("a/c"));
        let names = [&known, &other];
        let text = "a/b: one\na/b: two\na/c:\n  - x\nz/z: y\n";
        let (found, problems) = parse(text, &names);
        assert_eq!(found.len(), 1);
        let shown: Vec<String> = problems.iter().map(ToString::to_string).collect();
        assert_eq!(
            shown,
            [
                "line 2: duplicate a/b",
                "line 3: a/c is not a string",
                "line 5: not a secret in this buffer",
            ]
        );
        let problems = |text: &str| parse(text, &names).1.len();
        assert_ne!(problems("a/b: [x\n"), 0);
        assert_ne!(problems("a/b: &x one\n"), 0);
        assert_ne!(problems("a/b: x\n---\na/c: y\n"), 0);
        assert_ne!(problems("just text\n"), 0);
        let (found, problems) = parse("# only comments\n", &names);
        assert!(found.is_empty() && problems.is_empty());
    }
}
