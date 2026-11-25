use std::fmt::{self, Write as _};

use saphyr_parser::{Event, Parser, ScalarStyle, StrInput};
use sauce::format::Name;
use zeroize::Zeroizing;

const PROBLEMS_END: &str = "# sauce: fix the errors above, or quit to cancel";

#[derive(Default)]
pub struct Buffer(Zeroizing<String>);

pub struct Entry<'a> {
    pub name: &'a Name,
    pub note: Option<&'a str>,
    pub cells: String,
    pub machines: String,
    pub stored: Option<&'a str>,
}

pub struct Found {
    pub name: Name,
    pub value: Zeroizing<String>,
    pub line: usize,
}

pub struct LeftOut(String);

/// Holds names only, never buffer text: a key that is not a name can be a value.
pub struct Problem {
    pub line: usize,
    pub message: String,
}

#[derive(Clone, Copy)]
pub struct Saved<'a>(&'a str);

#[derive(Clone, Copy)]
enum Form {
    Plain,
    Block,
    Quoted,
}

struct Comment<'a>(&'a str);

struct Events<'t> {
    parser: Parser<'t, StrInput<'t>>,
}

impl Buffer {
    pub fn render(
        pattern: &str,
        entries: &[Entry<'_>],
        left_out: &mut Vec<LeftOut>,
    ) -> (Self, Vec<Name>) {
        let mut forms: Vec<Option<Form>> = entries
            .iter()
            .map(|entry| {
                Some(
                    entry
                        .stored
                        .map_or(Form::Plain, |value| Form::new(entry.name, value)),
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
            let text = Self::new(pattern, &shown, left_out);
            let names: Vec<&Name> = shown.iter().map(|(entry, _)| entry.name).collect();
            let (found, _) = Saved::new(text.as_str()).parse(&names);
            let wrong: Vec<usize> = entries
                .iter()
                .enumerate()
                .filter(|&(index, entry)| {
                    forms[index].is_some()
                        && found
                            .iter()
                            .find(|found| found.name == *entry.name)
                            .map(|found| found.value.as_str())
                            != Some(entry.stored.unwrap_or(""))
                })
                .map(|(index, _)| index)
                .collect();
            if wrong.is_empty() {
                return (text, omitted);
            }
            for index in wrong {
                let name = entries[index].name;
                forms[index] = if matches!(forms[index], Some(Form::Quoted)) {
                    left_out.push(LeftOut::new(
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

    pub fn reopened(problems: Vec<Problem>, body: &str) -> Self {
        let offset = problems.len() + 1;
        let mut text = Self::default();
        for mut problem in problems {
            problem.line += offset;
            let _ = writeln!(text.0, "# error: {problem}");
        }
        let _ = writeln!(text.0, "{PROBLEMS_END}");
        text.0.push_str(body);
        text
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn new(pattern: &str, entries: &[(&Entry<'_>, Form)], left_out: &[LeftOut]) -> Self {
        let mut text = Self::default();
        let _ = writeln!(text.0, "# sauce edit '{pattern}'");
        let width = entries
            .iter()
            .map(|(entry, _)| {
                let cells = entry.cells.chars().count();
                let gap = if cells == 0 { 0 } else { 2 };
                cells + gap + entry.machines.chars().count()
            })
            .max()
            .unwrap_or(0);
        // A `|+` block keeps the empty lines after it.
        let mut keeps = false;
        for &(entry, form) in entries {
            if !keeps {
                text.0.push('\n');
            }
            if let Some(note) = entry.note {
                text.push_note(note);
            }
            let padding = width - entry.cells.chars().count() - entry.machines.chars().count();
            let _ = writeln!(
                text.0,
                "# {}{}{}",
                entry.cells,
                " ".repeat(padding),
                Comment(&entry.machines)
            );
            if let Some(value) = entry.stored {
                text.push_entry(entry.name, value, form);
                keeps = matches!(form, Form::Block) && value.ends_with("\n\n");
            } else {
                text.push_key(entry.name);
                text.0.push('\n');
                keeps = false;
            }
        }
        if !left_out.is_empty() && !keeps {
            text.0.push('\n');
        }
        for row in left_out {
            let _ = writeln!(text.0, "# {row}");
        }
        text
    }

    fn push_note(&mut self, note: &str) {
        // A Nix `''` string ends in a newline.
        let note = note.trim_end_matches(['\n', '\r']);
        // A lone `\r` ends a YAML comment line, so every YAML line break starts a new one.
        for line in note.split("\r\n").flat_map(|part| part.split(['\n', '\r'])) {
            if line.is_empty() {
                self.0.push_str("#\n");
            } else {
                let _ = writeln!(self.0, "# {}", Comment(line));
            }
        }
    }

    fn push_entry(&mut self, name: &Name, value: &str, form: Form) {
        self.push_key(name);
        match form {
            Form::Plain => {
                self.0.push(' ');
                self.0.push_str(value);
                self.0.push('\n');
            }
            Form::Block => self.push_block(value),
            Form::Quoted => {
                self.0.push(' ');
                let quoted = Zeroizing::new(
                    serde_json::to_string(value).expect("a string always serializes to JSON"),
                );
                self.0.push_str(&quoted);
                self.0.push('\n');
            }
        }
    }

    fn push_key(&mut self, name: &Name) {
        // An implicit YAML key holds 1024 characters at most.
        if name.as_str().len() > 1024 {
            let _ = write!(self.0, "? {name}\n:");
        } else {
            let _ = write!(self.0, "{name}:");
        }
    }

    fn push_block(&mut self, value: &str) {
        // Chomping: `|-` keeps no final newline, `|` one, `|+` all.
        let (indicator, body) = match value.strip_suffix('\n') {
            None => ("|-", value),
            Some(body) if body.ends_with('\n') => ("|+", body),
            Some(body) => ("|", body),
        };
        self.0.push(' ');
        self.0.push_str(indicator);
        self.0.push('\n');
        for line in body.split('\n') {
            if !line.is_empty() {
                self.0.push_str("  ");
                self.0.push_str(line);
            }
            self.0.push('\n');
        }
    }
}

impl fmt::Display for Comment<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A control character could end the comment line.
        for c in self.0.chars() {
            out.write_char(if c.is_control() { '\u{FFFD}' } else { c })?;
        }
        Ok(())
    }
}

impl fmt::Display for LeftOut {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

impl LeftOut {
    pub fn new(name: &Name, reason: &str, command: &str) -> Self {
        Self(format!("○ {name}  {reason}  {command}"))
    }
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

impl<'a> Saved<'a> {
    pub fn new(text: &'a str) -> Self {
        Self(text)
    }

    // Every scalar is a string, so `8080`, `no` and `0042` stay as they are written.
    pub fn parse(self, names: &[&Name]) -> (Vec<Found>, Vec<Problem>) {
        let mut events = Events::new(self.0);
        let mut found = Vec::new();
        let mut problems = Vec::new();
        let mut documents = 0;
        loop {
            let (event, line) = match events.advance() {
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
                    if let Err(problem) = events.entries(names, &mut found, &mut problems) {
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
                    if let Err(problem) = events.skip(&event) {
                        problems.push(problem);
                        break;
                    }
                }
            }
        }
        (found, problems)
    }

    pub fn without_comments(self) -> &'a str {
        let mut rest = self.0;
        while let Some((line, after)) = rest.split_once('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if !(line.is_empty() || line.starts_with('#')) {
                break;
            }
            rest = after;
        }
        rest
    }

    pub fn without_problems(self, errors: usize) -> &'a str {
        let mut rest = self.0;
        for _ in 0..errors {
            match rest.split_once('\n') {
                Some((_, after)) => rest = after,
                None => return self.0,
            }
        }
        match rest.split_once('\n') {
            Some((line, after)) if line.strip_suffix('\r').unwrap_or(line) == PROBLEMS_END => after,
            _ => self.0,
        }
    }
}

impl<'t> Events<'t> {
    fn new(text: &'t str) -> Self {
        Self {
            parser: Parser::new_from_str(text),
        }
    }

    fn advance(&mut self) -> Result<(Event<'t>, usize), Problem> {
        match self.parser.next() {
            Some(Ok((event, span))) => Ok((event, span.start.line())),
            // The parser reason can quote a value.
            Some(Err(error)) => Err(Problem::at(error.marker().line(), "invalid YAML")),
            None => Ok((Event::StreamEnd, 0)),
        }
    }

    fn entries(
        &mut self,
        names: &[&Name],
        found: &mut Vec<Found>,
        problems: &mut Vec<Problem>,
    ) -> Result<(), Problem> {
        loop {
            let (key, line) = self.advance()?;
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
                    self.skip(&other)?;
                    let (value, _) = self.advance()?;
                    self.skip(&value)?;
                    continue;
                }
            };
            let (value, _) = self.advance()?;
            let name = key
                .parse::<Name>()
                .ok()
                .filter(|name| names.contains(&name));
            let Some(name) = name else {
                problems.push(Problem::at(line, "not a secret in this buffer"));
                self.skip(&value)?;
                continue;
            };
            if found.iter().any(|found| found.name == name) {
                problems.push(Problem::at(line, format!("duplicate {name}")));
                self.skip(&value)?;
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
                    self.skip(&other)?;
                }
            }
        }
    }

    fn skip(&mut self, event: &Event<'t>) -> Result<(), Problem> {
        let mut depth: usize = match event {
            Event::MappingStart(..) | Event::SequenceStart(..) => 1,
            _ => return Ok(()),
        };
        while depth > 0 {
            match self.advance()?.0 {
                Event::MappingStart(..) | Event::SequenceStart(..) => depth += 1,
                Event::MappingEnd | Event::SequenceEnd => depth -= 1,
                Event::StreamEnd => return Ok(()),
                _ => {}
            }
        }
        Ok(())
    }
}

impl Form {
    fn new(name: &Name, value: &str) -> Self {
        let candidate = if value.contains('\n') {
            Form::Block
        } else {
            Form::Plain
        };
        let mut text = Buffer::default();
        text.push_entry(name, value, candidate);
        text.0.push_str("# end\n");
        let (back, problems) = Saved::new(text.as_str()).parse(&[name]);
        if problems.is_empty() && back.first().map(|found| found.value.as_str()) == Some(value) {
            candidate
        } else {
            Form::Quoted
        }
    }
}

#[cfg(test)]
mod tests {
    use sauce::format::Name;

    use super::{Buffer, Entry, LeftOut, Saved};

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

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
        let long = |index: usize| match index {
            9 | 13 => 2000,
            10 => 1020,
            _ => 0,
        };
        let names: Vec<Name> = (0..values.len())
            .map(|index| name(&format!("t/{index}{}", "x".repeat(long(index)))))
            .collect();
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
                stored: (!value.is_empty()).then_some(value),
            })
            .collect();
        let mut left_out = vec![LeftOut::new(&name("t/x"), "key pair", "sauce rotate t/x")];
        let (text, omitted) = Buffer::render("t/*", &entries, &mut left_out);
        let text = text.as_str();
        assert_eq!(left_out.len(), 1);
        assert_eq!(omitted, Vec::<Name>::new());
        assert!(text.starts_with(&format!(
            "# sauce edit 't/*'\n\n# first\n#\n# second\n# t/0: injected\n# last\u{FFFD}t/1: x\n# {}notes\nt/0: ",
            " ".repeat(35)
        )));
        assert!(text.contains("\n# generated alphanum, 40<48  notes,offsite\nt/1: "));
        assert!(text.ends_with("\n# ○ t/x  key pair  sauce rotate t/x\n"));
        let wanted: Vec<&Name> = names.iter().collect();
        let (found, problems) = Saved::new(text).parse(&wanted);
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
        let (found, problems) = Saved::new(text).parse(&names);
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
        let problems = |text: &str| Saved::new(text).parse(&names).1.len();
        assert_ne!(problems("a/b: [x\n"), 0);
        assert_ne!(problems("a/b: &x one\n"), 0);
        assert_ne!(problems("a/b: x\n---\na/c: y\n"), 0);
        assert_ne!(problems("just text\n"), 0);
        let (found, problems) = Saved::new("# only comments\n").parse(&names);
        assert!(found.is_empty() && problems.is_empty());
    }
}
