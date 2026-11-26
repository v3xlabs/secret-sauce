//! Results go to stdout; questions, requests, warnings before a request and errors go to stderr.

use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    io::{self, BufRead, IsTerminal as _, Write as _},
};

use sauce::{
    derive::rewrite::Derived,
    format::Name,
    issuer::{Declaration, Inputs, Plugin, RequestError},
    manifest::Secret,
    progress::Step,
};

use crate::terminal::color::{Color, Folders, Palette};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Done,
    Warning,
    Failed,
    Skipped,
}

pub struct Paint {
    palette: Palette,
    folders: Folders,
}

pub struct Say {
    pub out: Paint,
    pub err: Paint,
}

impl Say {
    pub fn new(secrets: &BTreeMap<Name, Secret<'_>>) -> Self {
        let paint = |palette: Palette| Paint {
            palette,
            folders: palette.folders(secrets.keys().map(Name::as_str)),
        };
        Self {
            out: paint(Palette::stdout()),
            err: paint(Palette::stderr()),
        }
    }
}

impl Paint {
    pub fn mark(&self, mark: Mark) -> impl fmt::Display {
        let (color, glyph) = match mark {
            Mark::Done => (Color::Green, '✓'),
            Mark::Warning => (Color::Yellow, '!'),
            Mark::Failed => (Color::Red, '✗'),
            Mark::Skipped => (Color::Dim, '○'),
        };
        self.palette.paint(color, glyph)
    }

    pub fn name(&self, name: &str) -> impl fmt::Display {
        self.folders.strong(name)
    }

    pub fn host(&self, plugin: &dyn Plugin, host: impl fmt::Display) -> impl fmt::Display {
        self.palette.brand(Some(plugin.brand()), host)
    }

    pub fn brand(&self, plugin: Option<&dyn Plugin>, text: impl fmt::Display) -> impl fmt::Display {
        self.palette.brand(plugin.map(Plugin::brand), text)
    }

    pub fn dim(&self, text: impl fmt::Display) -> impl fmt::Display {
        self.palette.paint(Color::Dim, text)
    }

    pub fn bold(&self, text: impl fmt::Display) -> impl fmt::Display {
        self.palette.paint(Color::Bold, text)
    }

    pub fn paint(&self, color: Color, text: impl fmt::Display) -> impl fmt::Display {
        self.palette.paint(color, text)
    }

    pub fn link(&self, url: &str) -> impl fmt::Display {
        self.palette.link(url)
    }

    pub fn links(&self, text: &str) -> String {
        let mut shown = String::with_capacity(text.len());
        for (index, word) in text.split(' ').enumerate() {
            if index > 0 {
                shown.push(' ');
            }
            if !(word.starts_with("https://") || word.starts_with("http://")) {
                shown.push_str(word);
                continue;
            }
            let url = word.trim_end_matches(['.', ',', ')']);
            shown.push_str(&self.link(url).to_string());
            shown.push_str(&word[url.len()..]);
        }
        shown
    }

    pub fn question(&self, question: impl fmt::Display, yes: bool) -> impl fmt::Display {
        let choices = if yes { "[Y/n]" } else { "[y/N]" };
        format!(
            "{} {question} {} ",
            self.bold('?'),
            self.palette.paint(Color::Dim, choices)
        )
    }

    pub fn header(
        &self,
        name: &Name,
        plugin: &dyn Plugin,
        declaration: &Declaration,
        inputs: &Inputs<'_>,
    ) {
        let description = plugin
            .describe(name, declaration, inputs)
            .expect("the manifest check described the declaration");
        println!(
            "{}  {}",
            self.name(name.as_str()),
            self.dim(&description.summary)
        );
    }

    pub fn cancelled(&self) {
        println!("{} Cancelled. Nothing was sent.", self.mark(Mark::Skipped));
    }

    pub fn derived(&self, derived: &Derived<'_>) {
        let version = derived
            .version()
            .expect("a sealed derived secret has a next version");
        println!(
            "{} Derived {} {}",
            self.mark(Mark::Done),
            self.name(derived.name().as_str()),
            self.dim(format!("(v{version})"))
        );
    }
}

#[must_use = "the line ends with the result of the request"]
pub struct Request {
    palette: Palette,
    _hidden: Step,
}

impl Request {
    pub fn start(paint: &Paint, what: impl fmt::Display) -> Self {
        let hidden = Step::hide();
        let mut stderr = io::stderr().lock();
        let _ = write!(stderr, "{} {what}… ", paint.palette.paint(Color::Bold, '→'));
        let _ = stderr.flush();
        Self {
            palette: paint.palette,
            _hidden: hidden,
        }
    }

    pub fn end<T>(self, result: Result<T, RequestError>) -> Result<T, RequestError> {
        match &result {
            Ok(_) => self.done(),
            Err(error) => self.fail(error),
        }
        result
    }

    pub fn fail(self, error: &RequestError) {
        match error {
            RequestError::Refused { .. } | RequestError::Status { .. } => {
                self.finish(Color::Red, "refused");
            }
            _ => self.finish(Color::Red, "failed"),
        }
    }

    pub fn done(self) {
        self.finish(Color::Green, "done");
    }

    pub fn rejected(self) {
        self.finish(Color::Red, "rejected");
    }

    fn finish(self, color: Color, word: &str) {
        eprintln!("{}", self.palette.paint(color, word));
    }
}

/// Without a terminal or at the end of the input, the answer is no.
pub fn ask(paint: &Paint, question: impl fmt::Display, yes: bool) -> io::Result<bool> {
    let mut stderr = io::stderr().lock();
    if !(io::stdin().is_terminal() && stderr.is_terminal()) {
        return Ok(false);
    }
    write!(stderr, "{}", paint.question(question, yes))?;
    stderr.flush()?;
    answer(io::stdin().lock(), yes)
}

fn answer(mut input: impl BufRead, yes: bool) -> io::Result<bool> {
    let mut line = String::new();
    if input.read_line(&mut line)? == 0 {
        return Ok(false);
    }
    Ok(match line.trim() {
        "" => yes,
        answer => matches!(answer, "y" | "Y"),
    })
}

pub fn terminal() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

/// Names every request of an action, so the question that asks first covers them all.
pub fn sends(requests: &[&str]) -> String {
    let count = match requests.len() {
        1 => String::from("1 request"),
        count => format!("{count} requests"),
    };
    format!("It sends {count}: {}.", requests.join(", "))
}

pub fn error(error: &dyn Error) {
    let palette = Palette::stderr();
    let text = error.to_string();
    let mut lines = text.lines();
    eprintln!(
        "{} {}",
        palette.paint(Color::Red, palette.paint(Color::Bold, "error:")),
        lines.next().unwrap_or_default()
    );
    for line in lines {
        match line.strip_prefix("hint: ") {
            Some(hint) => eprintln!("{} {hint}", palette.paint(Color::Dim, "hint:")),
            None => eprintln!("{}", palette.paint(Color::Dim, line)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::answer;

    #[test]
    fn an_empty_line_takes_the_default_and_the_end_of_the_input_is_no() {
        for (input, yes, expected) in [
            ("\n", true, true),
            ("\n", false, false),
            ("y\n", false, true),
            ("Y\n", false, true),
            ("n\n", true, false),
            ("yes please\n", true, false),
            ("", true, false),
        ] {
            assert_eq!(
                answer(input.as_bytes(), yes).unwrap(),
                expected,
                "{input:?}"
            );
        }
    }
}
