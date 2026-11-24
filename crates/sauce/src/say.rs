//! The lines that `sauce` prints for one event each, with a mark first, as "Terminal output" in `spec/design.md` says.
//!
//! Results go to stdout, and questions, requests, warnings before a request and errors go to stderr.

use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    io::{self, BufRead, IsTerminal as _, Write as _},
};

use sauce::format::Name;

use crate::{
    color::{Color, Folders, Palette},
    issuer::{Plugin, RequestError},
    manifest::Secret,
    spinner::Step,
};

/// The mark at the start of a line, which says how the event went.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// A green `✓`.
    Done,
    /// A yellow `!`.
    Warning,
    /// A red `✗`, for one failed item of a run.
    Failed,
    /// A dim `○`, for a skipped or an unset secret.
    Skipped,
}

/// The colors of one stream, with the folder color of each declared secret.
pub struct Paint {
    palette: Palette,
    folders: Folders,
}

/// The two streams of a command.
pub struct Say {
    pub out: Paint,
    pub err: Paint,
}

impl Say {
    /// The colors for a command over the declared `secrets`, so that each folder has the color that `sauce list` gives it.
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

    /// A secret name, bold, with its folder in its color.
    pub fn name(&self, name: &str) -> impl fmt::Display {
        self.folders.strong(name)
    }

    /// A host that a request goes to, in the color of the provider of `plugin`.
    pub fn host(&self, plugin: &dyn Plugin, host: impl fmt::Display) -> impl fmt::Display {
        self.palette.brand(Some(plugin.brand()), host)
    }

    /// The type of an issuer, in the color of its plugin, or in bold for a type that this `sauce` does not know.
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

    /// `text` with each `https://` or `http://` address in it painted as a link.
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

    /// `? {question} [Y/n] ` or `? {question} [y/N] `, the start of a question.
    pub fn question(&self, question: impl fmt::Display, yes: bool) -> impl fmt::Display {
        let choices = if yes { "[Y/n]" } else { "[y/N]" };
        format!(
            "{} {question} {} ",
            self.bold('?'),
            self.palette.paint(Color::Dim, choices)
        )
    }
}

/// A request to a provider on one line of stderr, `→ Creating x at host… `, which ends in `done`, `failed`, `refused` or `rejected` and stays on the screen.
///
/// The spinner is hidden while the line is open, so that it does not draw over it.
#[must_use = "the line ends with the result of the request"]
pub struct Request {
    palette: Palette,
    _hidden: Step,
}

impl Request {
    /// Starts the line, with `what`, such as "Creating x at host", painted by the caller.
    pub fn start(paint: &Paint, what: impl fmt::Display) -> Self {
        let hidden = Step::hide();
        let mut stderr = io::stderr().lock();
        // A terminal that cannot take the line has nothing to show.
        let _ = write!(stderr, "{} {what}… ", paint.palette.paint(Color::Bold, '→'));
        let _ = stderr.flush();
        Self {
            palette: paint.palette,
            _hidden: hidden,
        }
    }

    /// Ends the line with how `result` went, as [`Request::fail`] says for an error.
    pub fn end<T>(self, result: Result<T, RequestError>) -> Result<T, RequestError> {
        match &result {
            Ok(_) => self.done(),
            Err(error) => self.fail(error),
        }
        result
    }

    /// Ends the line with `refused` for a reply that says no, and with `failed` for any other error.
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

    /// Ends the line for a token that the provider does not take.
    pub fn rejected(self) {
        self.finish(Color::Red, "rejected");
    }

    fn finish(self, color: Color, word: &str) {
        eprintln!("{}", self.palette.paint(color, word));
    }
}

/// Asks `question` on the terminal, yes by default with `yes` and no by default without, and gives `false` with no terminal or at the end of the input.
pub fn ask(paint: &Paint, question: impl fmt::Display, yes: bool) -> io::Result<bool> {
    let mut stderr = io::stderr().lock();
    if !(io::stdin().is_terminal() && stderr.is_terminal()) {
        return Ok(false);
    }
    write!(stderr, "{}", paint.question(question, yes))?;
    stderr.flush()?;
    answer(io::stdin().lock(), yes)
}

/// Whether one answer line says yes: an empty line is the default, and the end of the input with no line is no.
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

/// Whether stdin and stderr are a terminal, where `sauce` can ask.
pub fn terminal() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

/// Prints `error` on stderr: its first line after a red `error:`, a line that starts with `hint: ` after a dim `hint:`, and any other line dim.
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
