use std::{
    env,
    io::{self, IsTerminal as _, Write as _},
    mem,
    sync::{Mutex, MutexGuard, Once, PoisonError},
    thread,
    time::{Duration, Instant},
};

const DELAY: Duration = Duration::from_millis(20);

const FRAMES: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

const INTERVAL: Duration = Duration::from_millis(80);

const ERASE: &str = "\r\x1b[2K";

/// A frame wider than the terminal would wrap, and [`ERASE`] clears only the last row.
const NO_WRAP: &str = "\x1b[?7l";
const WRAP: &str = "\x1b[?7h";

static ANIMATION: Once = Once::new();

static LINE: Mutex<Line> = Mutex::new(Line {
    text: None,
    started: None,
    drawn: None,
    frame: 0,
});

struct Line {
    text: Option<String>,
    started: Option<Instant>,
    drawn: Option<Instant>,
    frame: usize,
}

#[must_use = "the step ends when the value drops"]
pub struct Step {
    previous: Option<String>,
}

impl Step {
    pub fn show(text: impl Into<String>) -> Self {
        Self::replace(Some(text.into()))
    }

    pub fn hide() -> Self {
        Self::replace(None)
    }

    pub fn secrets(verb: &str, count: usize) -> Self {
        let noun = if count == 1 { "secret" } else { "secrets" };
        Self::show(format!("{verb} {count} {noun}…"))
    }

    fn replace(text: Option<String>) -> Self {
        ANIMATION.call_once(|| {
            let enabled = io::stdout().is_terminal()
                && io::stderr().is_terminal()
                && env::var_os("TERM").is_none_or(|term| term != "dumb");
            if enabled {
                thread::spawn(|| {
                    loop {
                        thread::sleep(DELAY);
                        Line::lock().tick();
                    }
                });
            }
        });
        Self {
            previous: Line::lock().replace(text),
        }
    }
}

impl Line {
    fn lock() -> MutexGuard<'static, Line> {
        LINE.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn draw(&mut self) {
        let Some(text) = &self.text else { return };
        let frame = FRAMES[self.frame % FRAMES.len()];
        let _ = io::stderr().write_all(format!("{ERASE}{NO_WRAP}{frame} {text}{WRAP}").as_bytes());
        self.drawn = Some(Instant::now());
    }

    fn replace(&mut self, text: Option<String>) -> Option<String> {
        let previous = mem::replace(&mut self.text, text);
        self.started.get_or_insert_with(Instant::now);
        match (&self.text, self.drawn) {
            (Some(_), Some(_)) => self.draw(),
            (None, Some(_)) => {
                self.drawn = None;
                let _ = io::stderr().write_all(ERASE.as_bytes());
            }
            _ => {}
        }
        previous
    }

    fn tick(&mut self) {
        let Some(started) = self.started else { return };
        if started.elapsed() < DELAY || self.drawn.is_some_and(|at| at.elapsed() < INTERVAL) {
            return;
        }
        self.frame += 1;
        self.draw();
    }
}

impl Drop for Step {
    fn drop(&mut self) {
        Line::lock().replace(self.previous.take());
    }
}
