use std::sync::OnceLock;

static DRAW: OnceLock<fn(Option<String>) -> Option<String>> = OnceLock::new();

#[must_use = "the step ends when the value drops"]
pub struct Step {
    drawn: bool,
    previous: Option<String>,
}

impl Step {
    pub fn show(text: impl Into<String>) -> Self {
        Self::replace(|| Some(text.into()))
    }

    pub fn hide() -> Self {
        Self::replace(|| None)
    }

    pub fn secrets(verb: &str, count: usize) -> Self {
        Self::replace(|| {
            let noun = if count == 1 { "secret" } else { "secrets" };
            Some(format!("{verb} {count} {noun}…"))
        })
    }

    fn replace(text: impl FnOnce() -> Option<String>) -> Self {
        match DRAW.get() {
            Some(draw) => Self {
                drawn: true,
                previous: draw(text()),
            },
            None => Self {
                drawn: false,
                previous: None,
            },
        }
    }
}

impl Drop for Step {
    fn drop(&mut self) {
        if self.drawn
            && let Some(draw) = DRAW.get()
        {
            draw(self.previous.take());
        }
    }
}

pub fn draw_with(draw: fn(Option<String>) -> Option<String>) {
    let _ = DRAW.set(draw);
}
