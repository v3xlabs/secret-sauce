//! The consent to send a token to an address that changed since the token was set, which `issuer::input` detects.

use std::io;

use sauce::format::Name;

use crate::{
    issuer::{Plugin, input::Moved},
    say::{self, Mark, Paint},
};

/// A token that was not sent, because its address changed and the user did not confirm it.
#[derive(Debug, thiserror::Error)]
#[error(
    "{name} was not sent to {host}: {change}\nhint: run sauce set {name} to record the new address"
)]
pub struct Refused {
    name: Name,
    host: String,
    change: String,
}

impl Refused {
    pub fn new(name: &Name, moved: &Moved<'_>, host: String) -> Self {
        Self {
            name: name.clone(),
            host,
            change: moved.to_string(),
        }
    }
}

/// Warns that the address of `name` changed since its token was set, and asks on the terminal whether to `verb` it at `host` anyway; no by default, and `false` with no terminal.
pub fn confirm(
    err: &Paint,
    name: &Name,
    moved: &Moved<'_>,
    plugin: &dyn Plugin,
    host: &str,
    verb: &str,
) -> io::Result<bool> {
    let shown = err.host(plugin, host);
    eprintln!(
        "{} {moved}; {shown} may not be the server that issued this token.",
        err.mark(Mark::Warning)
    );
    say::ask(
        err,
        format!("Send and {verb} {} at {shown}?", err.name(name.as_str())),
        false,
    )
}
