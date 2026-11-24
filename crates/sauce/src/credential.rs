//! The credential that a plugin sends to its provider to make, change or revoke a token.
//!
//! A declaration can name the secret that holds it in a `credential` reference, and else `sauce` asks for it at a hidden prompt each time and keeps no copy.

use std::io;

use sauce::format::Value;

use crate::{
    issuer::{Inputs, Plugin, Role},
    say::{self, Paint},
};

/// The credential in the secret that the declaration of `plugin` names at its `credential` key, which `inputs` holds.
pub fn declared<'a>(plugin: &dyn Plugin, inputs: &Inputs<'a>) -> Option<&'a Value> {
    plugin
        .reads()
        .iter()
        .filter(|read| read.role == Role::Credential)
        .find_map(|read| inputs.get(read.key))
}

/// Asks at a hidden prompt for the credential of `plugin`, which goes to `host` only, and gives `None` for an empty answer, the end of the input or no terminal.
///
/// `verb` starts the first line, such as "Create", `purpose` follows the name of the credential in the prompt, such as " to revoke x", and `skip` says what Enter does, such as "Enter for manual steps".
pub fn ask(
    paint: &Paint,
    plugin: &dyn Plugin,
    host: &str,
    verb: &str,
    purpose: &str,
    skip: &str,
) -> io::Result<Option<Value>> {
    if !say::terminal() {
        return Ok(None);
    }
    let credential = plugin
        .credential()
        .expect("sauce asks only for the credential of a plugin that has one");
    let host = paint.host(plugin, host);
    eprintln!(
        "  {}{host}{}",
        paint.dim(format!("{verb} at ")),
        paint.dim(format!(" with {}.", credential.kind))
    );
    if let Some(page) = credential.page {
        eprintln!("  {} {}", paint.dim("Make one at"), paint.link(page));
    }
    eprintln!(
        "  {}{host}{}",
        paint.dim("Sent only to "),
        paint.dim(", not saved.")
    );
    let prompt = format!(
        "{} {}{purpose} {}: ",
        paint.bold('?'),
        credential.label,
        paint.dim(format!("({skip})"))
    );
    hidden(&prompt)
}

/// Reads a line at the hidden prompt `prompt`, and gives `None` for an empty answer or the end of the input.
pub fn hidden(prompt: &str) -> io::Result<Option<Value>> {
    match rpassword::prompt_password(prompt) {
        Ok(answer) if answer.is_empty() => Ok(None),
        Ok(answer) => Ok(Some(Value::from(answer.into_bytes()))),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(error) => Err(error),
    }
}
