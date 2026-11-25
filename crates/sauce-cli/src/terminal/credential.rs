use std::io;

use sauce::{
    format::Value,
    issuer::{Inputs, Plugin, Role},
};

use crate::terminal::say::{self, Paint};

pub enum Resolved<'a> {
    Declared(&'a Value),
    Asked(Value),
    NoTerminal,
    Cancelled,
}

impl<'a> Resolved<'a> {
    pub fn new(
        paint: &Paint,
        plugin: &dyn Plugin,
        inputs: &Inputs<'a>,
        host: &str,
        verb: &str,
        purpose: &str,
        skip: &str,
    ) -> io::Result<Self> {
        if let Some(declared) = declared(plugin, inputs) {
            return Ok(Self::Declared(declared));
        }
        if !say::terminal() {
            return Ok(Self::NoTerminal);
        }
        Ok(match ask(paint, plugin, host, verb, purpose, skip)? {
            Some(asked) => Self::Asked(asked),
            None => Self::Cancelled,
        })
    }
}

pub fn declared<'a>(plugin: &dyn Plugin, inputs: &Inputs<'a>) -> Option<&'a Value> {
    plugin
        .reads()
        .iter()
        .filter(|read| read.role == Role::Credential)
        .find_map(|read| inputs.get(read.key))
}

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

pub fn hidden(prompt: &str) -> io::Result<Option<Value>> {
    match rpassword::prompt_password(prompt) {
        Ok(answer) if answer.is_empty() => Ok(None),
        Ok(answer) => Ok(Some(Value::from(answer.into_bytes()))),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(error) => Err(error),
    }
}
