use std::{
    borrow::Cow,
    error::Error,
    fmt::Write as _,
    io::{self, Write as _},
    path::Path,
};

use sauce::{
    format::{self, Date, Name},
    identity::Admin,
    issuer,
    manifest::{ReadManifests, Secret},
    progress::Step,
};

use crate::{
    command::status::{Evaluator, FactDates, StatusError},
    terminal::{color::Palette, say},
};

const HEADER: [&str; 6] = ["NAME", "MACHINES", "MADE BY", "SET", "EXPIRES", "STATE"];

enum Mark {
    Present,
    Missing,
    Warning,
    NoReader,
}

impl Mark {
    fn read(
        evaluator: &mut Evaluator<'_>,
        admin: bool,
        root: &Path,
        name: &Name,
        secret: &Secret<'_>,
    ) -> Result<(Self, Option<FactDates>), StatusError> {
        let path = root.join(&secret.definition.file);
        if !admin {
            let mark = if path.exists() {
                Self::Present
            } else {
                Self::Missing
            };
            return Ok((mark, None));
        }
        match format::load(&path) {
            Ok(text) => {
                let findings = evaluator.check(name, &text, secret);
                let mark = if !findings.problems.is_empty() {
                    Self::Warning
                } else if findings.no_reader {
                    Self::NoReader
                } else {
                    Self::Present
                };
                Ok((mark, findings.dates))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok((Self::Missing, None)),
            Err(source) => Err(StatusError::Read { path, source }),
        }
    }
}

pub fn list(
    machines: &ReadManifests,
    root: &Path,
    identity: Option<&Path>,
) -> Result<(), Box<dyn Error>> {
    let secrets = machines.secrets()?;
    let admin = Admin::find_age(identity)?;
    let today = Date::today();
    let mut evaluator = Evaluator::new(
        admin.as_ref(),
        &secrets,
        root,
        machines.failures().is_some(),
        today,
    );
    let step = Step::secrets("Reading", secrets.len());
    let mut rows = Vec::new();
    for (name, secret) in &secrets {
        let (mark, dates) = Mark::read(&mut evaluator, admin.is_some(), root, name, secret)?;
        let (set, expires, expiry_color) = dates
            .as_ref()
            .map_or((Cow::Borrowed(""), Cow::Borrowed(""), None), |dates| {
                dates.cells(today)
            });
        rows.push((
            [
                Cow::Borrowed(name.as_str()),
                Cow::Owned(secret.machines.join(",")),
                Cow::Owned(secret.definition.made_by()),
                set,
                expires,
            ],
            mark,
            expiry_color,
            secret
                .definition
                .issuer
                .as_ref()
                .map(|declaration| issuer::find(&declaration.r#type)),
        ));
    }
    drop(step);

    let mut widths = [0; 5];
    for (width, cell) in widths.iter_mut().zip(HEADER) {
        *width = cell.len();
    }
    for (cells, ..) in &rows {
        for (width, cell) in widths.iter_mut().zip(cells) {
            *width = (*width).max(cell.len());
        }
    }
    let palette = Palette::stdout();
    let out = say::Say::new(&secrets).out;
    let mut text = String::new();
    let [
        name_width,
        machines_width,
        made_by_width,
        set_width,
        expires_width,
    ] = widths;
    let [name, machines, made_by, set, expires, state] = HEADER;
    writeln!(
        text,
        "{name:name_width$}  {machines:machines_width$}  {made_by:made_by_width$}  {set:set_width$}  {expires:expires_width$}  {state}"
    )?;
    for ([name, machines, made_by, set, expires], mark, expiry_color, issuer) in rows {
        let sign = match mark {
            Mark::Present => say::Mark::Done,
            Mark::NoReader if evaluator.all_inaccessible() => say::Mark::Done,
            Mark::Warning | Mark::NoReader => say::Mark::Warning,
            Mark::Missing => say::Mark::Failed,
        };
        let name_padding = name_width - name.len();
        let made_by_padding = made_by_width - made_by.len();
        let made_by = match issuer {
            Some(plugin) => out.brand(plugin, &made_by).to_string(),
            None => made_by.into_owned(),
        };
        write!(
            text,
            "{}{:name_padding$}  {machines:machines_width$}  {made_by}{:made_by_padding$}  {set:set_width$}  ",
            out.name(&name),
            "",
            ""
        )?;
        let padding = expires_width - expires.len();
        if let Some(expiry_color) = expiry_color {
            write!(text, "{}", palette.paint(expiry_color, expires))?;
        } else {
            text.push_str(&expires);
        }
        writeln!(text, "{:padding$}  {}", "", out.mark(sign))?;
    }
    io::stdout().write_all(text.as_bytes())?;
    evaluator.finish();
    Ok(())
}
