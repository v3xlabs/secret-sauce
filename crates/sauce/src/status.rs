use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};

use sauce::format::{self, Date, Facts, Issuer, Name};

use crate::{
    color::Color,
    files::{declared_files, sauce_files},
    identity::{Admin, IdentityError, KeySource, OpenError},
    issuer::{self, Declaration, Plan, Role, input},
    manifest::{ReadManifests, RuleError, Secret},
    say::{Mark, Paint, Say},
    spinner::Step,
    update,
};

/// How many days before `expires` a secret shows up, so that a token from a provider can be renewed in time.
const SOON_DAYS: i64 = 30;

#[derive(Debug, thiserror::Error)]
pub enum StatusError {
    #[error(transparent)]
    Rule(#[from] RuleError),
    #[error("cannot read {}: {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Identity(#[from] IdentityError),
}

/// One thing that needs attention: how bad it is, what is wrong in a few words, and the command that fixes it.
pub struct Problem {
    mark: Mark,
    what: String,
    fix: Option<String>,
}

impl Problem {
    fn failed(what: impl Into<String>, fix: Option<String>) -> Self {
        Self {
            mark: Mark::Failed,
            what: what.into(),
            fix,
        }
    }

    fn warning(what: impl Into<String>, fix: Option<String>) -> Self {
        Self {
            mark: Mark::Warning,
            what: what.into(),
            fix,
        }
    }

    /// The place of the row: failures first, then warnings, then secrets with no value.
    fn rank(&self) -> u8 {
        match self.mark {
            Mark::Failed => 0,
            Mark::Warning | Mark::Done => 1,
            Mark::Skipped => 2,
        }
    }
}

struct Row {
    name: String,
    problem: Problem,
}

pub struct Findings {
    pub problems: Vec<Problem>,
    pub no_reader: bool,
    pub dates: Option<FactDates>,
}

impl Findings {
    fn of(problems: Vec<Problem>) -> Self {
        Self {
            problems,
            no_reader: false,
            dates: None,
        }
    }
}

pub struct FactDates {
    pub set: Date,
    pub expiry: Option<Expiry>,
}

pub enum Expiry {
    Expired(u64),
    Today,
    Soon(u64),
    Later(u64),
}

impl Expiry {
    fn new(today: Date, expires: Date) -> Self {
        match today.days_until(expires) {
            days @ ..0 => Self::Expired(days.unsigned_abs()),
            0 => Self::Today,
            days @ 1..=SOON_DAYS => Self::Soon(days.unsigned_abs()),
            days => Self::Later(days.unsigned_abs()),
        }
    }
}

pub struct Evaluator<'a> {
    admin: Option<&'a Admin>,
    /// Every declared secret, for the versions of the secrets that an issuer refers to.
    secrets: &'a BTreeMap<Name, Secret<'a>>,
    root: &'a Path,
    today: Date,
    partial: bool,
    tried: usize,
    inaccessible: usize,
    file: Option<KeySource>,
}

impl<'a> Evaluator<'a> {
    pub fn new(
        admin: Option<&'a Admin>,
        secrets: &'a BTreeMap<Name, Secret<'a>>,
        root: &'a Path,
        partial: bool,
        today: Date,
    ) -> Self {
        Self {
            admin,
            secrets,
            root,
            today,
            partial,
            tried: 0,
            inaccessible: 0,
            file: None,
        }
    }

    /// True when files were tried and the key of the admin is a reader of none of them,
    /// which says more about the key than about the files.
    pub fn all_inaccessible(&self) -> bool {
        self.inaccessible > 0 && self.inaccessible == self.tried
    }

    /// Tells on stderr what the run could not check.
    pub fn finish(self) {
        let all_inaccessible = self.all_inaccessible();
        match (self.admin, self.file) {
            (None, _) => warn_unchecked(),
            (Some(_), Some(file)) if all_inaccessible => eprintln!(
                "No key in {file} is a reader of the secrets checked. Facts were not checked. Use `--identity <key-file>` to pick another key."
            ),
            (Some(_), _) => {}
        }
    }

    /// What is wrong with the file of a declared secret.
    pub fn check(&mut self, name: &Name, text: &str, secret: &Secret<'_>) -> Findings {
        let mut problems = Vec::new();
        let Ok((found, readers)) = format::look(text) else {
            problems.push(Problem::failed("not a .sauce.yaml file", None));
            return Findings::of(problems);
        };
        if found != *name {
            problems.push(Problem::failed(format!("holds secret {found}"), None));
            return Findings::of(problems);
        }
        if !self.partial
            && (readers
                .iter()
                .any(|reader| !secret.readers.contains(reader))
                || secret
                    .readers
                    .iter()
                    .any(|reader| !readers.contains(reader)))
        {
            problems.push(Problem::warning(
                "readers changed",
                Some(String::from("sauce generate")),
            ));
        }
        let Some(admin) = self.admin else {
            return Findings::of(problems);
        };
        self.tried += 1;
        let facts = match admin.open(text, name) {
            Ok((_, facts)) => facts,
            Err(error) => {
                if let OpenError::NotAReader { from, .. } = error {
                    self.inaccessible += 1;
                    self.file.get_or_insert(from);
                    return Findings {
                        problems,
                        no_reader: true,
                        dates: None,
                    };
                }
                problems.push(Problem::failed(format!("cannot be opened: {error}"), None));
                return Findings::of(problems);
            }
        };
        let renew = renewal(name, secret);
        let expiry = facts.expires.map(|expires| {
            let expiry = Expiry::new(self.today, expires);
            match expiry {
                Expiry::Expired(days) => problems.push(Problem::failed(
                    format!("expired {} ago", count(days)),
                    Some(renew.clone()),
                )),
                Expiry::Today => {
                    problems.push(Problem::warning("expires today", Some(renew.clone())));
                }
                Expiry::Soon(days) => problems.push(Problem::warning(
                    format!("expires in {}", count(days)),
                    Some(renew.clone()),
                )),
                Expiry::Later(_) => {}
            }
            expiry
        });
        if facts
            .generator
            .is_some_and(|digest| Some(digest) != secret.definition.digest())
        {
            let fix = secret
                .definition
                .generator
                .is_some()
                .then(|| format!("sauce rotate {name}"));
            problems.push(Problem::warning("generator changed", fix));
        }
        problems.extend(issuer_problem(
            name,
            &facts,
            secret.definition.issuer.as_ref(),
        ));
        if let (Some(issuer), Some(declaration)) = (&facts.issuer, &secret.definition.issuer) {
            problems.extend(self.moved(admin, name, issuer, declaration));
        }
        if facts.revoke {
            let fix = match (&secret.definition.generator, &secret.definition.once) {
                (Some(_), _) => Some(format!("sauce rotate {name}")),
                (None, None) => Some(format!("sauce set {name}")),
                (None, Some(_)) => None,
            };
            problems.push(Problem::warning("marked revoke", fix));
        }
        Findings {
            problems,
            no_reader: false,
            dates: Some(FactDates {
                set: facts.set,
                expiry,
            }),
        }
    }

    /// A problem for each address that `declaration` refers to and whose version is not the one in the facts of the token.
    ///
    /// A version recorded for another secret is not compared, because the reference changed, and so did the declaration, which `issuer_problem` names.
    fn moved(
        &self,
        admin: &Admin,
        name: &Name,
        issuer: &Issuer,
        declaration: &Declaration,
    ) -> Vec<Problem> {
        let mut problems = Vec::new();
        let urls = input::inputs(self.secrets, declaration)
            .into_iter()
            .filter(|input| input.key.role == Role::Url);
        for input in urls {
            let kept = issuer
                .inputs()
                .iter()
                .find(|kept| kept.key() == input.key.key && kept.secret() == input.secret);
            if let Some(kept) = kept
                && let Some(now) = self.version(admin, input.secret)
                && now != kept.version()
            {
                problems.push(Problem::warning(
                    format!("{} v{} to v{now}", input.secret, kept.version()),
                    Some(format!("sauce set {name}")),
                ));
            }
        }
        problems
    }

    /// The version of secret `name`, or `None` when it has no file or the key of the admin does not open it.
    fn version(&self, admin: &Admin, name: &Name) -> Option<u32> {
        let text = format::load(&self.root.join(&self.secrets[name].definition.file)).ok()?;
        Some(admin.open(&text, name).ok()?.1.version)
    }
}

/// Prints one row for each thing that needs attention: the name of the secret or the file, then what is wrong.
///
/// The facts are encrypted, so expiry, a changed generator and `revoke` need the key of an admin.
pub fn status(
    machines: &ReadManifests,
    root: &Path,
    identity: Option<&Path>,
) -> Result<(), StatusError> {
    let secrets = machines.secrets()?;
    let partial = machines.failures().is_some();
    let admin = Admin::find_age(identity)?;
    let mut evaluator = Evaluator::new(admin.as_ref(), &secrets, root, partial, Date::today());
    let step = Step::secrets("Reading", secrets.len());

    let mut rows = Vec::new();
    // A key that opens no file at all says more about the key than about the files, so these rows show only when it opens some.
    let mut closed = Vec::new();
    for (name, secret) in &secrets {
        let path = root.join(&secret.definition.file);
        let text = match format::load(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let problem =
                    if secret.definition.generator.is_some() || secret.definition.once.is_some() {
                        Problem::warning("no file", Some(String::from("sauce generate")))
                    } else {
                        Problem {
                            mark: Mark::Skipped,
                            what: String::from("unset"),
                            fix: Some(format!("sauce set {name}")),
                        }
                    };
                rows.push(Row {
                    name: name.to_string(),
                    problem,
                });
                continue;
            }
            Err(source) => return Err(StatusError::Read { path, source }),
        };
        let findings = evaluator.check(name, &text, secret);
        rows.extend(findings.problems.into_iter().map(|problem| Row {
            name: name.to_string(),
            problem,
        }));
        if findings.no_reader {
            closed.push(Row {
                name: name.to_string(),
                problem: Problem::warning("key cannot open it", None),
            });
        }
    }

    if !partial {
        let declared = declared_files(&secrets, root);
        let mut unreadable = Vec::new();
        let files = sauce_files(root, None, &mut unreadable);
        rows.extend(unreadable.into_iter().map(unreadable_row));
        for path in files.into_iter().filter(|path| !declared.contains(path)) {
            let shown = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            rows.push(match format::load(&path).map(|text| format::look(&text)) {
                Ok(Ok((name, _))) => Row {
                    problem: Problem::warning(
                        "no machine declares it",
                        Some(format!("sauce remove {name}")),
                    ),
                    name: name.to_string(),
                },
                _ => Row {
                    name: shown,
                    problem: Problem::failed("not a .sauce.yaml file", None),
                },
            });
        }
    }
    drop(step);
    let all_inaccessible = evaluator.all_inaccessible();
    if !all_inaccessible {
        rows.extend(closed);
    }
    rows.sort_by_key(|row| row.problem.rank());

    let out = Say::new(&secrets).out;
    print_rows(&out, &rows);
    if rows.is_empty() && !partial && !all_inaccessible {
        println!("{} Nothing needs attention.", out.mark(Mark::Done));
    }
    evaluator.finish();
    Ok(())
}

/// Prints one row for each problem in three columns: the secret, what is wrong, and the command that fixes it, dim.
fn print_rows(out: &Paint, rows: &[Row]) {
    let name_width = rows.iter().map(|row| row.name.len()).max().unwrap_or(0);
    let what_width = rows
        .iter()
        .map(|row| row.problem.what.chars().count())
        .max()
        .unwrap_or(0);
    for row in rows {
        let Problem { mark, what, fix } = &row.problem;
        let what_shown = if *mark == Mark::Skipped {
            out.paint(Color::Yellow, what).to_string()
        } else {
            what.clone()
        };
        let line = format!(
            "{} {}{:name_pad$}  {what_shown}{:what_pad$}  {}",
            out.mark(*mark),
            out.name(&row.name),
            "",
            "",
            fix.as_deref()
                .map(|fix| out.dim(fix).to_string())
                .unwrap_or_default(),
            name_pad = name_width - row.name.len(),
            what_pad = what_width - what.chars().count(),
        );
        println!("{}", line.trim_end());
    }
}

/// Tells on stderr that no key opened the facts, so `sauce status` and `sauce list` did not check them.
fn warn_unchecked() {
    eprintln!(
        "The facts are encrypted, so expiry, changed generators and revoke are not checked, because {}.",
        IdentityError::Missing
    );
}

fn unreadable_row((folder, error): (PathBuf, io::Error)) -> Row {
    Row {
        name: folder.display().to_string(),
        problem: Problem::failed(format!("cannot be read: {error}"), None),
    }
}

/// What is wrong between the issuer that a value was set for and the issuer declared now, with the fix of the plan of `sauce update`: `sauce update` when the provider changes the token in place, and `sauce set` else.
fn issuer_problem(name: &Name, facts: &Facts, declared: Option<&Declaration>) -> Option<Problem> {
    let changed = |command: &str| {
        Problem::warning(
            "declaration changed",
            Some(format!("sauce {command} {name}")),
        )
    };
    match (facts.issuer.as_ref(), declared) {
        (Some(record), Some(declaration)) => {
            update::plan(record, declaration, facts).map(|plan| match plan {
                Plan::Api => changed("update"),
                Plan::New(_) => changed("set"),
            })
        }
        (Some(_), None) => Some(changed("set")),
        (None, Some(_)) => Some(Problem::warning(
            "set with no issuer",
            Some(format!("sauce set {name}")),
        )),
        (None, None) => None,
    }
}

/// The command that gives `name` a new value before it expires: `sauce rotate` when sauce makes the value, else `sauce set`.
fn renewal(name: &Name, secret: &Secret<'_>) -> String {
    let rotates = secret.definition.generator.is_some()
        || secret
            .definition
            .issuer
            .as_ref()
            .is_some_and(|declaration| {
                issuer::find(&declaration.r#type)
                    .is_some_and(|plugin| plugin.credential().is_some())
            });
    let command = if rotates { "rotate" } else { "set" };
    format!("sauce {command} {name}")
}

/// `days` with its noun, such as "1 day" or "11 days".
fn count(days: u64) -> String {
    match days {
        1 => String::from("1 day"),
        days => format!("{days} days"),
    }
}
