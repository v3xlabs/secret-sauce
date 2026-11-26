use std::{
    borrow::Cow,
    collections::BTreeMap,
    fmt, io,
    path::{Path, PathBuf},
};

use sauce::{
    format::{self, Date, Facts, Issuer, Name},
    identity::{Admin, IdentityError, KeySource, OpenError},
    issuer::{self, Declaration, Plan, Role},
    manifest::{
        ReadManifests, RuleError, Secret,
        files::{declared_files, sauce_files},
    },
    progress::Step,
};

use crate::terminal::{
    color::Color,
    say::{Mark, Paint, Say},
};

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

    fn declaration(name: &Name, facts: &Facts, declared: Option<&Declaration>) -> Option<Self> {
        let changed = |command: &str| {
            Self::warning(
                "declaration changed",
                Some(format!("sauce {command} {name}")),
            )
        };
        match (facts.issuer.as_ref(), declared) {
            (Some(record), Some(declaration)) => {
                Plan::decide(record, declaration, facts).map(|plan| match plan {
                    Plan::Api { .. } => changed("update"),
                    Plan::New(_) => changed("set"),
                })
            }
            (Some(_), None) => Some(changed("set")),
            (None, Some(_)) => Some(Self::warning(
                "set with no issuer",
                Some(format!("sauce set {name}")),
            )),
            (None, None) => None,
        }
    }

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

impl Row {
    fn print_all(rows: &[Self], out: &Paint) {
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
}

impl From<(PathBuf, io::Error)> for Row {
    fn from((folder, error): (PathBuf, io::Error)) -> Self {
        Self {
            name: folder.display().to_string(),
            problem: Problem::failed(format!("cannot be read: {error}"), None),
        }
    }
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

impl FactDates {
    pub fn cells(&self, today: Date) -> (Cow<'static, str>, Cow<'static, str>, Option<Color>) {
        let set = match today.days_until(self.set) {
            days @ ..0 => format!("{}d ago", days.unsigned_abs()).into(),
            0 => Cow::Borrowed("today"),
            _ => self.set.to_string().into(),
        };
        let (expires, expiry_color) = match &self.expiry {
            Some(Expiry::Expired(days)) => {
                (format!("expired {days}d ago").into(), Some(Color::Red))
            }
            Some(Expiry::Today) => (Cow::Borrowed("today"), Some(Color::Yellow)),
            Some(Expiry::Soon(days)) => (format!("in {days}d").into(), Some(Color::Yellow)),
            Some(Expiry::Later(days)) => (format!("in {days}d").into(), None),
            None => (Cow::Borrowed(""), None),
        };
        (set, expires, expiry_color)
    }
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

    fn problem(&self, name: &Name, secret: &Secret<'_>) -> Option<Problem> {
        let (failed, what) = match *self {
            Self::Expired(days) => (true, format!("expired {} ago", Days(days))),
            Self::Today => (false, String::from("expires today")),
            Self::Soon(days) => (false, format!("expires in {}", Days(days))),
            Self::Later(_) => return None,
        };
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
        let fix = Some(format!("sauce {command} {name}"));
        Some(if failed {
            Problem::failed(what, fix)
        } else {
            Problem::warning(what, fix)
        })
    }
}

struct Days(u64);

impl fmt::Display for Days {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            1 => f.write_str("1 day"),
            days => write!(f, "{days} days"),
        }
    }
}

pub struct Evaluator<'a> {
    admin: Option<&'a Admin>,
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

    pub fn all_inaccessible(&self) -> bool {
        self.inaccessible > 0 && self.inaccessible == self.tried
    }

    pub fn finish(self) {
        let all_inaccessible = self.all_inaccessible();
        match (self.admin, self.file) {
            (None, _) => eprintln!(
                "The facts are encrypted, so expiry, changed generators and revoke are not checked, because {}.",
                IdentityError::Missing
            ),
            (Some(_), Some(file)) if all_inaccessible => eprintln!(
                "No key in {file} is a reader of the secrets checked. Facts were not checked. Use `--identity <key-file>` to pick another key."
            ),
            (Some(_), _) => {}
        }
    }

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
        let expiry = facts.expires.map(|expires| {
            let expiry = Expiry::new(self.today, expires);
            problems.extend(expiry.problem(name, secret));
            expiry
        });
        // A derived file needs its digest, so one that `sauce set` wrote before the secret had `derive` is stale too.
        let stale = if secret.definition.derive.is_some() {
            facts.generator != secret.definition.digest()
        } else {
            facts
                .generator
                .is_some_and(|digest| Some(digest) != secret.definition.digest())
        };
        if stale {
            let problem = match (&secret.definition.generator, &secret.definition.derive) {
                (Some(_), _) => {
                    Problem::warning("generator changed", Some(format!("sauce rotate {name}")))
                }
                (None, Some(_)) => {
                    Problem::warning("declaration changed", Some(String::from("sauce generate")))
                }
                (None, None) => Problem::warning("generator changed", None),
            };
            problems.push(problem);
        }
        problems.extend(Problem::declaration(
            name,
            &facts,
            secret.definition.issuer.as_ref(),
        ));
        if let Some(issuer) = &facts.issuer {
            problems.extend(self.moved(admin, name, issuer, secret));
        }
        if facts.revoke {
            let fix = match (&secret.definition.generator, &secret.definition.once) {
                (Some(_), _) => Some(format!("sauce rotate {name}")),
                (None, None) if secret.definition.derive.is_none() => {
                    Some(format!("sauce set {name}"))
                }
                (None, _) => None,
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

    fn moved(
        &self,
        admin: &Admin,
        name: &Name,
        issuer: &Issuer,
        secret: &Secret<'_>,
    ) -> Vec<Problem> {
        let mut problems = Vec::new();
        let urls = secret
            .inputs
            .iter()
            .filter(|input| input.key.role == Role::Url);
        for input in urls {
            let kept = issuer
                .inputs()
                .iter()
                .find(|kept| kept.key() == input.key.key && *kept.secret() == input.secret);
            if let Some(kept) = kept
                && let Some(now) = self.version(admin, &input.secret)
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

    fn version(&self, admin: &Admin, name: &Name) -> Option<u32> {
        let text = format::load(&self.root.join(&self.secrets[name].definition.file)).ok()?;
        Some(admin.open(&text, name).ok()?.1.version)
    }
}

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
    let mut closed = Vec::new();
    for (name, secret) in &secrets {
        let path = root.join(&secret.definition.file);
        let text = match format::load(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let problem = if secret.definition.declaration().is_some() {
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
        rows.extend(unreadable.into_iter().map(Row::from));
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
    Row::print_all(&rows, &out);
    if rows.is_empty() && !partial && !all_inaccessible {
        println!("{} Nothing needs attention.", out.mark(Mark::Done));
    }
    evaluator.finish();
    Ok(())
}
