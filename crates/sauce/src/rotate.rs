use std::{
    cmp,
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

use sauce::format::{self, Date, Facts, Issuer, IssuerReferenceError, Name, NameError, Value};

use crate::{
    address,
    credential::{self, Resolved},
    gpg,
    identity::{Admin, IdentityError, OpenError},
    issuer::{
        self, Declaration, Plugin, RequestError,
        input::{self, InputError, Opened},
    },
    make::{Recipe, RecipeError},
    manifest::{FolderError, Machines, RuleError, Secret},
    publish::{self, Lock, PublishError, Update},
    say::{self, Mark, Paint, Request, Say},
};

#[derive(Debug, thiserror::Error)]
pub enum RotateError {
    #[error(transparent)]
    Name(#[from] NameError),
    #[error(transparent)]
    Rule(#[from] RuleError),
    #[error("no machine declares secret {0}")]
    NotDeclared(Name),
    #[error("no declared secret matches {0}")]
    NoMatch(String),
    #[error(transparent)]
    Input(#[from] InputError),
    #[error("{0} is `once`, and a new value would lose what the old one protects")]
    Once(Name),
    #[error("{0} has no generator, and `sauce set {0}` gives it a new value")]
    NoGenerator(Name),
    #[error("cannot rotate {name} by API; {type} is made by hand\nhint: run sauce set {name}")]
    NoCredential { name: Name, r#type: &'static str },
    #[error("no credential for {0}, and no terminal to ask for one")]
    NoCredentialGiven(String),
    #[error("the declaration of {0} has no provider address, so sauce cannot make its token")]
    NoHost(Name),
    #[error(transparent)]
    Moved(#[from] address::Refused),
    /// A request that rolls a token failed after the provider may have taken it, which ends the old value.
    #[error("{source}\nThe current token of {name} may already be invalid; check it at {page}.")]
    Rolled {
        name: Name,
        page: String,
        #[source]
        source: Box<RequestError>,
    },
    /// A request that makes a token failed after the provider may have taken it, which leaves a token that no file records.
    #[error(
        "{source}\nThe provider may have made a new token for {name} that no file records; check it at {page}."
    )]
    Created {
        name: Name,
        page: String,
        #[source]
        source: Box<RequestError>,
    },
    #[error("{source}")]
    Make {
        name: Name,
        #[source]
        source: Box<RequestError>,
    },
    #[error(
        "no terminal to confirm the rotation of {0}\nhint: add --yes to rotate them without a question"
    )]
    NoTerminal(String),
    /// An error before the first request to a provider and the first write.
    #[error("{0}\nNothing changed.")]
    Unchanged(Box<RotateError>),
    /// An error after the first request to a provider or the first write, with what the run saved and what it did not.
    #[error("{source}\n{note}")]
    Stopped {
        #[source]
        source: Box<RotateError>,
        note: String,
    },
    #[error(
        "the provider gave {name} the token ID {reference:?}, which sauce cannot store: {source}"
    )]
    Reference {
        name: Name,
        reference: String,
        #[source]
        source: IssuerReferenceError,
    },
    #[error("{0} has no file, and `sauce generate` makes it")]
    Missing(Name),
    #[error("secret {name}: {source}")]
    Recipe {
        name: Name,
        #[source]
        source: RecipeError,
    },
    #[error(transparent)]
    Folder(#[from] FolderError),
    #[error("cannot read {}: {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{0} changed while sauce rotate ran")]
    Changed(Name),
    #[error("{0} is at the last version that a file can count")]
    Version(Name),
    #[error("cannot ask: {0}")]
    Prompt(#[source] io::Error),
    #[error("cannot encrypt {name}: {source}")]
    Encrypt {
        name: Name,
        #[source]
        source: Box<format::WriteError>,
    },
    #[error("cannot write {}: {source}", path.display())]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Publish(#[from] PublishError),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Open(#[from] OpenError),
}

impl RotateError {
    /// The error for a failed request of `name` that rolls a token, or with no `roll` makes one, at `host`, which says that nothing changed only when `source` shows it.
    ///
    /// Any other failure may come after the provider took the request, when only its reply was lost.
    fn request(
        name: &Name,
        plugin: &dyn Plugin,
        host: &str,
        roll: bool,
        source: RequestError,
    ) -> Self {
        let (name, source) = (name.clone(), Box::new(source));
        if source.changed_nothing() {
            return Self::Make { name, source };
        }
        let page = plugin.keys_page().unwrap_or(host).to_owned();
        if roll {
            Self::Rolled { name, page, source }
        } else {
            Self::Created { name, page, source }
        }
    }
}

/// One secret that gets a new value.
struct Rotation<'a> {
    name: &'a Name,
    secret: &'a Secret<'a>,
    source: Source<'a>,
    path: PathBuf,
    text: String,
}

/// What makes the new value of a rotation.
enum Source<'a> {
    Recipe(Recipe),
    /// The provider makes a new token, and the old one works until `sauce revoke --previous` revokes it.
    Issuer {
        plugin: &'static dyn Plugin,
        declaration: &'a Declaration,
    },
}

/// The facts of the file of a rotation, opened once, and the version that its new value takes.
struct Old {
    facts: Facts,
    next: u32,
}

impl Rotation<'_> {
    /// The ref to roll in place when the provider can, and then a warning that the current token stops working.
    ///
    /// Only a token that the declaration of now made rolls, because a roll keeps the owner and the settings of the token.
    fn roll(
        &self,
        old: &Facts,
        opened: &Opened,
        err: &Paint,
    ) -> Result<Option<String>, RotateError> {
        let Source::Issuer {
            plugin,
            declaration,
        } = self.source
        else {
            return Ok(None);
        };
        let inputs = opened.inputs();
        let host = plugin
            .host(&inputs)
            .ok_or_else(|| RotateError::NoHost(self.name.clone()))?;
        let Some(reference) = old
            .issuer
            .as_ref()
            .filter(|record| record.declaration() == declaration.digest())
            .and_then(Issuer::reference)
        else {
            return Ok(None);
        };
        let rolls = plugin
            .can_roll(&inputs)
            .map_err(|source| RotateError::Make {
                name: self.name.clone(),
                source: Box::new(source),
            })?;
        if !rolls {
            return Ok(None);
        }
        eprintln!(
            "{} Rotating in place at {} invalidates the current token immediately.",
            err.mark(Mark::Warning),
            err.host(plugin, &host)
        );
        Ok(Some(reference.to_owned()))
    }

    /// The facts of the file, opened once, with the version that the new value takes.
    ///
    /// A file at the last version that a file can count stops the run with nothing changed, because no rotation can write it.
    fn old(&self, admin: &Admin) -> Result<Old, RotateError> {
        let (_, facts) = admin.open(&self.text, self.name)?;
        let next = facts.version.checked_add(1).ok_or_else(|| {
            RotateError::Unchanged(Box::new(RotateError::Version(self.name.clone())))
        })?;
        Ok(Old { facts, next })
    }

    /// The checks that need no request: the file is the one that was read, a replacement can be staged beside it, and its readers can be encrypted for.
    fn preflight(&self, old: &Old) -> Result<(), RotateError> {
        self.unchanged()?;
        // A folder where the replacement cannot be staged fails here, before a provider ends the old value.
        let write = |source| RotateError::Write {
            path: self.path.clone(),
            source,
        };
        fs::remove_file(publish::stage(&self.path, b"").map_err(write)?).map_err(write)?;
        format::write(
            self.name,
            &Value::from(vec![0]),
            &old.facts,
            self.bound(),
            &self.secret.readers,
            gpg::wrap,
        )
        .map_err(|source| RotateError::Encrypt {
            name: self.name.clone(),
            source: Box::new(source),
        })?;
        Ok(())
    }

    /// The update that writes the new value of this rotation, and the `.pub` file of a key pair, unless the file changed since it was read.
    fn update(&self, renewal: &Renewal) -> Result<Update<'_>, RotateError> {
        let text = format::write(
            self.name,
            &renewal.value,
            &renewal.facts,
            renewal.bound,
            &self.secret.readers,
            gpg::wrap,
        )
        .map_err(|source| RotateError::Encrypt {
            name: self.name.clone(),
            source: Box::new(source),
        })?;
        Ok(Update {
            path: &self.path,
            read: Some(&self.text),
            text,
            public: renewal.public.as_ref().map(|public| format!("{public}\n")),
        })
    }

    /// Takes the lock of the checkout at `root` and checks under it that the file is the one that was read, before a provider changes the token.
    fn lock(&self, root: &Path) -> Result<Lock, RotateError> {
        let lock = publish::lock(root)?;
        lock.check(&self.path, Some(&self.text))?;
        Ok(lock)
    }

    fn unchanged(&self) -> Result<(), RotateError> {
        if format::load(&self.path).ok().as_deref() == Some(self.text.as_str()) {
            Ok(())
        } else {
            Err(RotateError::Changed(self.name.clone()))
        }
    }

    /// The bound of the new value, which sets its padding step.
    fn bound(&self) -> usize {
        match &self.source {
            Source::Recipe(recipe) => self.secret.definition.bound(Some(recipe)),
            Source::Issuer { .. } => self.secret.definition.bound(None),
        }
    }

    /// Refuses an issuer rotation whose address is not the one that the token was set for, unless the user confirms it on a terminal, before any request.
    fn destination(&self, opened: &Opened, old: &Old, err: &Paint) -> Result<(), RotateError> {
        let Source::Issuer { plugin, .. } = self.source else {
            return Ok(());
        };
        let Some(moved) = opened.moved(old.facts.issuer.as_ref()) else {
            return Ok(());
        };
        let host = plugin
            .host(&opened.inputs())
            .ok_or_else(|| RotateError::NoHost(self.name.clone()))?;
        if address::confirm(err, self.name, &moved, plugin, &host, "rotate")
            .map_err(RotateError::Prompt)?
        {
            return Ok(());
        }
        Err(address::Refused::new(self.name, &moved, host).into())
    }

    /// The secrets that the declaration of an issuer rotation refers to, which its provider gets.
    fn open(
        &self,
        secrets: &BTreeMap<Name, Secret<'_>>,
        root: &Path,
        admin: &Admin,
    ) -> Result<Opened, InputError> {
        match &self.source {
            Source::Issuer { .. } => input::open(secrets, root, admin, self.name),
            Source::Recipe(_) => Ok(Opened::default()),
        }
    }

    /// The new value and facts after `old`, made by the recipe, or by the provider with the credential of its plugin, with a request line for each request.
    fn renew(
        &self,
        old: Old,
        opened: &Opened,
        credentials: &[(String, Value)],
        roll: Option<&str>,
        token: &mut Option<(String, bool)>,
        err: &Paint,
    ) -> Result<Renewal, RotateError> {
        let inputs = opened.inputs();
        let inputs = &inputs;
        let Old {
            facts: old,
            next: version,
        } = old;
        let definition = self.secret.definition;
        match &self.source {
            Source::Recipe(recipe) => {
                let made = recipe.make();
                Ok(Renewal {
                    value: made.value,
                    public: made.public,
                    facts: Facts {
                        version,
                        set: Date::today(),
                        generator: definition.digest(),
                        issuer: None,
                        revoke: false,
                        ..old
                    },
                    bound: definition.bound(Some(recipe)),
                    rolled: false,
                    previous: false,
                })
            }
            Source::Issuer {
                plugin,
                declaration,
            } => {
                // A record with no ref names no token, such as after `sauce revoke`, so there is no previous token to revoke.
                let previous = old.issuer.as_ref().and_then(Issuer::reference).is_some();
                let credential = credential::declared(*plugin, inputs).unwrap_or_else(|| {
                    let base = plugin.base(inputs);
                    let (_, credential) = credentials
                        .iter()
                        .find(|(known, _)| Some(known) == base.as_ref())
                        .expect("every base address of a rotation has a credential");
                    credential
                });
                let host = plugin.host(inputs).unwrap_or_default();
                let line = |verb: &str| {
                    Request::start(
                        err,
                        format!(
                            "{verb} {} at {}",
                            err.name(self.name.as_str()),
                            err.host(*plugin, &host)
                        ),
                    )
                };
                let failed =
                    |roll, source| RotateError::request(self.name, *plugin, &host, roll, source);
                let is_rolled = roll.is_some();
                let made = match roll {
                    Some(reference) => line("Rotating")
                        .end(plugin.roll(credential, reference, declaration, inputs))
                        .map_err(|source| failed(true, source))?,
                    None => line("Creating")
                        .end(plugin.make(credential, self.name, declaration, inputs))
                        .map_err(|source| failed(false, source))?,
                };
                *token = Some((made.reference.clone(), is_rolled));
                let issuer = declaration
                    .record(Some(&made.reference))
                    .map(|issuer| issuer.with_inputs(opened.versions()))
                    .map_err(|source| RotateError::Reference {
                        name: self.name.clone(),
                        reference: made.reference.clone(),
                        source,
                    })?;
                Ok(Renewal {
                    value: made.value,
                    public: None,
                    facts: Facts {
                        version,
                        set: Date::today(),
                        issued: Some(Date::today()),
                        expires: made.expires,
                        generator: None,
                        issuer: Some(issuer),
                        revoke: false,
                        ..old
                    },
                    bound: definition.bound(None),
                    rolled: is_rolled,
                    previous,
                })
            }
        }
    }
}

/// The new value of one rotation, before it is encrypted.
struct Renewal {
    value: Value,
    /// The public key of a key pair, for the `.pub` file next to the secret.
    public: Option<String>,
    facts: Facts,
    bound: usize,
    /// The provider gave the token a new value in place, and the old value stopped working at once.
    rolled: bool,
    /// The record before this rotation named a token, which still works, so it is the one to revoke after the deploy.
    previous: bool,
}

/// Makes a new value for each declared secret that matches `pattern` and has a generator, or an issuer whose provider makes tokens.
///
/// A pattern with `*` lists the secrets and asks once on a terminal, unless `yes`, and an exact name does not ask, because the command names it.
/// The new value keeps the facts of the old one, so it needs the key of an admin.
pub fn rotate(
    machines: &Machines,
    root: &Path,
    pattern: &str,
    identity: Option<&Path>,
    yes: bool,
) -> Result<(), RotateError> {
    let secrets = machines.secrets()?;
    let say = Say::new(&secrets);
    let admin = Admin::find(identity)?;
    let Some(rotations) = select(&secrets, root, pattern, &say)? else {
        return Ok(());
    };
    let names: Vec<&Name> = rotations.iter().map(|rotation| rotation.name).collect();

    let mut rotations = rotations;
    // A secret that uses a credential comes before the credential, so a roll of the credential cannot end the value that it opened for them.
    rotations.sort_by_key(|rotation| cmp::Reverse(rotation.secret.rank));
    // The facts open once, and a file at the last version stops the run before any question, request or write.
    let olds = rotations
        .iter()
        .map(|rotation| rotation.old(&admin))
        .collect::<Result<Vec<_>, _>>()?;
    if pattern.contains('*') && !yes && !confirm(&say.err, &names)? {
        println!("{} Nothing was rotated.", say.out.mark(Mark::Skipped));
        return Ok(());
    }
    let opened = rotations
        .iter()
        .map(|rotation| rotation.open(&secrets, root, &admin))
        .collect::<Result<Vec<_>, _>>()?;
    for ((rotation, opened), old) in rotations.iter().zip(&opened).zip(&olds) {
        rotation.destination(opened, old, &say.err)?;
    }
    let Some(credentials) = credentials(&rotations, &opened, &say.err)? else {
        credential::cancelled(&say.out);
        return Ok(());
    };
    // Everything local that can fail does so before the first request to a provider.
    for (rotation, old) in rotations.iter().zip(&olds) {
        rotation.preflight(old)?;
    }
    if rotations
        .iter()
        .all(|rotation| matches!(rotation.source, Source::Recipe(_)))
    {
        return recipes(&say, root, &rotations, &opened, olds)
            .map_err(|source| RotateError::Unchanged(Box::new(source)));
    }
    one_by_one(&say, root, &rotations, &opened, olds, &credentials)
}

/// Writes the new values of rotations that no provider takes part in, all of them or none, under one lock, as a rotation of generated secrets always did.
fn recipes(
    say: &Say,
    root: &Path,
    rotations: &[Rotation<'_>],
    opened: &[Opened],
    olds: Vec<Old>,
) -> Result<(), RotateError> {
    let mut renewals = Vec::with_capacity(rotations.len());
    for ((rotation, opened), old) in rotations.iter().zip(opened).zip(olds) {
        renewals.push(rotation.renew(old, opened, &[], None, &mut None, &say.err)?);
    }
    let updates = rotations
        .iter()
        .zip(&renewals)
        .map(|(rotation, renewal)| rotation.update(renewal))
        .collect::<Result<Vec<_>, _>>()?;
    publish::publish(root, &updates)?;
    for (rotation, renewal) in rotations.iter().zip(&renewals) {
        rotated(&say.out, rotation, renewal);
    }
    Ok(())
}

/// Has the provider make or roll the token of each rotation under the lock of the checkout and writes it, one rotation at a time, because a provider request cannot be taken back.
///
/// The lock holds from the check of the file, before the provider changes the token, to its write.
fn one_by_one(
    say: &Say,
    root: &Path,
    rotations: &[Rotation<'_>],
    opened: &[Opened],
    olds: Vec<Old>,
    credentials: &[(String, Value)],
) -> Result<(), RotateError> {
    let mut saved = Vec::new();
    for (index, ((rotation, opened), old)) in rotations.iter().zip(opened).zip(olds).enumerate() {
        let mut token = None;
        let renewal = rotation
            .roll(&old.facts, opened, &say.err)
            .and_then(|roll| {
                let lock = rotation.lock(root)?;
                let renewal = rotation.renew(
                    old,
                    opened,
                    credentials,
                    roll.as_deref(),
                    &mut token,
                    &say.err,
                )?;
                lock.publish(&[rotation.update(&renewal)?])?;
                Ok(renewal)
            });
        match renewal {
            Ok(renewal) => {
                rotated(&say.out, rotation, &renewal);
                saved.push(rotation.name);
            }
            // A request that the provider may have taken can have ended the old value or made a token already, so it never says that nothing changed.
            Err(source)
                if saved.is_empty()
                    && token.is_none()
                    && !matches!(
                        source,
                        RotateError::Rolled { .. } | RotateError::Created { .. }
                    ) =>
            {
                return Err(RotateError::Unchanged(Box::new(source)));
            }
            Err(source) => {
                // A rolled token lost its old value, and so may one whose roll the provider may have taken, so only the rotations after it keep theirs.
                let rolled = token.as_ref().is_some_and(|(_, rolled)| *rolled)
                    || matches!(source, RotateError::Rolled { .. });
                let rest = if rolled { index + 1 } else { index };
                let unsaved = rotations[rest..].iter().map(|rotation| rotation.name);
                return Err(RotateError::Stopped {
                    source: Box::new(source),
                    note: stopped(rotation.name, token.as_ref(), &saved, unsaved),
                });
            }
        }
    }
    Ok(())
}

/// The rotations of the secrets that `pattern` names, or `None` when a pattern finds nothing to rotate.
fn select<'a>(
    secrets: &'a BTreeMap<Name, Secret<'a>>,
    root: &Path,
    pattern: &str,
    say: &Say,
) -> Result<Option<Vec<Rotation<'a>>>, RotateError> {
    let mut rotations = Vec::new();
    if pattern.contains('*') {
        let mut matched = false;
        for (name, secret) in secrets {
            if !matches(pattern, name.as_str()) {
                continue;
            }
            matched = true;
            let skip = match rotation(name, secret, root) {
                Ok(rotation) => {
                    rotations.push(rotation);
                    continue;
                }
                Err(RotateError::Once(_)) => "it is `once`",
                Err(RotateError::NoGenerator(_)) => "it has no generator",
                Err(RotateError::NoCredential { .. }) => "it is made by hand",
                Err(RotateError::Missing(_)) => "it has no file",
                Err(error) => return Err(error),
            };
            println!(
                "{} Skipped {}: {skip}",
                say.out.mark(Mark::Skipped),
                say.out.name(name.as_str())
            );
        }
        if !matched {
            return Err(RotateError::NoMatch(pattern.to_owned()));
        }
        if rotations.is_empty() {
            return Ok(None);
        }
    } else {
        let name = pattern.parse::<Name>()?;
        let (name, secret) = secrets
            .get_key_value(&name)
            .ok_or(RotateError::NotDeclared(name))?;
        rotations.push(rotation(name, secret, root)?);
    }

    Ok(Some(rotations))
}

/// Prints that `rotation` got a new value, and what the machines that read it need now.
fn rotated(out: &Paint, rotation: &Rotation<'_>, renewal: &Renewal) {
    let name = rotation.name.as_str();
    let mut details = vec![format!("v{}", renewal.facts.version)];
    // A token rolled in place keeps its expiry, and a new token has its own.
    if let Source::Issuer { .. } = rotation.source
        && !renewal.rolled
    {
        details.extend(
            renewal
                .facts
                .expires
                .map(|expires| format!("expires {expires}")),
        );
    }
    println!(
        "{} Rotated {} {}",
        out.mark(Mark::Done),
        out.name(name),
        out.dim(format!("({})", details.join(", ")))
    );
    let machines = rotation.secret.machines.join(" and ");
    if renewal.rolled {
        let has = if rotation.secret.machines.len() == 1 {
            "has"
        } else {
            "have"
        };
        println!(
            "{} {machines} still {has} the old value. Deploy {machines} now.",
            out.mark(Mark::Warning)
        );
    } else if renewal.previous {
        println!(
            "{} the previous token still works. Revoke it after you deploy {machines}:",
            out.dim("hint:")
        );
        println!("      sauce revoke {} --previous", out.name(name));
    }
}

/// What a rotation that stopped at `name` left, one line each: the token that the provider made or rolled for it, which no file records, the secrets that it saved, and the ones that keep their old value.
fn stopped<'a>(
    name: &Name,
    token: Option<&(String, bool)>,
    saved: &[&Name],
    unsaved: impl Iterator<Item = &'a Name>,
) -> String {
    let mut lines = Vec::new();
    match token {
        Some((reference, true)) => lines.push(format!(
            "The old value of the token {reference} of {name} stopped working, and no file saved the new value."
        )),
        Some((reference, false)) => lines.push(format!(
            "The provider has a token that no file records: {reference}"
        )),
        None => {}
    }
    let saved: Vec<String> = saved.iter().map(ToString::to_string).collect();
    if saved.is_empty() {
        lines.push(String::from("No file was saved."));
    } else {
        lines.push(format!("Saved {} before it stopped.", saved.join(" and ")));
    }
    let unsaved: Vec<String> = unsaved.map(ToString::to_string).collect();
    if !unsaved.is_empty() {
        lines.push(format!("{} keep their old value.", unsaved.join(" and ")));
    }
    match token {
        Some((_, true)) => lines.push(format!("hint: run sauce rotate {name} again")),
        Some((_, false)) => lines.push(String::from("hint: revoke that token at the provider")),
        None => {}
    }
    lines.join("\n")
}

/// Asks once for the credential of each base address of a provider among `rotations` whose declaration names none in `opened`, before any provider makes a token, and gives `None` when the user presses Enter.
fn credentials(
    rotations: &[Rotation<'_>],
    opened: &[Opened],
    err: &Paint,
) -> Result<Option<Vec<(String, Value)>>, RotateError> {
    let mut credentials: Vec<(String, Value)> = Vec::new();
    for (rotation, opened) in rotations.iter().zip(opened) {
        let Source::Issuer { plugin, .. } = rotation.source else {
            continue;
        };
        let inputs = opened.inputs();
        let (Some(host), Some(base)) = (plugin.host(&inputs), plugin.base(&inputs)) else {
            return Err(RotateError::NoHost(rotation.name.clone()));
        };
        if credentials.iter().any(|(known, _)| *known == base) {
            continue;
        }
        match credential::resolve(err, plugin, &inputs, &host, "Rotate", "", "Enter to cancel")
            .map_err(RotateError::Prompt)?
        {
            Resolved::Declared(_) => {}
            Resolved::Asked(credential) => credentials.push((base, credential)),
            Resolved::NoTerminal => return Err(RotateError::NoCredentialGiven(host)),
            Resolved::Cancelled => return Ok(None),
        }
    }
    Ok(Some(credentials))
}

/// Lists the secrets of a pattern and asks once whether to rotate them, no by default, and refuses with no terminal.
fn confirm(err: &Paint, names: &[&Name]) -> Result<bool, RotateError> {
    let them = match names.len() {
        1 => String::from("1 secret"),
        count => format!("{count} secrets"),
    };
    if !say::terminal() {
        return Err(RotateError::NoTerminal(them));
    }
    for name in names {
        eprintln!("  {}", err.name(name.as_str()));
    }
    say::ask(err, format!("Rotate these {them}?"), false).map_err(RotateError::Prompt)
}

/// Whether `name` matches `pattern`, where `*` stands for any text, `/` included.
pub fn matches(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    for part in parts {
        match rest.find(part) {
            Some(index) => rest = &rest[index + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

fn rotation<'a>(
    name: &'a Name,
    secret: &'a Secret<'a>,
    root: &Path,
) -> Result<Rotation<'a>, RotateError> {
    if secret.definition.once.is_some() {
        return Err(RotateError::Once(name.clone()));
    }
    let source = if let Some(declaration) = &secret.definition.issuer {
        let plugin =
            issuer::find(&declaration.r#type).expect("the manifest check found the plugin");
        if plugin.credential().is_none() {
            return Err(RotateError::NoCredential {
                name: name.clone(),
                r#type: plugin.r#type(),
            });
        }
        Source::Issuer {
            plugin,
            declaration,
        }
    } else {
        Source::Recipe(
            Recipe::new(secret.definition)
                .map_err(|source| RotateError::Recipe {
                    name: name.clone(),
                    source,
                })?
                .ok_or_else(|| RotateError::NoGenerator(name.clone()))?,
        )
    };
    let path = secret.path(name, root)?;
    let text = format::load(&path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            RotateError::Missing(name.clone())
        } else {
            RotateError::Read {
                path: path.clone(),
                source,
            }
        }
    })?;
    Ok(Rotation {
        name,
        secret,
        source,
        path,
        text,
    })
}
