use std::{
    cmp,
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

use sauce::{
    derive::rewrite::{Derived, RewriteError},
    format::{self, Date, Facts, Issuer, IssuerReferenceError, Name, NameError, Value},
    identity::{Admin, IdentityError, OpenError, gpg},
    issuer::{
        self, Declaration, Plugin, RequestError,
        input::{self, InputError, Opened},
    },
    manifest::{
        FolderError, Machines, RuleError, Secret,
        recipe::{Recipe, RecipeError},
    },
    publish::{self, Lock, PublishError, Snapshot, Update},
};

use crate::terminal::{
    address,
    credential::{self, Resolved},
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
    #[error(
        "{name} is derived, and sauce writes it when one of its passwords changes\nhint: run sauce set {password}"
    )]
    Derived { name: Name, password: String },
    #[error("cannot rotate {name} by API; {type} is made by hand\nhint: run sauce set {name}")]
    NoCredential { name: Name, r#type: &'static str },
    #[error("no credential for {0}, and no terminal to ask for one")]
    NoCredentialGiven(String),
    #[error("the declaration of {0} has no provider address, so sauce cannot make its token")]
    NoHost(Name),
    #[error(transparent)]
    Moved(#[from] address::Refused),
    #[error("{source}\nThe current token of {name} may already be invalid; check it at {page}.")]
    Rolled {
        name: Name,
        page: String,
        #[source]
        source: Box<RequestError>,
    },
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
    #[error("{0}\nNothing changed.")]
    Unchanged(Box<RotateError>),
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
    #[error(transparent)]
    Rewrite(#[from] RewriteError),
}

impl RotateError {
    fn request(
        name: &Name,
        plugin: &dyn Plugin,
        host: &str,
        roll: bool,
        source: RequestError,
    ) -> Self {
        let (name, source) = (name.clone(), Box::new(source));
        // Any other failure may come after the provider took the request.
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

    fn stopped<'a>(
        source: Self,
        name: &Name,
        token: Option<&(String, bool)>,
        saved: &[&Name],
        unsaved: impl Iterator<Item = &'a Name>,
    ) -> Self {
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
        Self::Stopped {
            source: Box::new(source),
            note: lines.join("\n"),
        }
    }
}

struct Rotation<'a> {
    name: &'a Name,
    secret: &'a Secret<'a>,
    source: Source<'a>,
    path: PathBuf,
    text: String,
}

enum Source<'a> {
    Recipe(Recipe),
    Issuer {
        plugin: &'static dyn Plugin,
        declaration: &'a Declaration,
    },
}

struct Old {
    facts: Facts,
    next: u32,
}

impl<'a> Rotation<'a> {
    fn new(name: &'a Name, secret: &'a Secret<'a>, root: &Path) -> Result<Self, RotateError> {
        if secret.definition.once.is_some() {
            return Err(RotateError::Once(name.clone()));
        }
        if let Some(derive) = &secret.definition.derive {
            return Err(RotateError::Derived {
                name: name.clone(),
                password: derive.passwords().next().unwrap_or_default().to_owned(),
            });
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
        Ok(Self {
            name,
            secret,
            source,
            path,
            text,
        })
    }

    fn select(
        secrets: &'a BTreeMap<Name, Secret<'a>>,
        root: &Path,
        pattern: &str,
        say: &Say,
    ) -> Result<Option<Vec<Self>>, RotateError> {
        let mut rotations = Vec::new();
        let glob = Pattern::new(pattern);
        if glob.is_glob() {
            let mut matched = false;
            for (name, secret) in secrets {
                if !glob.matches(name.as_str()) {
                    continue;
                }
                matched = true;
                let skip = match Self::new(name, secret, root) {
                    Ok(rotation) => {
                        rotations.push(rotation);
                        continue;
                    }
                    Err(RotateError::Once(_)) => "it is `once`",
                    Err(RotateError::NoGenerator(_)) => "it has no generator",
                    Err(RotateError::Derived { .. }) => "it is derived",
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
            rotations.push(Self::new(name, secret, root)?);
        }

        Ok(Some(rotations))
    }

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
        // A roll keeps the owner and the settings of the token, so only a token of the current declaration rolls.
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

    fn old(&self, admin: &Admin) -> Result<Old, RotateError> {
        let (_, facts) = admin.open(&self.text, self.name)?;
        let next = facts.version.checked_add(1).ok_or_else(|| {
            RotateError::Unchanged(Box::new(RotateError::Version(self.name.clone())))
        })?;
        Ok(Old { facts, next })
    }

    fn preflight(&self, old: &Old) -> Result<(), RotateError> {
        self.unchanged()?;
        // Staging fails here, before a provider ends the old value.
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

    fn bound(&self) -> usize {
        match &self.source {
            Source::Recipe(recipe) => self.secret.definition.bound(Some(recipe)),
            Source::Issuer { .. } => self.secret.definition.bound(None),
        }
    }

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

    fn report(&self, out: &Paint, renewal: &Renewal) {
        let name = self.name.as_str();
        let mut details = vec![format!("v{}", renewal.facts.version)];
        if let Source::Issuer { .. } = self.source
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
        let machines = self.secret.machines.join(" and ");
        if renewal.rolled {
            let has = if self.secret.machines.len() == 1 {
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
}

struct Renewal {
    value: Value,
    public: Option<String>,
    facts: Facts,
    bound: usize,
    rolled: bool,
    previous: bool,
}

struct Plan<'a> {
    rotations: Vec<Rotation<'a>>,
    opened: Vec<Opened>,
    olds: Vec<Old>,
}

impl Plan<'_> {
    fn credentials(&self, err: &Paint) -> Result<Option<Vec<(String, Value)>>, RotateError> {
        let mut credentials: Vec<(String, Value)> = Vec::new();
        for (rotation, opened) in self.rotations.iter().zip(&self.opened) {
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
            match Resolved::new(err, plugin, &inputs, &host, "Rotate", "", "Enter to cancel")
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

    fn recipes(
        self,
        say: &Say,
        root: &Path,
        secrets: &BTreeMap<Name, Secret<'_>>,
        admin: &Admin,
    ) -> Result<(), RotateError> {
        let mut renewals = Vec::with_capacity(self.rotations.len());
        for ((rotation, opened), old) in self.rotations.iter().zip(&self.opened).zip(self.olds) {
            renewals.push(rotation.renew(old, opened, &[], None, &mut None, &say.err)?);
        }
        let written: Vec<(&Name, &Value)> = self
            .rotations
            .iter()
            .zip(&renewals)
            .map(|(rotation, renewal)| (rotation.name, &renewal.value))
            .collect();
        let derived = derived_of(secrets, root, &written, admin)?;
        let mut updates = self
            .rotations
            .iter()
            .zip(&renewals)
            .map(|(rotation, renewal)| rotation.update(renewal))
            .collect::<Result<Vec<_>, _>>()?;
        let mut snapshots = Vec::new();
        let sealed = seal(
            &derived,
            secrets,
            root,
            &written,
            admin,
            &mut updates,
            &mut snapshots,
        )?;
        publish::publish_reading(root, &snapshots, &updates)?;
        for (rotation, renewal) in self.rotations.iter().zip(&renewals) {
            rotation.report(&say.out, renewal);
        }
        for derived in sealed {
            say.out.derived(derived);
        }
        Ok(())
    }

    /// One at a time, because a provider request cannot be taken back.
    fn one_by_one(
        self,
        say: &Say,
        root: &Path,
        credentials: &[(String, Value)],
        secrets: &BTreeMap<Name, Secret<'_>>,
        admin: &Admin,
    ) -> Result<(), RotateError> {
        let mut saved = Vec::new();
        for (index, ((rotation, opened), old)) in self
            .rotations
            .iter()
            .zip(&self.opened)
            .zip(self.olds)
            .enumerate()
        {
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
                    let written = [(rotation.name, &renewal.value)];
                    let derived = derived_of(secrets, root, &written, admin)?;
                    let mut updates = vec![rotation.update(&renewal)?];
                    let mut snapshots = Vec::new();
                    let sealed = seal(
                        &derived,
                        secrets,
                        root,
                        &written,
                        admin,
                        &mut updates,
                        &mut snapshots,
                    )?;
                    lock.publish_reading(&snapshots, &updates)?;
                    drop(lock);
                    rotation.report(&say.out, &renewal);
                    for derived in sealed {
                        say.out.derived(derived);
                    }
                    Ok(())
                });
            match renewal {
                Ok(()) => {
                    saved.push(rotation.name);
                }
                // The provider may have taken the request, ending the old value or making a token.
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
                    let rolled = token.as_ref().is_some_and(|(_, rolled)| *rolled)
                        || matches!(source, RotateError::Rolled { .. });
                    let rest = if rolled { index + 1 } else { index };
                    let unsaved = self.rotations[rest..].iter().map(|rotation| rotation.name);
                    return Err(RotateError::stopped(
                        source,
                        rotation.name,
                        token.as_ref(),
                        &saved,
                        unsaved,
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Pattern<'a>(&'a str);

impl<'a> Pattern<'a> {
    pub const fn new(text: &'a str) -> Self {
        Self(text)
    }

    pub fn is_glob(self) -> bool {
        self.0.contains('*')
    }

    /// `*` matches `/` too.
    pub fn matches(self, name: &str) -> bool {
        let mut parts = self.0.split('*');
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
}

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
    let Some(mut rotations) = Rotation::select(&secrets, root, pattern, &say)? else {
        return Ok(());
    };
    let names: Vec<&Name> = rotations.iter().map(|rotation| rotation.name).collect();

    // A roll of a credential ends the value it opened, so the secrets that use it roll first.
    rotations.sort_by_key(|rotation| cmp::Reverse(rotation.secret.rank));
    let olds = rotations
        .iter()
        .map(|rotation| rotation.old(&admin))
        .collect::<Result<Vec<_>, _>>()?;
    if Pattern::new(pattern).is_glob() && !yes {
        let them = match names.len() {
            1 => String::from("1 secret"),
            count => format!("{count} secrets"),
        };
        if !say::terminal() {
            return Err(RotateError::NoTerminal(them));
        }
        for name in &names {
            eprintln!("  {}", say.err.name(name.as_str()));
        }
        if !say::ask(&say.err, format!("Rotate these {them}?"), false)
            .map_err(RotateError::Prompt)?
        {
            println!("{} Nothing was rotated.", say.out.mark(Mark::Skipped));
            return Ok(());
        }
    }
    let opened = rotations
        .iter()
        .map(|rotation| rotation.open(&secrets, root, &admin))
        .collect::<Result<Vec<_>, _>>()?;
    let plan = Plan {
        rotations,
        opened,
        olds,
    };
    for ((rotation, opened), old) in plan.rotations.iter().zip(&plan.opened).zip(&plan.olds) {
        rotation.destination(opened, old, &say.err)?;
    }
    let Some(credentials) = plan.credentials(&say.err)? else {
        say.out.cancelled();
        return Ok(());
    };
    for (rotation, old) in plan.rotations.iter().zip(&plan.olds) {
        rotation.preflight(old)?;
    }
    if plan
        .rotations
        .iter()
        .all(|rotation| matches!(rotation.source, Source::Recipe(_)))
    {
        return plan
            .recipes(&say, root, &secrets, &admin)
            .map_err(|source| RotateError::Unchanged(Box::new(source)));
    }
    plan.one_by_one(&say, root, &credentials, &secrets, &admin)
}

fn derived_of<'a>(
    secrets: &'a BTreeMap<Name, Secret<'a>>,
    root: &Path,
    written: &[(&Name, &Value)],
    admin: &Admin,
) -> Result<Vec<Derived<'a>>, RotateError> {
    let names: Vec<&Name> = written.iter().map(|(name, _)| *name).collect();
    Ok(Derived::of(secrets, &names, root, admin)?)
}

/// Adds the file of each derived secret to `updates` and the passwords that it read to `snapshots`, and gives the secrets that it adds.
fn seal<'d>(
    derived: &'d [Derived<'d>],
    secrets: &BTreeMap<Name, Secret<'_>>,
    root: &Path,
    written: &[(&Name, &Value)],
    admin: &Admin,
    updates: &mut Vec<Update<'d>>,
    snapshots: &mut Vec<Snapshot>,
) -> Result<Vec<&'d Derived<'d>>, RotateError> {
    let mut sealed = Vec::new();
    for derived in derived {
        if let Some(update) = derived.seal(secrets, root, written, admin)? {
            updates.push(update.update);
            snapshots.extend(update.snapshots);
            sealed.push(derived);
        }
    }
    Ok(sealed)
}
