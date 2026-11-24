use std::{
    collections::BTreeMap,
    fmt,
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use sauce::format::{
    self, Date, Facts, InputVersion, Issuer, IssuerReferenceError, Name, NameError, Reader, Value,
};

use crate::{
    certificate::{self, Certificate},
    credential, gpg,
    identity::{Admin, IdentityError, OpenError},
    issuer::{
        self, Check, Credential, Declaration, Inputs, Made, Plugin, Redeemed, RequestError, Role,
        input::{self, Input},
    },
    make::{Recipe, RecipeError},
    manifest::{FolderError, Machines, RuleError, Secret},
    publish::{self, Lock, PublishError, Update},
    readers::{self, ReaderChange},
    say::{self, Mark, Request, Say},
    spinner::Step,
};

#[derive(Debug, thiserror::Error)]
pub enum SetError {
    #[error(transparent)]
    Name(#[from] NameError),
    #[error(transparent)]
    Rule(#[from] RuleError),
    #[error("no machine declares secret {0}")]
    NotDeclared(Name),
    #[error(
        "{dependency} has no value, and {name} needs it\nhint: run sauce set {dependency} first"
    )]
    Missing { name: Name, dependency: Name },
    #[error(
        "{name} uses {dependency} as its {role}, and the value of {dependency} {problem}\nhint: run sauce set {dependency} to replace it"
    )]
    Input {
        name: Name,
        dependency: Name,
        role: Role,
        problem: &'static str,
    },
    #[error("{0} is a key pair, and sauce generate makes it with its public key")]
    KeyPair(Name),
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
    #[error("cannot read the value: {0}")]
    Value(#[source] io::Error),
    #[error("cannot ask on the terminal: {0}")]
    Prompt(#[source] io::Error),
    #[error("reader changes not approved\nhint: add --yes to approve them with no terminal")]
    NotConfirmed,
    #[error("the value is empty")]
    Empty,
    #[error("the value of {name} must start with {prefix:?}, the prefix of its declaration")]
    Prefix { name: Name, prefix: String },
    #[error("the value of {name} {problem}")]
    Shape { name: Name, problem: &'static str },
    #[error("{host} rejected {name}")]
    Refused { name: Name, host: String },
    #[error("cannot check {name}: {source}\nhint: add --no-network to save it with no check")]
    Check {
        name: Name,
        #[source]
        source: RequestError,
    },
    #[error("{source}\nhint: {hint}")]
    Make {
        hint: String,
        #[source]
        source: RequestError,
    },
    #[error(
        "cannot use the code for {name}: {source}\nhint: run sauce set {name} again to make it by hand"
    )]
    Redeem {
        name: Name,
        #[source]
        source: RequestError,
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
    #[error(
        "cannot save {name}: {source}\n{host} has a token that no file records: {reference}\nhint: revoke it at {host}"
    )]
    Unrecorded {
        name: Name,
        host: String,
        reference: String,
        #[source]
        source: Box<SetError>,
    },
    #[error(
        "cannot save {name}: {source}\n{host} has a token named {name} that no file records\nhint: delete it at {page}"
    )]
    UnrecordedWithoutRef {
        name: Name,
        host: String,
        page: &'static str,
        #[source]
        source: Box<SetError>,
    },
    #[error(transparent)]
    Encrypt(#[from] format::WriteError),
    #[error(transparent)]
    Publish(#[from] PublishError),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Open(#[from] OpenError),
}

/// A `sauce set` that failed, and the files of its chain that it saved before the failure.
#[derive(Debug)]
pub struct Stopped {
    pub error: Box<SetError>,
    /// The files that the run saved, as the manifests name them.
    pub saved: Vec<String>,
}

impl SetError {
    /// Whether the user refused a choice, or gave a value that sauce or the provider refused, which skips the secret in the walk of `sauce generate`.
    pub fn refused(&self) -> bool {
        matches!(
            self,
            Self::Missing { .. }
                | Self::Input { .. }
                | Self::Shape { .. }
                | Self::Empty
                | Self::Refused { .. }
                | Self::NotConfirmed
        )
    }

    /// Whether the error comes before `sauce set` writes the file of its secret: a refusal, or a request that failed before sauce had a value.
    fn unwritten(&self) -> bool {
        self.refused()
            || matches!(
                self,
                Self::Check { .. } | Self::Make { .. } | Self::Redeem { .. }
            )
    }
}

impl fmt::Display for Stopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.error)?;
        if !self.saved.is_empty() {
            write!(f, "\nSaved {} before it stopped.", self.saved.join(" and "))
        } else if self.error.unwritten() {
            f.write_str("\nNothing changed.")
        } else {
            Ok(())
        }
    }
}

impl std::error::Error for Stopped {}

/// What the caller of `sauce set` decided before it runs.
#[derive(Clone, Copy)]
pub struct Choices {
    /// Approve a change of readers with no question.
    pub yes: bool,
    /// Whether a provider may get a request.
    pub network: bool,
    /// Whether `sauce generate` printed the header line of the secret already.
    pub walked: bool,
}

/// The dates that a provider gives with a value.
#[derive(Clone, Copy)]
pub struct Dates {
    pub issued: Option<Date>,
    pub expires: Option<Date>,
}

/// A token that the provider made in this run and that no file records yet.
struct Orphan {
    host: String,
    /// What finds the token at the provider, which some providers give no reply for.
    reference: Option<String>,
    /// The page where a person deletes such a token, when the plugin names it.
    page: Option<&'static str>,
}

/// A value for a secret, and what its provider said about the token.
struct Token {
    value: Value,
    /// The day that the provider made the token, when `sauce` had it made.
    issued: Option<Date>,
    expires: Option<Date>,
    reference: Option<String>,
    /// What a check of the value found, such as "Mattermost 11.10.0" for an address.
    found: Option<String>,
    /// The lock that was taken before the provider made the token, which holds until its file is written.
    lock: Option<Lock>,
}

/// The file that a `sauce set` writes, in the checkout at `root`, and the text that it read there, `None` for no file.
struct Target<'a> {
    root: &'a Path,
    path: &'a Path,
    read: Option<&'a str>,
}

impl Token {
    /// A value that no provider made or checked.
    fn plain(value: Value) -> Self {
        Self {
            value,
            issued: None,
            expires: None,
            reference: None,
            found: None,
            lock: None,
        }
    }

    /// Whether the provider made the token in this run, rather than a person pasting it.
    fn is_made(&self) -> bool {
        self.issued.is_some()
    }

    /// The token that the provider made in this run, which exists at the provider whether or not the file takes it, with what finds it there.
    fn made(&self, plugin: Option<&dyn Plugin>, inputs: &Inputs<'_>) -> Option<Orphan> {
        if !self.is_made() {
            return None;
        }
        let plugin = plugin?;
        Some(Orphan {
            host: plugin.host(inputs)?,
            reference: self.reference.clone(),
            page: plugin.keys_page(),
        })
    }
}

impl From<Made> for Token {
    /// A token that the provider made in this run, today.
    fn from(made: Made) -> Self {
        Self {
            value: made.value,
            issued: Some(Date::today()),
            expires: made.expires,
            reference: Some(made.reference),
            found: None,
            lock: None,
        }
    }
}

impl From<Redeemed> for Token {
    /// A token that the provider made in this run, today, from the code of a link, with the expiry that the provider reports, or none when it reports none or the read failed.
    fn from(redeemed: Redeemed) -> Self {
        Self {
            value: redeemed.value,
            issued: Some(Date::today()),
            expires: redeemed.expires.ok().flatten(),
            reference: redeemed.reference,
            found: None,
            lock: None,
        }
    }
}

impl<'a> Target<'a> {
    fn new(root: &'a Path, path: &'a Path, read: Option<&'a str>) -> Self {
        Self { root, path, read }
    }

    /// Takes the lock of the checkout and checks under it that the file is the one that was read, before a provider makes a token for it.
    fn lock(&self) -> Result<Lock, SetError> {
        let lock = publish::lock(self.root)?;
        lock.check(self.path, self.read)?;
        Ok(lock)
    }
}

/// One `sauce set`, which writes the secrets that the named secret needs and that have no value before it.
struct Run<'a> {
    secrets: &'a BTreeMap<Name, Secret<'a>>,
    root: &'a Path,
    identity: Option<&'a Path>,
    yes: bool,
    terminal: bool,
    network: bool,
    say: Say,
    admin: Option<Admin>,
    /// The value and the version of each secret that this run wrote or opened, so that a secret that needs it later in the run does not open it again.
    known: BTreeMap<Name, (Value, u32)>,
    /// The files that this run saved, as the manifests name them.
    written: &'a mut Vec<String>,
}

impl Run<'_> {
    /// Writes a new value of `name`, which `required_by` needs when it is a dependency, after a header line that says what the token is when `header`.
    fn write(
        &mut self,
        name: &Name,
        dates: Dates,
        required_by: Option<&Name>,
        header: bool,
    ) -> Result<(), SetError> {
        let secrets = self.secrets;
        let secret = &secrets[name];
        let issuer = secret.definition.issuer.as_ref().map(|declaration| {
            let plugin =
                issuer::find(&declaration.r#type).expect("the manifest check found the plugin");
            (plugin, declaration)
        });
        let bound = match Recipe::new(secret.definition) {
            Ok(Some(Recipe::Ed25519)) => return Err(SetError::KeyPair(name.clone())),
            Ok(recipe) => secret.definition.bound(recipe.as_ref()),
            Err(source) => {
                return Err(SetError::Recipe {
                    name: name.clone(),
                    source,
                });
            }
        };
        let path = secret.path(name, self.root)?;
        let read = match format::load(&path) {
            Ok(text) => Some(text),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(source) => return Err(SetError::Read { path, source }),
        };
        let old = read
            .as_deref()
            .map(|text| self.stored(name, text))
            .transpose()?;
        let reader_change = old
            .as_ref()
            .map(|(_, readers)| ReaderChange::new(readers, &secret.readers));
        if let Some(change) = reader_change.as_ref().filter(|change| !change.is_empty()) {
            self.approve(name, change)?;
        }

        let references = issuer
            .map(|(_, declaration)| input::inputs(secrets, declaration))
            .unwrap_or_default();
        self.open_all(name, &references)?;
        let versions = self.versions(&references);
        if header {
            self.header(name, issuer, &references);
        }
        let inputs = self.inputs(&references);
        let target = Target::new(self.root, &path, read.as_deref());
        let token = self.token(name, issuer, bound, &inputs, required_by, &target)?;
        let made = token.made(issuer.map(|(plugin, _)| plugin), &inputs);
        let value = token.value;
        let found = token.found;
        let unrecorded = |source| unrecorded(name, made.as_ref(), source);

        // A former reader knows the old value, so a reader that goes marks it revoke, and only a new value clears `revoke`.
        let lost = reader_change.is_some_and(|change| change.loses());
        let same = old
            .as_ref()
            .is_some_and(|((old_value, _), _)| old_value.expose() == value.expose());
        let revoke = same && old.as_ref().is_some_and(|((_, old), _)| old.revoke || lost);
        // The same token keeps the ref it had when the provider named none this time.
        let reference = token.reference.as_deref().or_else(|| {
            let ((_, old), _) = old.as_ref().filter(|_| same)?;
            kept_reference(old.issuer.as_ref()?, &versions)
        });
        let facts = Facts {
            version: old.as_ref().map_or(1, |((_, old), _)| old.version + 1),
            set: Date::today(),
            issued: dates.issued.or(token.issued),
            expires: expiry(
                dates.expires.or(token.expires),
                same && issuer.is_some(),
                made.is_some(),
                old.as_ref().and_then(|((_, old), _)| old.expires),
                || {
                    issuer
                        .and_then(|(plugin, _)| plugin.expires(&value))
                        .or_else(|| {
                            certificate::expires(value.expose(), bound).and_then(Certificate::date)
                        })
                },
                || {
                    let days = issuer?.1.days?;
                    dates.issued.unwrap_or_else(Date::today).after(days.get())
                },
            ),
            generator: None,
            issuer: issuer
                .map(|(_, declaration)| record(name, declaration, reference, versions))
                .transpose()
                .map_err(unrecorded)?,
            formerly: old.map(|((_, old), _)| old.formerly).unwrap_or_default(),
            revoke,
        };
        let step = Step::show(format!("Encrypting {name}…"));
        let text = format::write(name, &value, &facts, bound, &secret.readers, gpg::wrap)
            .map_err(|source| unrecorded(source.into()))?;
        save(&target, token.lock, text).map_err(unrecorded)?;
        drop(step);
        self.saved(name, &facts, found);
        self.known.insert(name.clone(), (value, facts.version));
        self.written
            .push(secret.definition.file.display().to_string());
        Ok(())
    }

    /// Prints that `name` was saved, with its version, its expiry and what a check of the value found.
    fn saved(&self, name: &Name, facts: &Facts, found: Option<String>) {
        let out = &self.say.out;
        let mut details = vec![format!("v{}", facts.version)];
        details.extend(facts.expires.map(|expires| format!("expires {expires}")));
        details.extend(found);
        println!(
            "{} Saved {}{}",
            out.mark(Mark::Done),
            out.name(name.as_str()),
            out.dim(format!(" ({})", details.join(", ")))
        );
        if facts.revoke {
            println!(
                "{} {} is marked revoke: the value is the same, and a former reader knows it",
                out.mark(Mark::Warning),
                out.name(name.as_str())
            );
        }
    }

    /// Prints on a terminal the name of `name` and what its token is, with the values of the secrets that it refers to.
    fn header(
        &self,
        name: &Name,
        issuer: Option<(&dyn Plugin, &Declaration)>,
        references: &[Input<'_>],
    ) {
        let Some((plugin, declaration)) = issuer.filter(|_| self.terminal) else {
            return;
        };
        header(
            &self.say,
            name,
            plugin,
            declaration,
            &self.inputs(references),
        );
    }

    /// The values of the secrets of `references`, which [`Run::open_all`] opened.
    fn inputs(&self, references: &[Input<'_>]) -> Inputs<'_> {
        references
            .iter()
            .map(|reference| (reference.key.key, &self.known[reference.secret].0))
            .collect()
    }

    /// Asks whether the value of `name` may be encrypted for its declared readers, unless `--yes` approves it.
    fn approve(&self, name: &Name, change: &ReaderChange) -> Result<(), SetError> {
        let secret = &self.secrets[name];
        // The terminal shows the declared readers, so they are checked before they are printed.
        format::validate_readers(&secret.readers)?;
        readers::print([(name, change)], self.secrets.keys()).map_err(SetError::Prompt)?;
        if !self.yes
            && !say::ask(&self.say.err, "Encrypt the value for these readers?", false)
                .map_err(SetError::Prompt)?
        {
            return Err(SetError::NotConfirmed);
        }
        Ok(())
    }

    /// Opens each secret of `references` that this run did not write or open yet, which `name` needs, and checks each by its role before a plugin sees it.
    fn open_all(&mut self, name: &Name, references: &[Input<'_>]) -> Result<(), SetError> {
        for reference in references {
            let dependency = reference.secret;
            if !self.known.contains_key(dependency) {
                let opened = self.open(name, dependency)?;
                self.known.insert(dependency.clone(), opened);
            }
            check_input(
                name,
                dependency,
                reference.key.role,
                &self.known[dependency].0,
            )?;
        }
        Ok(())
    }

    /// The value, the facts and the readers of `text`, the file of `name`.
    fn stored(
        &mut self,
        name: &Name,
        text: &str,
    ) -> Result<((Value, Facts), Vec<Reader>), SetError> {
        let _step = Step::show(format!("Opening {name}…"));
        let opened = self.admin()?.open(text, name)?;
        // `open` authenticates the readers of the file, so an admin wrote this list.
        let (_, readers) = format::look(text).expect("`open` parsed the same text");
        Ok((opened, readers))
    }

    /// The value and the version of `dependency`, which `name` needs.
    fn open(&mut self, name: &Name, dependency: &Name) -> Result<(Value, u32), SetError> {
        let path = self.secrets[dependency].path(dependency, self.root)?;
        let text = match format::load(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(SetError::Missing {
                    name: name.clone(),
                    dependency: dependency.clone(),
                });
            }
            Err(source) => return Err(SetError::Read { path, source }),
        };
        let _step = Step::show(format!("Opening {dependency}…"));
        let (value, facts) = self.admin()?.open(&text, dependency)?;
        Ok((value, facts.version))
    }

    /// The versions of the secrets of `references` that the facts of the token keep.
    fn versions(&self, references: &[Input<'_>]) -> Vec<InputVersion> {
        references
            .iter()
            .filter(|reference| reference.key.role.kept())
            .map(|reference| {
                let secret = reference.secret;
                InputVersion::new(reference.key.key, secret.clone(), self.known[secret].1)
                    .expect("the key of a built-in plugin is a valid input key")
            })
            .collect()
    }

    /// The value of `name`: on a terminal made by its provider with a credential or a link, else read and checked by its shape, then on a terminal by its provider.
    fn token(
        &self,
        name: &Name,
        issuer: Option<(&dyn Plugin, &Declaration)>,
        bound: usize,
        inputs: &Inputs<'_>,
        required_by: Option<&Name>,
        target: &Target<'_>,
    ) -> Result<Token, SetError> {
        let Some((plugin, declaration)) = issuer else {
            let value = self.read(name, bound, required_by)?;
            self.inspect(name, &value)?;
            let found = if self.network {
                self.check_url(name, &value)?
            } else {
                None
            };
            return Ok(Token {
                found,
                ..Token::plain(value)
            });
        };
        if self.network
            && self.terminal
            && let Some(token) = self.offer(name, plugin, declaration, inputs, target)?
        {
            self.inspect(name, &token.value).map_err(|source| {
                unrecorded(name, token.made(Some(plugin), inputs).as_ref(), source)
            })?;
            return Ok(token);
        }
        if self.terminal {
            self.steps(name, plugin, declaration, inputs);
        }
        let value = self.read(name, bound, required_by)?;
        self.inspect(name, &value)?;
        self.check_provider(name, plugin, value, inputs)
    }

    /// Reads the value of `name` from a hidden prompt on a terminal, else from stdin, after the note of the secret.
    fn read(
        &self,
        name: &Name,
        bound: usize,
        required_by: Option<&Name>,
    ) -> Result<Value, SetError> {
        if !self.terminal {
            return read_stdin(bound).map_err(SetError::Value);
        }
        let err = &self.say.err;
        let secret = &self.secrets[name];
        let prompt = if secret.definition.issuer.is_some() {
            format!(
                "{} Paste token for {}: ",
                err.bold('?'),
                err.name(name.as_str())
            )
        } else {
            if let Some(note) = &secret.definition.note {
                eprintln!("  {}", err.dim(issuer::printable(note)));
            }
            let required = required_by
                .map(|needer| format!(" {}", err.dim(format!("(required by {needer})"))))
                .unwrap_or_default();
            format!("{} {}{required}: ", err.bold('?'), err.name(name.as_str()))
        };
        rpassword::prompt_password(prompt)
            .map(|value| Value::from(value.into_bytes()))
            .map_err(SetError::Value)
    }

    /// Prints on a terminal how to make the token of `name` by hand, right before the prompt that takes it.
    fn steps(
        &self,
        name: &Name,
        plugin: &dyn Plugin,
        declaration: &Declaration,
        inputs: &Inputs<'_>,
    ) {
        let description = plugin
            .describe(name, declaration, inputs)
            .expect("the manifest check described the declaration");
        if description.steps.is_empty() {
            return;
        }
        let out = &self.say.out;
        println!("{}", out.dim("Manual steps:"));
        for (number, step) in (1..).zip(&description.steps) {
            println!("  {number}. {}", out.links(step));
        }
    }

    /// Asks the address in `value` what answers there, for each plugin that reads `name` as its `url`, and gives the last answer, such as "Mattermost 11.10.0".
    fn check_url(&self, name: &Name, value: &Value) -> Result<Option<String>, SetError> {
        let err = &self.say.err;
        let mut found = None;
        for plugin in input::url_readers(self.secrets, name) {
            let Some(check) = plugin.check_url() else {
                continue;
            };
            let request = Request::start(
                err,
                format!(
                    "Checking {} at {}",
                    err.name(name.as_str()),
                    err.host(plugin, input::host_of(value))
                ),
            );
            found = Some(
                request
                    .end(check(value))
                    .map_err(|source| SetError::Check {
                        name: name.clone(),
                        source,
                    })?,
            );
        }
        Ok(found)
    }

    /// Asks the provider on a terminal with the network whether it takes the value, and keeps the expiry and the ref that the provider says.
    fn check_provider(
        &self,
        name: &Name,
        plugin: &dyn Plugin,
        value: Value,
        inputs: &Inputs<'_>,
    ) -> Result<Token, SetError> {
        let Some(host) = plugin
            .host(inputs)
            .filter(|_| self.network && self.terminal)
        else {
            return Ok(Token::plain(value));
        };
        let err = &self.say.err;
        let request = Request::start(
            err,
            format!(
                "Checking {} at {}",
                err.name(name.as_str()),
                err.host(plugin, &host)
            ),
        );
        match plugin.check(&value, inputs) {
            Ok(Check::Works {
                expires, reference, ..
            }) => {
                request.done();
                Ok(Token {
                    value,
                    issued: None,
                    expires,
                    reference,
                    found: None,
                    lock: None,
                })
            }
            Ok(Check::Refused) => {
                request.rejected();
                Err(SetError::Refused {
                    name: name.clone(),
                    host,
                })
            }
            Err(source) => {
                request.fail(&source);
                Err(SetError::Check {
                    name: name.clone(),
                    source,
                })
            }
        }
    }

    /// Makes the token of `name` with a credential, and after Enter or no credential with a link from the provider; `None` when the plugin has neither or the user takes neither.
    ///
    /// The token holds the lock of the checkout, which was taken after the questions and before the provider made it, until its file is written.
    fn offer(
        &self,
        name: &Name,
        plugin: &dyn Plugin,
        declaration: &Declaration,
        inputs: &Inputs<'_>,
        target: &Target<'_>,
    ) -> Result<Option<Token>, SetError> {
        if plugin.credential().is_some()
            && let Some((made, lock)) =
                self.offer_make(name, plugin, declaration, inputs, target)?
        {
            return Ok(Some(Token {
                lock: Some(lock),
                ..made.into()
            }));
        }
        Ok(self
            .offer_link(name, plugin, declaration, inputs, target)?
            .map(|(redeemed, lock)| Token {
                lock: Some(lock),
                ..redeemed.into()
            }))
    }

    /// Makes the token with the credential that the declaration names, or else asks for one, under the lock of the checkout; `None` when the user gives no credential.
    fn offer_make(
        &self,
        name: &Name,
        plugin: &dyn Plugin,
        declaration: &Declaration,
        inputs: &Inputs<'_>,
        target: &Target<'_>,
    ) -> Result<Option<(Made, Lock)>, SetError> {
        let host = plugin
            .host(inputs)
            .expect("a plugin with a credential has a host");
        let err = &self.say.err;
        let asked;
        let credential = if let Some(credential) = credential::declared(plugin, inputs) {
            credential
        } else {
            // Enter leads to the next step of `offer`, which is the link when the plugin has one.
            let skip = if plugin.link(name, declaration, inputs).is_some() {
                "Enter for the link"
            } else {
                "Enter for manual steps"
            };
            let Some(credential) = credential::ask(err, plugin, &host, "Create", "", skip)
                .map_err(SetError::Prompt)?
            else {
                return Ok(None);
            };
            asked = credential;
            &asked
        };
        let lock = target.lock()?;
        let request = Request::start(
            err,
            format!(
                "Creating {} at {}",
                err.name(name.as_str()),
                err.host(plugin, &host)
            ),
        );
        request
            .end(plugin.make(credential, name, declaration, inputs))
            .map(|made| Some((made, lock)))
            .map_err(|source| {
                let pasted = credential::declared(plugin, inputs)
                    .is_none()
                    .then(|| plugin.credential())
                    .flatten();
                SetError::Make {
                    hint: make_hint(name, pasted.as_ref(), &source),
                    source,
                }
            })
    }

    /// Asks whether the provider makes the token with a link, prints the link, asks for the code that its page shows, and redeems it; `None` when the plugin has no link or the user declines or gives no code.
    ///
    /// The expiry of the token is the one that the provider reports for it after the redeem, and not the one that the link asked for, because the person can change it on the page.
    /// A token that a code gave names no `ref` when the provider gives no hash in its replies, and then no later `update` or `revoke` can find it.
    fn offer_link(
        &self,
        name: &Name,
        plugin: &dyn Plugin,
        declaration: &Declaration,
        inputs: &Inputs<'_>,
        target: &Target<'_>,
    ) -> Result<Option<(Redeemed, Lock)>, SetError> {
        let Some(link) = plugin.link(name, declaration, inputs) else {
            return Ok(None);
        };
        let host = plugin
            .host(inputs)
            .expect("a plugin with a link has a host");
        let err = &self.say.err;
        let question = format!(
            "Create {} with a link from {}?",
            err.name(name.as_str()),
            err.host(plugin, &host)
        );
        if !say::ask(err, question, true).map_err(SetError::Prompt)? {
            return Ok(None);
        }
        eprintln!("  {} {}", err.dim("Open"), err.link(&link.url));
        eprintln!(
            "  {}",
            err.dim("Authorize the key, then copy the code that the page shows.")
        );
        if let Some(note) = &link.note {
            eprintln!("  {}", err.dim(note));
        }
        let prompt = format!(
            "{} Code from {} {}: ",
            err.bold('?'),
            err.host(plugin, &host),
            err.dim("(Enter for manual steps)")
        );
        let code = credential::hidden(&prompt).map_err(SetError::Prompt)?;
        let Some(code) = code.filter(|code| !code.expose().trim_ascii().is_empty()) else {
            return Ok(None);
        };
        let code = Value::from(code.expose().trim_ascii().to_vec());
        let lock = target.lock()?;
        let request = Request::start(
            err,
            format!(
                "Creating {} at {}",
                err.name(name.as_str()),
                err.host(plugin, &host)
            ),
        );
        let redeemed = request
            .end(plugin.redeem(&code, &link.verifier, inputs))
            .map_err(|source| SetError::Redeem {
                name: name.clone(),
                source,
            })?;
        if let Err(error) = &redeemed.expires {
            eprintln!(
                "{} cannot read the expiry of {} from {host}: {error}; the file has no expiry",
                err.mark(Mark::Warning),
                err.name(name.as_str())
            );
        }
        Ok(Some((redeemed, lock)))
    }

    /// Refuses a value of `name` that is empty, or that [`check_value`] refuses.
    fn inspect(&self, name: &Name, value: &Value) -> Result<(), SetError> {
        if value.expose().is_empty() {
            return Err(SetError::Empty);
        }
        check_value(self.secrets, name, value)
    }

    /// The key of the admin, found once for the run, so that gpg asks at most once.
    fn admin(&mut self) -> Result<&Admin, IdentityError> {
        if self.admin.is_none() {
            self.admin = Some(Admin::find(self.identity)?);
        }
        Ok(self.admin.as_ref().expect("the admin was found above"))
    }
}

/// Writes a value from stdin, or from a hidden prompt on a terminal, for the readers that the machines declare.
///
/// A new file needs no private key.
/// A file that exists needs the key of an admin, so that the new value keeps the facts of the old one.
/// When its readers are not the declared ones, the change needs `yes` or an answer on the terminal.
/// A secret with an issuer shows how to make the token on a terminal, and takes only a value of the shape its plugin knows.
/// On a terminal with `network`, its provider makes the token or checks the value, and the expiry that the provider gives comes after `dates` only.
/// On a terminal, the secrets that its issuer refers to and that have no value come first, each after the secrets that it refers to.
///
/// It gives the files that it saved, also when it fails after some of them.
pub fn set(
    machines: &Machines,
    root: &Path,
    name: &str,
    dates: Dates,
    identity: Option<&Path>,
    choices: Choices,
) -> Result<Vec<String>, Stopped> {
    let mut saved = Vec::new();
    match chain(machines, root, name, dates, identity, choices, &mut saved) {
        Ok(()) => Ok(saved),
        Err(error) => Err(Stopped {
            error: Box::new(error),
            saved,
        }),
    }
}

/// [`set`], which adds each file that it saves to `saved`.
fn chain(
    machines: &Machines,
    root: &Path,
    name: &str,
    dates: Dates,
    identity: Option<&Path>,
    choices: Choices,
    saved: &mut Vec<String>,
) -> Result<(), SetError> {
    let name = name.parse::<Name>()?;
    let secrets = machines.secrets()?;
    if !secrets.contains_key(&name) {
        return Err(SetError::NotDeclared(name));
    }
    let terminal = say::terminal();
    let mut missing = Vec::new();
    for dependency in input::dependencies(&secrets, &name) {
        let path = secrets[dependency].path(dependency, root)?;
        let exists = path
            .try_exists()
            .map_err(|source| SetError::Read { path, source })?;
        if !exists {
            missing.push(dependency);
        }
    }
    if let Some(dependency) = missing.first()
        && !terminal
    {
        return Err(SetError::Missing {
            name,
            dependency: (*dependency).clone(),
        });
    }

    let mut run = Run {
        secrets: &secrets,
        root,
        identity,
        yes: choices.yes,
        terminal,
        network: choices.network,
        say: Say::new(&secrets),
        admin: None,
        known: BTreeMap::new(),
        written: saved,
    };
    let no_dates = Dates {
        issued: None,
        expires: None,
    };
    for (index, dependency) in missing.iter().enumerate() {
        // The secret that needs `dependency` is the first after it in the chain that refers to it.
        let required_by = missing[index + 1..]
            .iter()
            .copied()
            .chain([&name])
            .find(|needer| refers_to(&secrets, needer, dependency));
        run.write(dependency, no_dates, required_by, true)?;
    }
    run.write(&name, dates, None, !choices.walked)
}

/// The hint of a failed make: a refused credential that the user pasted must be the one that the plugin names, and else the hand path is left.
fn make_hint(name: &Name, credential: Option<&Credential>, source: &RequestError) -> String {
    match (credential, source.cause()) {
        (Some(credential), RequestError::Refused { .. } | RequestError::Status { .. }) => format!(
            "the {} must be {}; run sauce set {name} again",
            credential.label, credential.kind
        ),
        _ => format!("run sauce set {name} again to make it by hand"),
    }
}

/// Whether the issuer declaration of `name` refers to `dependency`.
fn refers_to(secrets: &BTreeMap<Name, Secret<'_>>, name: &Name, dependency: &Name) -> bool {
    secrets[name]
        .definition
        .issuer
        .as_ref()
        .is_some_and(|declaration| {
            input::inputs(secrets, declaration)
                .iter()
                .any(|input| input.secret == dependency)
        })
}

/// Prints the line that names `name` and what its token is: `name  Cloudflare token, 1 zone, DNS Write, 90 days`.
pub fn header(
    say: &Say,
    name: &Name,
    plugin: &dyn Plugin,
    declaration: &Declaration,
    inputs: &Inputs<'_>,
) {
    let description = plugin
        .describe(name, declaration, inputs)
        .expect("the manifest check described the declaration");
    println!(
        "{}  {}",
        say.out.name(name.as_str()),
        say.out.dim(&description.summary)
    );
}

/// Refuses a value of `name` that does not start with the prefix of its declaration, whose shape a secret that refers to it does not take, or whose shape is not a token of its issuer, with no network.
///
/// `sauce set` and `sauce edit` check a new value with it.
pub fn check_value(
    secrets: &BTreeMap<Name, Secret<'_>>,
    name: &Name,
    value: &Value,
) -> Result<(), SetError> {
    let definition = secrets[name].definition;
    let prefix = definition.prefix();
    if !value.expose().starts_with(prefix.as_bytes()) {
        return Err(SetError::Prefix {
            name: name.clone(),
            prefix: prefix.to_owned(),
        });
    }
    let shape = |problem| SetError::Shape {
        name: name.clone(),
        problem,
    };
    input::inspect(secrets, name, value).map_err(shape)?;
    if let Some(declaration) = &definition.issuer {
        let plugin =
            issuer::find(&declaration.r#type).expect("the manifest check found the plugin");
        plugin.inspect(value).map_err(shape)?;
    }
    Ok(())
}

/// Checks the value of `dependency`, which `name` reads in `role`, before the plugin of `name` sees it, by its shape with no network.
fn check_input(name: &Name, dependency: &Name, role: Role, value: &Value) -> Result<(), SetError> {
    role.inspect(value).map_err(|problem| SetError::Input {
        name: name.clone(),
        dependency: dependency.clone(),
        role,
        problem,
    })
}

/// Puts `text` in place of the file of `target` under `lock`, or under a new lock, which writes nothing when the file no longer holds the text that was read.
fn save(target: &Target<'_>, lock: Option<Lock>, text: String) -> Result<(), SetError> {
    let lock = match lock {
        Some(lock) => lock,
        None => publish::lock(target.root)?,
    };
    let update = Update {
        path: target.path,
        read: target.read,
        text,
        public: None,
    };
    lock.publish(&[update])?;
    Ok(())
}

/// `source`, which names the token that the provider made for `name`, because no file records that token.
///
/// A token that has a ref is named by it, and one that has none is named by the label that it was made with, which is `name`, and by the page where it is deleted.
fn unrecorded(name: &Name, made: Option<&Orphan>, source: SetError) -> SetError {
    match made {
        Some(Orphan {
            host,
            reference: Some(reference),
            ..
        }) => SetError::Unrecorded {
            name: name.clone(),
            host: host.clone(),
            reference: reference.clone(),
            source: Box::new(source),
        },
        Some(Orphan {
            host,
            reference: None,
            page,
        }) => SetError::UnrecordedWithoutRef {
            name: name.clone(),
            host: host.clone(),
            page: page.unwrap_or("the website of the provider"),
            source: Box::new(source),
        },
        None => source,
    }
}

/// The `ref` of `record` when the inputs `now` are the ones that it kept, because a ref names a token at the address of its record.
fn kept_reference<'a>(record: &'a Issuer, now: &[InputVersion]) -> Option<&'a str> {
    let mut now = now.to_vec();
    now.sort_by(|a, b| a.key().cmp(b.key()));
    (record.inputs() == now.as_slice())
        .then(|| record.reference())
        .flatten()
}

/// The issuer fact of a value set for `declaration`, with `reference` as its `ref` and the versions of its inputs.
fn record(
    name: &Name,
    declaration: &Declaration,
    reference: Option<&str>,
    versions: Vec<InputVersion>,
) -> Result<Issuer, SetError> {
    declaration
        .record(reference)
        .map(|issuer| issuer.with_inputs(versions))
        .map_err(|source| SetError::Reference {
            name: name.clone(),
            reference: reference.unwrap_or_default().to_owned(),
            source,
        })
}

/// The expiry of a new value: the date of `--expires` or of the provider, else the `stored` expiry of the same token, because the provider did not renew it, else the date that the value holds, else the lifetime from the declaration.
///
/// A token that the provider `made` in this run has the date that the provider reports or none, never the lifetime from the declaration, because the provider decides the date, and a person can change it on the page of a link.
fn expiry(
    given: Option<Date>,
    same_token: bool,
    made: bool,
    stored: Option<Date>,
    held: impl FnOnce() -> Option<Date>,
    lifetime: impl FnOnce() -> Option<Date>,
) -> Option<Date> {
    if given.is_some() {
        return given;
    }
    if same_token {
        return stored;
    }
    if made {
        return None;
    }
    held().or_else(lifetime)
}

/// Reads a value from stdin.
fn read_stdin(bound: usize) -> io::Result<Value> {
    // One byte more than the bound is enough for `format::write` to refuse the value.
    let mut bytes = Vec::with_capacity(bound + 1);
    io::stdin()
        .take(u64::try_from(bound + 1).expect("a bound fits in u64"))
        .read_to_end(&mut bytes)?;
    Ok(Value::from(bytes))
}

#[cfg(test)]
mod tests {
    use sauce::format::{Date, Name};

    use super::{Orphan, SetError, expiry, unrecorded};

    fn date(text: &str) -> Date {
        text.parse().unwrap()
    }

    #[test]
    fn the_same_token_keeps_its_expiry_unless_one_is_given() {
        let held = || Some(date("2035-11-22"));
        let lifetime = || Some(date("2027-02-22"));
        let stored = Some(date("2026-12-01"));

        assert_eq!(expiry(None, true, false, stored, held, lifetime), stored);
        assert_eq!(expiry(None, true, false, None, held, lifetime), None);
        let given = Some(date("2030-01-02"));
        assert_eq!(expiry(given, true, false, stored, held, lifetime), given);
        assert_eq!(expiry(None, false, false, stored, held, lifetime), held());
        assert_eq!(
            expiry(None, false, false, stored, || None, lifetime),
            lifetime()
        );
    }

    #[test]
    fn a_token_that_the_provider_made_keeps_the_date_that_it_gave_and_no_other() {
        let held = || Some(date("2035-11-22"));
        let lifetime = || Some(date("2027-02-22"));
        let reported = Some(date("2027-01-15"));

        assert_eq!(
            expiry(reported, false, true, None, held, lifetime),
            reported
        );
        assert_eq!(expiry(None, false, true, None, held, lifetime), None);
    }

    #[test]
    fn a_made_token_with_no_ref_is_named_by_its_label_and_the_page_that_deletes_it() {
        let name: Name = "openrouter/acme".parse().unwrap();
        let orphan = Orphan {
            host: String::from("openrouter.ai"),
            reference: None,
            page: Some("https://openrouter.ai/settings/keys"),
        };

        let error = unrecorded(&name, Some(&orphan), SetError::Empty);

        assert!(
            matches!(
                &error,
                SetError::UnrecordedWithoutRef { name: named, host, page: "https://openrouter.ai/settings/keys", source }
                    if *named == name
                        && host == "openrouter.ai"
                        && matches!(**source, SetError::Empty)
            ),
            "{error:?}"
        );
    }

    #[test]
    fn a_made_token_with_a_ref_is_named_by_its_ref() {
        let name: Name = "cloudflare/acme".parse().unwrap();
        let orphan = Orphan {
            host: String::from("api.cloudflare.com"),
            reference: Some(String::from("023e105f4ecef8ad9ca31a8372d0c353")),
            page: None,
        };

        let error = unrecorded(&name, Some(&orphan), SetError::Empty);

        assert!(
            matches!(
                &error,
                SetError::Unrecorded { name: named, host, reference, source }
                    if *named == name
                        && host == "api.cloudflare.com"
                        && reference == "023e105f4ecef8ad9ca31a8372d0c353"
                        && matches!(**source, SetError::Empty)
            ),
            "{error:?}"
        );
        assert!(matches!(
            unrecorded(&name, None, SetError::Empty),
            SetError::Empty
        ));
    }
}
