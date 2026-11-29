use std::{
    collections::BTreeMap,
    fmt,
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use sauce::{
    certificate::{self, Certificate},
    derive::{
        self,
        rewrite::{Derived, RewriteError},
    },
    format::{
        self, Date, Facts, InputVersion, IssuerReferenceError, Name, NameError, Reader, Value,
    },
    identity::{Admin, IdentityError, OpenError, gpg},
    issuer::{
        self, Action, Address, Check, Declaration, Inputs, Made, Plugin, Redeemed, RequestError,
        Role,
        input::{self, Input, InputError},
    },
    manifest::{
        FolderError, Machines, RuleError, Secret,
        recipe::{LARGEST, Recipe, RecipeError},
    },
    progress::Step,
    publish::{self, PublishError, Update},
};

use crate::terminal::{
    credential,
    readers::{self, ReaderChange},
    say::{self, Mark, Request, Say},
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
    #[error("the value of {0} is longer than the {LARGEST} bytes that a file holds")]
    TooLong(Name),
    #[error("the value of {name} {problem}")]
    Unhashable { name: Name, problem: &'static str },
    #[error("{host} rejected {name}")]
    Refused { name: Name, host: String },
    #[error(
        "cannot check {name}: {source}\nhint: run sauce set {name} again, and answer n to save it with no check"
    )]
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
    #[error(transparent)]
    Rewrite(#[from] RewriteError),
}

#[derive(Debug)]
pub struct Stopped {
    pub error: Box<SetError>,
    pub saved: Vec<String>,
}

impl SetError {
    pub fn refused(&self) -> bool {
        matches!(
            self,
            Self::Missing { .. }
                | Self::Input { .. }
                | Self::TooLong { .. }
                | Self::Unhashable { .. }
                | Self::Empty
                | Self::Refused { .. }
                | Self::NotConfirmed
        )
    }

    fn unwritten(&self) -> bool {
        self.refused()
            || matches!(
                self,
                Self::Check { .. } | Self::Make { .. } | Self::Redeem { .. }
            )
    }

    fn with_orphan(self, name: &Name, made: Option<&Orphan>) -> Self {
        match made {
            Some(Orphan {
                host,
                reference: Some(reference),
                ..
            }) => Self::Unrecorded {
                name: name.clone(),
                host: host.clone(),
                reference: reference.clone(),
                source: Box::new(self),
            },
            Some(Orphan {
                host,
                reference: None,
                page,
            }) => Self::UnrecordedWithoutRef {
                name: name.clone(),
                host: host.clone(),
                page: page.unwrap_or("the website of the provider"),
                source: Box::new(self),
            },
            None => self,
        }
    }
}

impl From<InputError> for SetError {
    fn from(error: InputError) -> Self {
        match error {
            InputError::Missing { name, dependency } => Self::Missing { name, dependency },
            InputError::Folder(error) => Self::Folder(error),
            InputError::Read { path, source } => Self::Read { path, source },
            InputError::Open(error) => Self::Open(error),
            InputError::Role {
                name,
                dependency,
                role,
                problem,
            } => Self::Input {
                name,
                dependency,
                role,
                problem,
            },
        }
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

#[derive(Clone, Copy)]
pub struct Choices {
    pub yes: bool,
    /// `sauce generate` asked `Create <name> at <host>?` already.
    pub create: bool,
    pub header_shown: bool,
}

#[derive(Clone, Copy)]
pub struct Dates {
    pub issued: Option<Date>,
    pub expires: Option<Date>,
}

struct Orphan {
    host: String,
    reference: Option<String>,
    page: Option<&'static str>,
}

struct Token {
    value: Value,
    issued: Option<Date>,
    expires: Option<Date>,
    reference: Option<String>,
    found: Option<String>,
}

struct Target<'a> {
    path: &'a Path,
    absent: bool,
}

impl Token {
    fn plain(value: Value) -> Self {
        Self {
            value,
            issued: None,
            expires: None,
            reference: None,
            found: None,
        }
    }

    fn is_made(&self) -> bool {
        self.issued.is_some()
    }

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
    fn from(made: Made) -> Self {
        Self {
            value: made.value,
            issued: Some(Date::today()),
            expires: made.expires,
            reference: Some(made.reference),
            found: None,
        }
    }
}

impl From<Redeemed> for Token {
    /// The expiry is the one reported after the redeem, because the person can change it on the page.
    fn from(redeemed: Redeemed) -> Self {
        Self {
            value: redeemed.value,
            issued: Some(Date::today()),
            expires: redeemed.expires.ok().flatten(),
            reference: redeemed.reference,
            found: None,
        }
    }
}

impl<'a> Target<'a> {
    fn new(path: &'a Path, absent: bool) -> Self {
        Self { path, absent }
    }

    fn save(&self, text: String, derived: Vec<Update<'_>>) -> Result<(), SetError> {
        let mut updates = Vec::with_capacity(derived.len() + 1);
        updates.push(Update {
            path: self.path,
            absent: self.absent,
            text,
            public: None,
        });
        updates.extend(derived);
        publish::publish(&updates)?;
        Ok(())
    }
}

struct Run<'a> {
    secrets: &'a BTreeMap<Name, Secret<'a>>,
    root: &'a Path,
    identity: Option<&'a Path>,
    yes: bool,
    terminal: bool,
    create: bool,
    say: Say,
    admin: Option<Admin>,
    known: BTreeMap<Name, (Value, u32)>,
    written: &'a mut Vec<String>,
}

impl<'a> Run<'a> {
    fn write(
        &mut self,
        name: &Name,
        dates: Dates,
        required_by: Option<&Name>,
        header: bool,
    ) -> Result<(), SetError> {
        let derived = self.derived(name)?;
        let secrets = self.secrets;
        let secret = &secrets[name];
        let issuer = secret.definition.issuer.as_ref().map(|declaration| {
            let plugin =
                issuer::find(&declaration.r#type).expect("the manifest check found the plugin");
            (plugin, declaration)
        });
        let bound = match Recipe::new(secret.definition) {
            Ok(Some(pair)) if pair.is_key_pair() => return Err(SetError::KeyPair(name.clone())),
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

        let references = secret.inputs.as_slice();
        self.open_all(name, references)?;
        let versions = self.versions(references);
        if header {
            self.header(name, issuer, references);
        }
        let inputs = self.inputs(references);
        let target = Target::new(&path, read.is_none());
        let token = self.token(name, issuer, &inputs, required_by)?;
        let made = token.made(issuer.map(|(plugin, _)| plugin), &inputs);
        let value = token.value;
        let found = token.found;
        let unrecorded = |source: SetError| source.with_orphan(name, made.as_ref());

        // A former reader knows the old value, so only a new value clears `revoke`.
        let lost = reader_change.is_some_and(|change| change.loses());
        let same = old
            .as_ref()
            .is_some_and(|((old_value, _), _)| old_value.expose() == value.expose());
        let revoke = same && old.as_ref().is_some_and(|((_, old), _)| old.revoke || lost);
        // A ref names a token at the address of its record, so the same token keeps it only while its inputs are the recorded ones.
        let reference = token.reference.as_deref().or_else(|| {
            let ((_, old), _) = old.as_ref().filter(|_| same)?;
            let recorded = old.issuer.as_ref()?;
            let mut now = versions.clone();
            now.sort_by(|a, b| a.key().cmp(b.key()));
            (recorded.inputs() == now.as_slice())
                .then(|| recorded.reference())
                .flatten()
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
                            certificate::expires(value.expose()).and_then(Certificate::date)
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
        let (sealed, shown) = self.seal(&derived, name, &value).map_err(unrecorded)?;
        target.save(text, sealed).map_err(unrecorded)?;
        drop(step);
        self.saved(name, &facts, found);
        self.wrote(name, &shown);
        self.known.insert(name.clone(), (value, facts.version));
        Ok(())
    }

    /// Opens the derived secrets that hash `name` before its value is asked for.
    fn derived(&mut self, name: &Name) -> Result<Vec<Derived<'a>>, SetError> {
        let (secrets, root) = (self.secrets, self.root);
        if secrets[name].definition.derive.is_some() {
            let err = &self.say.err;
            eprintln!(
                "{} {} is derived, and sauce generate or the next change of a password that it reads writes it again",
                err.mark(Mark::Warning),
                err.name(name.as_str())
            );
            return Ok(Vec::new());
        }
        if derive::hashing(secrets, name).next().is_none() {
            return Ok(Vec::new());
        }
        Ok(Derived::of(secrets, &[name], root, self.admin()?)?)
    }

    fn seal<'d>(
        &self,
        derived: &'d [Derived<'a>],
        name: &Name,
        value: &Value,
    ) -> Result<(Vec<Update<'d>>, Vec<&'d Derived<'a>>), SetError> {
        let mut sealed = Vec::with_capacity(derived.len());
        let mut shown = Vec::with_capacity(derived.len());
        let Some(admin) = &self.admin else {
            return Ok((sealed, shown));
        };
        for derived in derived {
            if let Some(update) = derived.seal(self.secrets, self.root, &[(name, value)], admin)? {
                sealed.push(update);
                shown.push(derived);
            }
        }
        Ok((sealed, shown))
    }

    fn wrote(&mut self, name: &Name, derived: &[&Derived<'_>]) {
        let file = |name: &Name| self.secrets[name].definition.file.display().to_string();
        self.written.push(file(name));
        for derived in derived {
            self.say.out.derived(derived);
            self.written.push(file(derived.name()));
        }
    }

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

    fn header(
        &self,
        name: &Name,
        issuer: Option<(&dyn Plugin, &Declaration)>,
        references: &[Input],
    ) {
        let Some((plugin, declaration)) = issuer.filter(|_| self.terminal) else {
            return;
        };
        self.say
            .out
            .header(name, plugin, declaration, &self.inputs(references));
    }

    fn inputs(&self, references: &[Input]) -> Inputs<'_> {
        references
            .iter()
            .map(|reference| (reference.key.key, &self.known[&reference.secret].0))
            .collect()
    }

    fn approve(&self, name: &Name, change: &ReaderChange) -> Result<(), SetError> {
        let secret = &self.secrets[name];
        // The declared readers are checked before the terminal shows them.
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

    fn open_all(&mut self, name: &Name, references: &[Input]) -> Result<(), SetError> {
        let (secrets, root) = (self.secrets, self.root);
        for reference in references {
            let dependency = &reference.secret;
            if !self.known.contains_key(dependency) {
                let text = input::load(secrets, root, name, dependency)?;
                let opened = input::unlock(self.admin()?, &text, dependency)?;
                self.known.insert(dependency.clone(), opened);
            }
            input::check(
                name,
                dependency,
                reference.key.role,
                &self.known[dependency].0,
            )?;
        }
        Ok(())
    }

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

    fn versions(&self, references: &[Input]) -> Vec<InputVersion> {
        references
            .iter()
            .filter_map(|reference| {
                reference
                    .key
                    .recorded(&reference.secret, self.known[&reference.secret].1)
            })
            .collect()
    }

    fn token(
        &self,
        name: &Name,
        issuer: Option<(&dyn Plugin, &Declaration)>,
        inputs: &Inputs<'_>,
        required_by: Option<&Name>,
    ) -> Result<Token, SetError> {
        let Some((plugin, declaration)) = issuer else {
            let (value, usual) = self.value(name, required_by)?;
            let found = if self.terminal && usual {
                self.check_url(name, &value)?
            } else {
                None
            };
            return Ok(Token {
                found,
                ..Token::plain(value)
            });
        };
        if self.terminal
            && let Some(token) = self.offer(name, plugin, declaration, inputs)?
        {
            self.refuse(name, &token.value).map_err(|source| {
                source.with_orphan(name, token.made(Some(plugin), inputs).as_ref())
            })?;
            self.warn(name, &token.value);
            return Ok(token);
        }
        if self.terminal {
            self.steps(name, plugin, declaration, inputs);
        }
        match self.value(name, required_by)? {
            (value, true) => self.check_provider(name, plugin, value, inputs),
            (value, false) => Ok(Token::plain(value)),
        }
    }

    /// Asks again on a terminal when the person does not save an unusual value, and says whether the value was usual, because only such a value goes to a provider.
    fn value(&self, name: &Name, required_by: Option<&Name>) -> Result<(Value, bool), SetError> {
        loop {
            let value = self.read(name, required_by)?;
            self.refuse(name, &value)?;
            if !self.warn(name, &value) {
                return Ok((value, true));
            }
            if !self.terminal
                || say::ask(&self.say.err, "Save it anyway?", false).map_err(SetError::Prompt)?
            {
                return Ok((value, false));
            }
        }
    }

    fn read(&self, name: &Name, required_by: Option<&Name>) -> Result<Value, SetError> {
        if !self.terminal {
            let mut bytes = Vec::with_capacity(LARGEST + 1);
            io::stdin()
                .take(u64::try_from(LARGEST + 1).expect("the largest value fits in u64"))
                .read_to_end(&mut bytes)
                .map_err(SetError::Value)?;
            return Ok(Value::from(bytes));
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

    fn check_url(&self, name: &Name, value: &Value) -> Result<Option<String>, SetError> {
        let err = &self.say.err;
        let mut found = None;
        for plugin in input::url_readers(self.secrets, name) {
            let Some(check) = plugin.check_url() else {
                continue;
            };
            let Ok(address) = Address::try_from(value) else {
                continue;
            };
            if !self.approved(Action::CheckUrl, name, plugin, address.host())? {
                continue;
            }
            let request = Request::start(
                err,
                format!(
                    "Checking {} at {}",
                    err.name(name.as_str()),
                    err.host(plugin, address.host())
                ),
            );
            found = Some(
                request
                    .end(check(&address))
                    .map_err(|source| SetError::Check {
                        name: name.clone(),
                        source,
                    })?,
            );
        }
        Ok(found)
    }

    fn check_provider(
        &self,
        name: &Name,
        plugin: &dyn Plugin,
        value: Value,
        inputs: &Inputs<'_>,
    ) -> Result<Token, SetError> {
        let Some(host) = plugin.host(inputs).filter(|_| self.terminal) else {
            return Ok(Token::plain(value));
        };
        if !self.approved(Action::Check, name, plugin, &host)? {
            return Ok(Token::plain(value));
        }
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

    fn offer(
        &self,
        name: &Name,
        plugin: &dyn Plugin,
        declaration: &Declaration,
        inputs: &Inputs<'_>,
    ) -> Result<Option<Token>, SetError> {
        if plugin.credential().is_some()
            && let Some(made) = self.offer_make(name, plugin, declaration, inputs)?
        {
            return Ok(Some(made.into()));
        }
        Ok(self
            .offer_link(name, plugin, declaration, inputs)?
            .map(Token::from))
    }

    fn offer_make(
        &self,
        name: &Name,
        plugin: &dyn Plugin,
        declaration: &Declaration,
        inputs: &Inputs<'_>,
    ) -> Result<Option<Made>, SetError> {
        let host = plugin
            .host(inputs)
            .expect("a plugin with a credential has a host");
        if !self.approved(Action::Make, name, plugin, &host)? {
            return Ok(None);
        }
        let err = &self.say.err;
        let asked;
        let credential = if let Some(credential) = credential::declared(plugin, inputs) {
            credential
        } else {
            let skip = if plugin.links() {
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
            .map(Some)
            .map_err(|source| {
                let pasted = credential::declared(plugin, inputs)
                    .is_none()
                    .then(|| plugin.credential())
                    .flatten();
                let hint = match (pasted, source.cause()) {
                    (
                        Some(credential),
                        RequestError::Refused { .. } | RequestError::Status { .. },
                    ) => format!(
                        "the {} must be {}; run sauce set {name} again",
                        credential.label, credential.kind
                    ),
                    _ => format!("run sauce set {name} again to make it by hand"),
                };
                SetError::Make { hint, source }
            })
    }

    fn offer_link(
        &self,
        name: &Name,
        plugin: &dyn Plugin,
        declaration: &Declaration,
        inputs: &Inputs<'_>,
    ) -> Result<Option<Redeemed>, SetError> {
        if !plugin.links() {
            return Ok(None);
        }
        let link = plugin.link(name, declaration, inputs);
        let host = plugin
            .host(inputs)
            .expect("a plugin with a link has a host");
        if !self.approved(Action::Redeem, name, plugin, &host)? {
            return Ok(None);
        }
        let err = &self.say.err;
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
        Ok(Some(redeemed))
    }

    /// The refusals that stay: an empty value, a value that no file holds, and a password that its hash cannot hold.
    fn refuse(&self, name: &Name, value: &Value) -> Result<(), SetError> {
        if value.expose().is_empty() {
            return Err(SetError::Empty);
        }
        if value.expose().len() > LARGEST {
            return Err(SetError::TooLong(name.clone()));
        }
        derive::inspect(self.secrets, name, value).map_err(|problem| SetError::Unhashable {
            name: name.clone(),
            problem,
        })
    }

    /// Prints what is unusual about the value, and says whether it printed a warning.
    fn warn(&self, name: &Name, value: &Value) -> bool {
        let Some(problem) = unusual(self.secrets, name, value) else {
            return false;
        };
        let err = &self.say.err;
        eprintln!(
            "{} the value of {} {problem}",
            err.mark(Mark::Warning),
            err.name(name.as_str())
        );
        true
    }

    /// One question covers every request of the action, and Enter answers yes; it shows the warnings of the stored inputs first, so a warned credential or address goes out only after a yes.
    fn approved(
        &self,
        action: Action,
        name: &Name,
        plugin: &dyn Plugin,
        host: &str,
    ) -> Result<bool, SetError> {
        let warned: Vec<(&Name, String)> = self.secrets[name]
            .inputs
            .iter()
            .filter_map(|input| {
                let (value, _) = self.known.get(&input.secret)?;
                Some((&input.secret, unusual(self.secrets, &input.secret, value)?))
            })
            .collect();
        if action == Action::Make && self.create && warned.is_empty() {
            return Ok(true);
        }
        let err = &self.say.err;
        for (dependency, problem) in &warned {
            eprintln!(
                "{} the value of {} {problem}",
                err.mark(Mark::Warning),
                err.name(dependency.as_str())
            );
        }
        let (name, host) = (err.name(name.as_str()), err.host(plugin, host));
        let what = match action {
            Action::Check | Action::CheckUrl => format!("Check {name} at {host}"),
            Action::Make => format!("Create {name} at {host}"),
            Action::Redeem => format!("Create {name} with a link from {host}"),
        };
        let question = format!("{what}? {}", say::sends(plugin.requests(action)));
        say::ask(err, question, true).map_err(SetError::Prompt)
    }

    /// Found once, so that gpg asks at most once.
    fn admin(&mut self) -> Result<&Admin, IdentityError> {
        if self.admin.is_none() {
            self.admin = Some(Admin::find(self.identity)?);
        }
        Ok(self.admin.as_ref().expect("the admin was found above"))
    }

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
            create: false,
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
            let required_by = missing[index + 1..]
                .iter()
                .copied()
                .chain([&name])
                .find(|needer| {
                    secrets[*needer]
                        .inputs
                        .iter()
                        .any(|input| input.secret == **dependency)
                });
            run.write(dependency, no_dates, required_by, true)?;
        }
        run.create = choices.create;
        run.write(&name, dates, None, !choices.header_shown)
    }
}

pub fn set(
    machines: &Machines,
    root: &Path,
    name: &str,
    dates: Dates,
    identity: Option<&Path>,
    choices: Choices,
) -> Result<Vec<String>, Stopped> {
    let mut saved = Vec::new();
    match Run::chain(machines, root, name, dates, identity, choices, &mut saved) {
        Ok(()) => Ok(saved),
        Err(error) => Err(Stopped {
            error: Box::new(error),
            saved,
        }),
    }
}

/// What is unusual about a value, which sauce saves after a warning, in words that never quote the value.
pub fn unusual(secrets: &BTreeMap<Name, Secret<'_>>, name: &Name, value: &Value) -> Option<String> {
    let definition = secrets[name].definition;
    let recipe = Recipe::new(definition).ok().flatten();
    if let Some(bound) = definition.declared_bound(recipe.as_ref())
        && value.expose().len() > bound
    {
        let shows = if format::grows_step(bound, value.expose().len()) {
            ", so its file shows a larger size than declared"
        } else {
            ""
        };
        return Some(format!(
            "is longer than its bound of {bound} bytes{shows}; raise maxLength in its declaration to declare it"
        ));
    }
    if let Some(recipe) = recipe
        && let Err(problem) = recipe.inspect(value.expose())
    {
        return Some(problem);
    }
    if let Err(problem) = input::inspect(secrets, name, value) {
        return Some(problem.to_owned());
    }
    let declaration = definition.issuer.as_ref()?;
    let plugin = issuer::find(&declaration.r#type).expect("the manifest check found the plugin");
    plugin.inspect(value).err().map(str::to_owned)
}

fn record(
    name: &Name,
    declaration: &Declaration,
    reference: Option<&str>,
    versions: Vec<InputVersion>,
) -> Result<format::Issuer, SetError> {
    declaration
        .record(reference)
        .map(|issuer| issuer.with_inputs(versions))
        .map_err(|source| SetError::Reference {
            name: name.clone(),
            reference: reference.unwrap_or_default().to_owned(),
            source,
        })
}

/// The provider decides the date of a token it made, never the declared lifetime.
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

#[cfg(test)]
mod tests {
    use sauce::format::{Date, Name};

    use super::{Orphan, SetError, expiry};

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

        let error = SetError::Empty.with_orphan(&name, Some(&orphan));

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

        let error = SetError::Empty.with_orphan(&name, Some(&orphan));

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
            SetError::Empty.with_orphan(&name, None),
            SetError::Empty
        ));
    }
}
