use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};

use sauce::{
    format::{self, Date, Facts, Name, Reader},
    identity::{Admin, IdentityError, OpenError, gpg},
    issuer::{self, Inputs, Role},
    manifest::{
        FolderError, Machines, RuleError, Secret,
        recipe::{Recipe, RecipeError},
    },
    progress,
    publish::{self, PublishError, Update, public_path},
};

use crate::{
    command::set::{self, Dates, SetError},
    terminal::{
        readers::{self, ReaderChange},
        say::{self, Mark, Paint, Say},
    },
};

#[derive(Debug, thiserror::Error)]
pub enum GenerateError {
    #[error(transparent)]
    Rule(#[from] RuleError),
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
    #[error("{} is not a .sauce.yaml file: {source}", path.display())]
    Parse {
        path: PathBuf,
        #[source]
        source: format::ParseError,
    },
    #[error("{} holds secret {found}, and the declaration of {name} points to it", path.display())]
    OtherName {
        path: PathBuf,
        name: Name,
        found: Name,
    },
    #[error("cannot encrypt {name}: {source}")]
    Encrypt {
        name: Name,
        #[source]
        source: Box<format::WriteError>,
    },
    #[error(transparent)]
    Publish(#[from] PublishError),
    #[error("cannot ask on the terminal: {0}")]
    Prompt(#[source] io::Error),
    #[error("reader changes not approved\nNothing changed.")]
    NotConfirmed,
    #[error(
        "{name} has a value longer than its bound of {bound} bytes, so sauce generate does not encrypt it again; give it a shorter value with `sauce set {name}`, or raise its maxLength"
    )]
    LongerThanBound { name: Name, bound: usize },
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Open(#[from] OpenError),
    #[error(transparent)]
    Set(#[from] Box<SetError>),
    #[error("{source}\nSaved {} before it stopped.", .written.join(" and "))]
    Stopped {
        source: Box<SetError>,
        written: Vec<String>,
    },
}

enum Step<'a> {
    Create(PathBuf, Recipe),
    Change(Change<'a>),
    Set,
    None,
}

struct Change<'a> {
    name: &'a Name,
    path: PathBuf,
    text: String,
    readers: &'a [Reader],
    access: ReaderChange<'a>,
    bound: usize,
}

struct Creation<'a> {
    name: &'a Name,
    secret: &'a Secret<'a>,
    path: PathBuf,
    recipe: Recipe,
}

struct Plan<'a> {
    secrets: &'a BTreeMap<Name, Secret<'a>>,
    creations: Vec<Creation<'a>>,
    changes: Vec<Change<'a>>,
    unset: Vec<&'a Name>,
}

struct Summary<'a> {
    created: usize,
    reencrypted: usize,
    saved: usize,
    unset: &'a [&'a Name],
}

impl<'a> Step<'a> {
    fn new(name: &'a Name, secret: &'a Secret<'_>, root: &Path) -> Result<Self, GenerateError> {
        let recipe = Recipe::new(secret.definition).map_err(|source| GenerateError::Recipe {
            name: name.clone(),
            source,
        })?;
        let path = secret.path(name, root)?;
        let text = match format::load(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(recipe.map_or(Self::Set, |recipe| Self::Create(path, recipe)));
            }
            Err(source) => return Err(GenerateError::Read { path, source }),
        };
        let (found, readers) = format::look(&text).map_err(|source| GenerateError::Parse {
            path: path.clone(),
            source,
        })?;
        if found != *name {
            return Err(GenerateError::OtherName {
                path,
                name: name.clone(),
                found,
            });
        }
        let access = ReaderChange::new(&readers, &secret.readers);
        let bound = secret.definition.bound(recipe.as_ref());
        let restep = !format::has_step(&text, bound).map_err(|source| GenerateError::Parse {
            path: path.clone(),
            source,
        })?;
        if access.is_empty() && !restep {
            return Ok(Self::None);
        }
        Ok(Self::Change(Change {
            name,
            path,
            text,
            readers: &secret.readers,
            access,
            bound,
        }))
    }
}

impl Creation<'_> {
    fn print(&self, root: &Path, out: &Paint) {
        let done = out.mark(Mark::Done);
        let shown = out.name(self.name.as_str());
        if !matches!(self.recipe, Recipe::Ed25519) {
            println!("{done} Created {shown}");
            return;
        }
        let public = public_path(&self.path);
        let logical = Path::new(self.name.as_str());
        if public.file_stem() == logical.file_name()
            && public
                .parent()
                .zip(logical.parent())
                .is_some_and(|(dir, prefix)| dir.ends_with(prefix))
        {
            println!(
                "{done} Created {shown}, {}",
                out.name(&format!("{}.pub", self.name))
            );
        } else {
            let path = public.strip_prefix(root).unwrap_or(&public);
            println!("{done} Created {shown}, {}", path.display());
        }
    }

    fn update(&self) -> Result<Update<'_>, GenerateError> {
        let made = self.recipe.make();
        let facts = Facts {
            version: 1,
            set: Date::today(),
            issued: None,
            expires: None,
            generator: self.secret.definition.digest(),
            issuer: None,
            formerly: Vec::new(),
            revoke: false,
        };
        let text = format::write(
            self.name,
            &made.value,
            &facts,
            self.secret.definition.bound(Some(&self.recipe)),
            &self.secret.readers,
            gpg::wrap,
        )
        .map_err(|source| GenerateError::Encrypt {
            name: self.name.clone(),
            source: Box::new(source),
        })?;
        Ok(Update {
            path: &self.path,
            read: None,
            text,
            public: made.public.map(|public| public + "\n"),
        })
    }
}

impl Change<'_> {
    fn update(&self, admin: &Admin) -> Result<Update<'_>, GenerateError> {
        let (value, mut facts) = admin.open(&self.text, self.name)?;
        if value.expose().len() > self.bound {
            return Err(GenerateError::LongerThanBound {
                name: self.name.clone(),
                bound: self.bound,
            });
        }
        facts.revoke |= self.access.loses();
        let text = format::write(
            self.name,
            &value,
            &facts,
            self.bound,
            self.readers,
            gpg::wrap,
        )
        .map_err(|source| GenerateError::Encrypt {
            name: self.name.clone(),
            source: Box::new(source),
        })?;
        Ok(Update {
            path: &self.path,
            read: Some(&self.text),
            text,
            public: None,
        })
    }
}

impl<'a> Plan<'a> {
    fn new(secrets: &'a BTreeMap<Name, Secret<'a>>, root: &Path) -> Result<Self, GenerateError> {
        let order = issuer::order(secrets);
        let mut creations = Vec::new();
        let mut changes = Vec::new();
        let mut unset = Vec::new();
        let _reading = progress::Step::secrets("Reading", secrets.len());
        for name in order {
            let secret = &secrets[name];
            match Step::new(name, secret, root)? {
                Step::Create(path, recipe) => creations.push(Creation {
                    name,
                    secret,
                    path,
                    recipe,
                }),
                Step::Change(change) => changes.push(change),
                Step::Set => unset.push(name),
                Step::None => {}
            }
        }
        Ok(Self {
            secrets,
            creations,
            changes,
            unset,
        })
    }

    fn print(&self, root: &Path, out: &Paint) {
        for creation in &self.creations {
            creation.print(root, out);
        }
        for change in &self.changes {
            println!(
                "{} Re-encrypted {}",
                out.mark(Mark::Done),
                out.name(change.name.as_str())
            );
        }
    }

    fn apply(
        &self,
        root: &Path,
        identity: Option<&Path>,
        out: &Paint,
    ) -> Result<(), GenerateError> {
        let step = progress::Step::secrets("Encrypting", self.creations.len() + self.changes.len());
        let mut updates = Vec::with_capacity(self.creations.len() + self.changes.len());
        for creation in &self.creations {
            updates.push(creation.update()?);
        }
        if !self.changes.is_empty() {
            let admin = Admin::find(identity)?;
            for change in &self.changes {
                updates.push(change.update(&admin)?);
            }
        }
        drop(step);
        publish::publish(root, &updates)?;
        self.print(root, out);
        Ok(())
    }

    fn has_file(&self, name: &Name, root: &Path) -> Result<bool, GenerateError> {
        let path = self.secrets[name].path(name, root)?;
        path.try_exists()
            .map_err(|source| GenerateError::Read { path, source })
    }

    fn walk(
        &self,
        machines: &Machines,
        root: &Path,
        identity: Option<&Path>,
        mut written: Vec<String>,
        say: &Say,
    ) -> Result<Vec<&'a Name>, GenerateError> {
        let no_dates = Dates {
            issued: None,
            expires: None,
        };
        let mut walked = false;
        for &name in &self.unset {
            let Some(declaration) = &self.secrets[name].definition.issuer else {
                continue;
            };
            if self.has_file(name, root)? {
                continue;
            }
            let plugin =
                issuer::find(&declaration.r#type).expect("the manifest check found the plugin");
            walked = true;
            println!();
            say.out
                .header(name, plugin, declaration, &Inputs::default());
            let err = &say.err;
            let makes = self.secrets[name]
                .inputs
                .iter()
                .any(|input| input.key.role == Role::Credential);
            let question = match plugin.host(&Inputs::default()).filter(|_| makes) {
                Some(host) => format!(
                    "Create {} at {}?",
                    err.name(name.as_str()),
                    err.host(plugin, host)
                ),
                None => format!("Set up {}?", err.name(name.as_str())),
            };
            if !say::ask(err, question, true).map_err(GenerateError::Prompt)? {
                println!(
                    "{} Skipped {}",
                    say.out.mark(Mark::Skipped),
                    say.out.name(name.as_str())
                );
                continue;
            }
            match set::set(
                machines,
                root,
                name.as_str(),
                no_dates,
                identity,
                set::Choices {
                    yes: false,
                    network: true,
                    header_shown: true,
                },
            ) {
                Ok(saved) => written.extend(saved),
                Err(stopped) if stopped.error.refused() => {
                    say::error(&stopped);
                    println!(
                        "{} Skipped {}",
                        say.out.mark(Mark::Skipped),
                        say.out.name(name.as_str())
                    );
                    written.extend(stopped.saved);
                }
                Err(stopped) => {
                    written.extend(stopped.saved);
                    let source = stopped.error;
                    return Err(if written.is_empty() {
                        GenerateError::Set(source)
                    } else {
                        GenerateError::Stopped { source, written }
                    });
                }
            }
        }
        if walked {
            println!();
        }
        let mut still = Vec::new();
        for &name in &self.unset {
            if !self.has_file(name, root)? {
                still.push(name);
            }
        }
        Ok(still)
    }
}

impl Summary<'_> {
    fn print(&self, out: &Paint) {
        let counts: Vec<String> = [
            (self.created, "created"),
            (self.reencrypted, "re-encrypted"),
            (self.saved, "saved"),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, word)| format!("{count} {word}"))
        .collect();
        if !counts.is_empty() {
            println!("{} {}", out.mark(Mark::Done), counts.join(", "));
        } else if self.unset.is_empty() {
            println!("{}", out.dim("No files changed."));
        }
        if self.unset.is_empty() {
            return;
        }
        let (count, it) = match self.unset.len() {
            1 => (String::from("1 secret has"), "it"),
            count => (format!("{count} secrets have"), "them"),
        };
        println!(
            "{} {count} no value. Set {it} with:",
            out.mark(Mark::Warning)
        );
        for name in self.unset {
            println!("    sauce set {}", out.name(name.as_str()));
        }
    }
}

pub fn generate(
    machines: &Machines,
    root: &Path,
    identity: Option<&Path>,
    dry_run: bool,
) -> Result<(), GenerateError> {
    let secrets = machines.secrets()?;
    let plan = Plan::new(&secrets, root)?;
    let say = Say::new(&secrets);
    let created = plan.creations.len();
    let reencrypted = plan.changes.len();
    if dry_run {
        let readers = plan
            .creations
            .iter()
            .map(|creation| (creation.name, creation.secret.readers.as_slice()))
            .chain(
                plan.changes
                    .iter()
                    .map(|change| (change.name, change.readers)),
            );
        for (name, readers) in readers {
            format::validate_readers(readers).map_err(|source| GenerateError::Encrypt {
                name: name.clone(),
                source: Box::new(source),
            })?;
        }
        println!("Dry run. No files will be written.");
        plan.print(root, &say.out);
        Summary {
            created,
            reencrypted,
            saved: 0,
            unset: &plan.unset,
        }
        .print(&say.out);
        return Ok(());
    }

    if plan.changes.iter().any(|change| !change.access.is_empty()) {
        readers::print(
            plan.changes
                .iter()
                .map(|change| (change.name, &change.access)),
            secrets.keys(),
        )
        .map_err(GenerateError::Prompt)?;
        let question = match created {
            0 => "Encrypt these secrets again with the key of an admin?".to_owned(),
            1 => "Apply reader changes and create 1 missing file?".to_owned(),
            count => format!("Apply reader changes and create {count} missing files?"),
        };
        if !say::ask(&say.err, question, false).map_err(GenerateError::Prompt)? {
            return Err(GenerateError::NotConfirmed);
        }
    }
    let written = plan
        .creations
        .iter()
        .map(|creation| creation.name)
        .chain(plan.changes.iter().map(|change| change.name))
        .map(|name| secrets[name].definition.file.display().to_string())
        .collect();
    plan.apply(root, identity, &say.out)?;
    let before = plan.unset.len();
    let unset = if say::terminal() {
        plan.walk(machines, root, identity, written, &say)?
    } else {
        plan.unset
    };
    Summary {
        created,
        reencrypted,
        saved: before - unset.len(),
        unset: &unset,
    }
    .print(&say.out);
    Ok(())
}
