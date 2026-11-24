use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};

use sauce::format::{self, Date, Facts, Name, Reader};

use crate::{
    gpg,
    identity::{Admin, IdentityError, OpenError},
    issuer::{self, Inputs, Role, input},
    make::{Recipe, RecipeError},
    manifest::{FolderError, Machines, RuleError, Secret},
    publish::{self, PublishError, Update, public_path},
    readers::{self, ReaderChange},
    say::{self, Mark, Paint, Say},
    set::{self, Dates, SetError},
    spinner,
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
    /// An error that stops the walk after `sauce generate` wrote files.
    #[error("{source}\nSaved {} before it stopped.", .written.join(" and "))]
    Stopped {
        source: Box<SetError>,
        written: Vec<String>,
    },
}

/// What `sauce generate` does with one secret.
enum Step<'a> {
    Create(PathBuf, Recipe),
    Change(Change<'a>),
    /// The secret has no file, and `sauce set` gives it one.
    Set,
    None,
}

/// A secret whose file has other readers than the machines declare, or a `value` in another step than its bound chooses.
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

/// Creates the file of every secret that `sauce` can make and that has none, and re-encrypts every file whose readers changed.
///
/// On a terminal it then offers `sauce set` for each secret with an issuer that still has no file, in the order of the references.
pub fn generate(
    machines: &Machines,
    root: &Path,
    identity: Option<&Path>,
    dry_run: bool,
) -> Result<(), GenerateError> {
    let secrets = machines.secrets()?;
    let order =
        crate::issuer::order(&secrets, false).expect("the manifest check ordered the secrets");
    let mut creations = Vec::new();
    let mut changes = Vec::new();
    let mut unset = Vec::new();
    let reading = spinner::Step::secrets("Reading", secrets.len());
    // In this order, `sauce set` of each secret in `unset` finds the secrets that it refers to set.
    for name in order {
        let secret = &secrets[name];
        match step(name, secret, root)? {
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

    drop(reading);
    let say = Say::new(&secrets);
    if dry_run {
        let readers = creations
            .iter()
            .map(|creation| (creation.name, creation.secret.readers.as_slice()))
            .chain(changes.iter().map(|change| (change.name, change.readers)));
        for (name, readers) in readers {
            format::validate_readers(readers).map_err(|source| GenerateError::Encrypt {
                name: name.clone(),
                source: Box::new(source),
            })?;
        }
        println!("Dry run. No files will be written.");
        for creation in &creations {
            let public =
                matches!(creation.recipe, Recipe::Ed25519).then(|| public_path(&creation.path));
            print_created(creation.name, public.as_deref(), root, &say.out);
        }
        for change in &changes {
            print_reencrypted(change.name, &say.out);
        }
        summarize(creations.len(), changes.len(), 0, &unset, &say.out);
        return Ok(());
    }

    let readers_change = changes.iter().any(|change| !change.access.is_empty());
    if readers_change
        && !confirm(&changes, creations.len(), secrets.keys(), &say.err)
            .map_err(GenerateError::Prompt)?
    {
        return Err(GenerateError::NotConfirmed);
    }
    let written = creations
        .iter()
        .map(|creation| creation.name)
        .chain(changes.iter().map(|change| change.name))
        .map(|name| secrets[name].definition.file.display().to_string())
        .collect();
    let (created, reencrypted) = apply(&creations, &changes, root, identity, &say.out)?;
    let before = unset.len();
    let unset = if say::terminal() {
        walk(machines, &secrets, root, identity, unset, written, &say)?
    } else {
        unset
    };
    summarize(created, reencrypted, before - unset.len(), &unset, &say.out);
    Ok(())
}

/// Asks for each secret of `unset` with an issuer and still no file whether `sauce set` sets it up now, yes by default, and gives the secrets of `unset` that still have no file.
///
/// `unset` is in the order of the references, so a secret comes after the ones that it needs.
/// A value or a choice that `sauce set` refuses skips that secret, and any other error stops the walk with the files of `written` and of the walk.
fn walk<'a>(
    machines: &Machines,
    secrets: &BTreeMap<Name, Secret<'_>>,
    root: &Path,
    identity: Option<&Path>,
    unset: Vec<&'a Name>,
    mut written: Vec<String>,
    say: &Say,
) -> Result<Vec<&'a Name>, GenerateError> {
    let no_dates = Dates {
        issued: None,
        expires: None,
    };
    let mut walked = false;
    for &name in &unset {
        let Some(declaration) = &secrets[name].definition.issuer else {
            continue;
        };
        if has_file(secrets, name, root)? {
            continue;
        }
        let plugin =
            issuer::find(&declaration.r#type).expect("the manifest check found the plugin");
        walked = true;
        println!();
        set::header(say, name, plugin, declaration, &Inputs::default());
        let err = &say.err;
        // A declared credential makes the token with no other question, so the question names what happens.
        let makes = input::inputs(secrets, declaration)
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
                walked: true,
            },
        ) {
            Ok(()) => {}
            Err(error @ (SetError::Unchanged(_) | SetError::Stopped { .. })) => {
                say::error(&error);
                println!(
                    "{} Skipped {}",
                    say.out.mark(Mark::Skipped),
                    say.out.name(name.as_str())
                );
            }
            Err(error) => {
                for &set in &unset {
                    if has_file(secrets, set, root)? {
                        written.push(secrets[set].definition.file.display().to_string());
                    }
                }
                let source = Box::new(error);
                return Err(if written.is_empty() {
                    GenerateError::Set(source)
                } else {
                    GenerateError::Stopped { source, written }
                });
            }
        }
    }
    // Each walked secret starts with a blank line, and so do the counts after the last one.
    if walked {
        println!();
    }
    let mut still = Vec::new();
    for name in unset {
        if !has_file(secrets, name, root)? {
            still.push(name);
        }
    }
    Ok(still)
}

/// Whether secret `name` has a file, which a `sauce set` of the walk can have written.
fn has_file(
    secrets: &BTreeMap<Name, Secret<'_>>,
    name: &Name,
    root: &Path,
) -> Result<bool, GenerateError> {
    let path = secrets[name].path(name, root)?;
    path.try_exists()
        .map_err(|source| GenerateError::Read { path, source })
}

/// Writes the files of `creations` and `changes`, and gives how many of each it wrote.
fn apply(
    creations: &[Creation<'_>],
    changes: &[Change<'_>],
    root: &Path,
    identity: Option<&Path>,
    out: &Paint,
) -> Result<(usize, usize), GenerateError> {
    let step = spinner::Step::secrets("Encrypting", creations.len() + changes.len());
    let mut updates = Vec::with_capacity(creations.len() + changes.len());
    for creation in creations {
        let made = creation.recipe.make();
        let facts = Facts {
            version: 1,
            set: Date::today(),
            issued: None,
            expires: None,
            generator: creation.secret.definition.digest(),
            issuer: None,
            formerly: Vec::new(),
            revoke: false,
        };
        let text = format::write(
            creation.name,
            &made.value,
            &facts,
            creation.secret.definition.bound(Some(&creation.recipe)),
            &creation.secret.readers,
            gpg::wrap,
        )
        .map_err(|source| GenerateError::Encrypt {
            name: creation.name.clone(),
            source: Box::new(source),
        })?;
        updates.push(Update {
            path: &creation.path,
            read: None,
            text,
            public: made.public.map(|public| public + "\n"),
        });
    }
    if !changes.is_empty() {
        let admin = Admin::find(identity)?;
        for change in changes {
            let (value, mut facts) = admin.open(&change.text, change.name)?;
            if value.expose().len() > change.bound {
                return Err(GenerateError::LongerThanBound {
                    name: change.name.clone(),
                    bound: change.bound,
                });
            }
            facts.revoke |= change.access.loses();
            let text = format::write(
                change.name,
                &value,
                &facts,
                change.bound,
                change.readers,
                gpg::wrap,
            )
            .map_err(|source| GenerateError::Encrypt {
                name: change.name.clone(),
                source: Box::new(source),
            })?;
            updates.push(Update {
                path: &change.path,
                read: Some(&change.text),
                text,
                public: None,
            });
        }
    }

    drop(step);
    publish::publish(root, &updates)?;
    for creation in creations {
        let public =
            matches!(creation.recipe, Recipe::Ed25519).then(|| public_path(&creation.path));
        print_created(creation.name, public.as_deref(), root, out);
    }
    for change in changes {
        print_reencrypted(change.name, out);
    }
    Ok((creations.len(), changes.len()))
}

fn print_created(name: &Name, public: Option<&Path>, root: &Path, out: &Paint) {
    let done = out.mark(Mark::Done);
    let shown = out.name(name.as_str());
    let Some(public) = public else {
        println!("{done} Created {shown}");
        return;
    };
    let logical = Path::new(name.as_str());
    if public.file_stem() == logical.file_name()
        && public
            .parent()
            .zip(logical.parent())
            .is_some_and(|(dir, prefix)| dir.ends_with(prefix))
    {
        println!(
            "{done} Created {shown}, {}",
            out.name(&format!("{name}.pub"))
        );
    } else {
        let path = public.strip_prefix(root).unwrap_or(public);
        println!("{done} Created {shown}, {}", path.display());
    }
}

fn print_reencrypted(name: &Name, out: &Paint) {
    println!(
        "{} Re-encrypted {}",
        out.mark(Mark::Done),
        out.name(name.as_str())
    );
}

/// Prints what changed in one line, with no zero count, then the secrets that still have no value and the commands that set them.
fn summarize(created: usize, reencrypted: usize, set: usize, unset: &[&Name], out: &Paint) {
    let counts: Vec<String> = [
        (created, "created"),
        (reencrypted, "re-encrypted"),
        (set, "saved"),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, word)| format!("{count} {word}"))
    .collect();
    if !counts.is_empty() {
        println!("{} {}", out.mark(Mark::Done), counts.join(", "));
    } else if unset.is_empty() {
        println!("{}", out.dim("No files changed."));
    }
    if unset.is_empty() {
        return;
    }
    let (count, it) = match unset.len() {
        1 => (String::from("1 secret has"), "it"),
        count => (format!("{count} secrets have"), "them"),
    };
    println!(
        "{} {count} no value. Set {it} with:",
        out.mark(Mark::Warning)
    );
    for name in unset {
        println!("    sauce set {}", out.name(name.as_str()));
    }
}

/// Asks on the terminal whether to apply the reader changes of `changes` and create `pending` files, with the folder colors of the `declared` secrets.
fn confirm<'a>(
    changes: &'a [Change<'_>],
    pending: usize,
    declared: impl IntoIterator<Item = &'a Name>,
    err: &Paint,
) -> io::Result<bool> {
    readers::print(
        changes.iter().map(|change| (change.name, &change.access)),
        declared,
    )?;
    let question = match pending {
        0 => "Encrypt these secrets again with the key of an admin?".to_owned(),
        1 => "Apply reader changes and create 1 missing file?".to_owned(),
        count => format!("Apply reader changes and create {count} missing files?"),
    };
    say::ask(err, question, false)
}

fn step<'a>(
    name: &'a Name,
    secret: &'a Secret<'_>,
    root: &Path,
) -> Result<Step<'a>, GenerateError> {
    let recipe = Recipe::new(secret.definition).map_err(|source| GenerateError::Recipe {
        name: name.clone(),
        source,
    })?;
    let path = secret.path(name, root)?;
    let text = match format::load(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(recipe.map_or(Step::Set, |recipe| Step::Create(path, recipe)));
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
        return Ok(Step::None);
    }
    Ok(Step::Change(Change {
        name,
        path,
        text,
        readers: &secret.readers,
        access,
        bound,
    }))
}
