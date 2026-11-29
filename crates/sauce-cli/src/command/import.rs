use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    fs::{self, File},
    io::{self, Read as _, Write as _},
    marker::PhantomData,
    mem,
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
};

use sauce::{
    certificate::{self, Certificate},
    derive,
    format::{self, Date, Facts, Name, Value},
    identity::gpg,
    issuer,
    manifest::{
        Definition, Machines, RuleError, Secret,
        recipe::{LARGEST, Recipe},
    },
    progress, publish,
};
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use zeroize::Zeroizing;

use crate::command::set;

const LARGEST_MAPPING: usize = 1024 * 1024;

/// Reserved before the read, so the buffer never moves and leaves a copy of a value behind.
const LARGEST_SOPS_OUTPUT: usize = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error(transparent)]
    Rule(#[from] RuleError),
    #[error("cannot read the mapping file {}: {source}", path.display())]
    ReadMapping {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("the mapping file {} is larger than {LARGEST_MAPPING} bytes", .0.display())]
    MappingTooLarge(PathBuf),
    // The serde_json error can quote a value.
    #[error(
        "the mapping file {} is not one JSON object from each sops key to the name of a secret, at line {line}, column {column}",
        path.display()
    )]
    Mapping {
        path: PathBuf,
        line: usize,
        column: usize,
    },
    #[error("cannot run sops: {0}")]
    Sops(#[source] io::Error),
    // The stderr of sops can quote a value.
    #[error(
        "sops decrypt failed with {0}, and sauce does not show its message, which can quote a value"
    )]
    SopsFailed(ExitStatus),
    #[error("the output of sops decrypt is larger than {LARGEST_SOPS_OUTPUT} bytes")]
    SopsTooLarge,
    #[error("the output of sops decrypt is not a JSON object")]
    SopsFormat,
    #[error("{0} of the mapped keys cannot be imported, so sauce wrote nothing")]
    Refused(usize),
    #[error("cannot write {}: {source}", path.display())]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "cannot put {} in place: {source}, and only the secrets that sauce listed as imported got a .sauce.yaml file",
        path.display()
    )]
    Link {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "cannot write to stdout: {0}, and only the secrets that sauce listed as imported on stderr got a .sauce.yaml file"
    )]
    Stdout(#[source] io::Error),
}

/// A map would drop a duplicate key, which the import must refuse.
struct Pairs<V>(Vec<(String, V)>);

enum Step<'a> {
    Import {
        key: &'a str,
        name: &'a Name,
        path: PathBuf,
        text: String,
    },
    Preview {
        key: &'a str,
        name: &'a Name,
    },
    Skip {
        key: &'a str,
        name: &'a Name,
    },
    Refuse(String),
}

struct Steps<'a>(Vec<Step<'a>>);

impl<'de, V: Deserialize<'de>> Deserialize<'de> for Pairs<V> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(PairsVisitor(PhantomData))
    }
}

struct PairsVisitor<V>(PhantomData<V>);

impl<'de, V: Deserialize<'de>> Visitor<'de> for PairsVisitor<V> {
    type Value = Pairs<V>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Pairs<V>, A::Error> {
        let mut pairs = Vec::new();
        while let Some(pair) = map.next_entry()? {
            pairs.push(pair);
        }
        Ok(Pairs(pairs))
    }
}

impl Steps<'_> {
    fn publish(self, dry_run: bool) -> Result<(), ImportError> {
        let mut staged = if dry_run { Vec::new() } else { self.stage()? }.into_iter();
        let mut lines = Vec::new();
        let mut warnings = Vec::new();
        let mut installed = Vec::new();
        let mut failure = None;
        for step in self.0 {
            let line = match step {
                Step::Skip { key, name } => format!(
                    "skip {key:?}: {name} has a .sauce.yaml file, which sauce keeps, and sauce did not compare the values"
                ),
                Step::Preview { key, name } => format!("import {key:?} as {name}"),
                Step::Import {
                    key, name, path, ..
                } => {
                    let temporary = staged.next().expect("every import has a staged file");
                    // A hard link never replaces a file, where a rename would.
                    let linked = fs::hard_link(&temporary, &path);
                    if let Err(error) = fs::remove_file(&temporary) {
                        warnings.push(format!(
                            "warning: cannot remove the staged file {}: {error}",
                            temporary.display()
                        ));
                    }
                    match linked {
                        Ok(()) => {
                            installed.push((key, name));
                            format!("imported {key:?} as {name}")
                        }
                        Err(error)
                            if error.kind() == io::ErrorKind::AlreadyExists
                                && fs::symlink_metadata(&path).is_ok_and(|metadata| {
                                    metadata.is_file() || metadata.is_symlink()
                                }) =>
                        {
                            format!(
                                "skip {key:?}: {name} got a .sauce.yaml file during the import, which sauce keeps, and sauce did not compare the values"
                            )
                        }
                        Err(source) => {
                            for temporary in staged.by_ref() {
                                let _ = fs::remove_file(temporary);
                            }
                            failure = Some(ImportError::Link { path, source });
                            break;
                        }
                    }
                }
                Step::Refuse(_) => continue,
            };
            lines.push(line);
        }

        for warning in warnings {
            eprintln!("{warning}");
        }
        let mut stdout = io::stdout().lock();
        for line in &lines {
            if let Err(source) = writeln!(stdout, "{line}") {
                for (key, name) in installed {
                    eprintln!("imported {key:?} as {name}");
                }
                if let Some(failure) = failure {
                    eprintln!("error: {failure}");
                }
                return Err(ImportError::Stdout(source));
            }
        }
        if let Some(failure) = failure {
            return Err(failure);
        }
        if dry_run {
            writeln!(stdout, "This was a dry run, and sauce wrote nothing.")
                .map_err(ImportError::Stdout)?;
        }
        Ok(())
    }

    fn stage(&self) -> Result<Vec<PathBuf>, ImportError> {
        let mut staged = Vec::new();
        for step in &self.0 {
            let Step::Import { path, text, .. } = step else {
                continue;
            };
            match publish::stage(path, text.as_bytes()) {
                Ok(temporary) => staged.push(temporary),
                Err(source) => {
                    for temporary in &staged {
                        let _ = fs::remove_file(temporary);
                    }
                    return Err(ImportError::Write {
                        path: path.clone(),
                        source,
                    });
                }
            }
        }
        Ok(staged)
    }
}

impl<'a> Step<'a> {
    fn new(
        key: &'a str,
        name: &'a Name,
        secrets: &BTreeMap<Name, Secret<'_>>,
        root: &Path,
        values: &mut [(String, serde_json::Value)],
        dry_run: bool,
        warnings: &mut Vec<String>,
    ) -> Step<'a> {
        let secret = &secrets[name];
        let mut found = values.iter_mut().filter(|(other, _)| other == key);
        // The value moves out of `values`, so its bytes are not copied.
        let value = match (found.next(), found.next()) {
            (None, _) => return Step::Refuse(format!("{key:?}: the sops file has no such key")),
            (Some(_), Some(_)) => {
                return Step::Refuse(format!("{key:?}: the sops file has this key twice"));
            }
            (Some((_, value)), None) => mem::take(value),
        };
        let serde_json::Value::String(value) = value else {
            return Step::Refuse(format!(
                "{key:?}: the value is not a string at the top level of the sops file"
            ));
        };
        let value = Value::from(value.into_bytes());
        if value.expose().is_empty() {
            return Step::Refuse(format!("{key:?}: the value is empty"));
        }
        let bound = match Recipe::new(secret.definition) {
            Ok(Some(recipe)) if recipe.is_key_pair() => {
                return Step::Refuse(format!(
                    "{key:?}: {name} is a key pair, and sauce generate makes it with its public key"
                ));
            }
            Ok(recipe) => secret.definition.bound(recipe.as_ref()),
            Err(error) => return Step::Refuse(format!("{key:?}: secret {name}: {error}")),
        };
        if value.expose().len() > LARGEST {
            return Step::Refuse(format!(
                "{key:?}: the value of {name} is longer than the {LARGEST} bytes that a file holds"
            ));
        }
        let path = match secret.path(name, root) {
            Ok(path) => path,
            Err(error) => return Step::Refuse(format!("{key:?}: {error}")),
        };
        match fs::symlink_metadata(&path) {
            // A symbolic link counts as a file, even when it points nowhere.
            Ok(metadata) if metadata.is_file() || metadata.is_symlink() => {
                return Step::Skip { key, name };
            }
            Ok(_) => {
                return Step::Refuse(format!("{key:?}: {} is not a file", path.display()));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Step::Refuse(format!("{key:?}: cannot read {}: {error}", path.display()));
            }
        }
        for derived in derive::hashing(secrets, name) {
            let hashes = match secrets[derived].path(derived, root) {
                Ok(path) => fs::symlink_metadata(&path),
                Err(error) => return Step::Refuse(format!("{key:?}: {error}")),
            };
            match hashes {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                _ => {
                    return Step::Refuse(format!(
                        "{key:?}: {derived} hashes {name}; run `sauce set {name}` so that sauce writes {derived} with it"
                    ));
                }
            }
        }
        if let Err(problem) = derive::inspect(secrets, name, &value) {
            return Step::Refuse(format!("{key:?}: the value of {name} {problem}"));
        }
        if let Some(problem) = set::unusual(secrets, name, &value) {
            warnings.push(format!("warning: {key:?}: the value of {name} {problem}"));
        }
        if secret.definition.derive.is_some() {
            warnings.push(format!(
                "warning: {key:?}: {name} is derived, and sauce generate or the next change of a password that it reads writes it again"
            ));
        }
        if dry_run {
            return match format::validate_readers(&secret.readers) {
                Ok(()) => Step::Preview { key, name },
                Err(error) => Step::Refuse(format!("{key:?}: cannot encrypt {name}: {error}")),
            };
        }
        let facts = facts(secret.definition, &value);
        match format::write(name, &value, &facts, bound, &secret.readers, gpg::wrap) {
            Ok(text) => Step::Import {
                key,
                name,
                path,
                text,
            },
            Err(error) => Step::Refuse(format!("{key:?}: cannot encrypt {name}: {error}")),
        }
    }
}

impl Pairs<serde_json::Value> {
    fn decrypt(sops: &Path) -> Result<Self, ImportError> {
        let mut child = Command::new("sops")
            .args(["decrypt", "--output-type", "json"])
            .arg(sops)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(ImportError::Sops)?;
        let mut output = Zeroizing::new(Vec::with_capacity(LARGEST_SOPS_OUTPUT + 1));
        let read = child
            .stdout
            .take()
            .expect("stdout of sops is piped")
            .take(u64::try_from(LARGEST_SOPS_OUTPUT + 1).expect("the limit fits in u64"))
            .read_to_end(&mut output);
        if output.len() > LARGEST_SOPS_OUTPUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ImportError::SopsTooLarge);
        }
        let status = child.wait().map_err(ImportError::Sops)?;
        if !status.success() {
            return Err(ImportError::SopsFailed(status));
        }
        read.map_err(ImportError::Sops)?;
        // The serde_json error can quote a value.
        serde_json::from_slice(&output)
            .ok()
            .ok_or(ImportError::SopsFormat)
    }
}

pub fn import(
    machines: &Machines,
    root: &Path,
    sops: &Path,
    mapping: &Path,
    dry_run: bool,
) -> Result<(), ImportError> {
    let mut text = Vec::new();
    File::open(mapping)
        .and_then(|file| {
            file.take(u64::try_from(LARGEST_MAPPING + 1).expect("the limit fits in u64"))
                .read_to_end(&mut text)
        })
        .map_err(|source| ImportError::ReadMapping {
            path: mapping.to_owned(),
            source,
        })?;
    if text.len() > LARGEST_MAPPING {
        return Err(ImportError::MappingTooLarge(mapping.to_owned()));
    }
    let Pairs(pairs) =
        serde_json::from_slice::<Pairs<String>>(&text).map_err(|error| ImportError::Mapping {
            path: mapping.to_owned(),
            line: error.line(),
            column: error.column(),
        })?;
    let secrets = machines.secrets()?;
    // sops can ask for a PIN or a passphrase on the terminal, so no step shows while it runs.
    let Pairs(mut values) = Pairs::decrypt(sops)?;

    let verb = if dry_run { "Checking" } else { "Encrypting" };
    let working = progress::Step::secrets(verb, pairs.len());
    let mut steps = Vec::with_capacity(pairs.len());
    let mut keys = HashSet::with_capacity(pairs.len());
    let mut names = HashSet::with_capacity(pairs.len());
    let mut warnings = Vec::new();
    for (key, target) in &pairs {
        let step = if keys.insert(key) {
            match target
                .parse::<Name>()
                .ok()
                .and_then(|name| secrets.get_key_value(&name))
            {
                // The target can be a credential pasted into the wrong field.
                None => Step::Refuse(format!("{key:?}: no machine declares the target")),
                Some((name, _)) if !names.insert(name) => {
                    Step::Refuse(format!("{key:?}: an earlier sops key also maps to {name}"))
                }
                Some((name, _)) => Step::new(
                    key,
                    name,
                    &secrets,
                    root,
                    &mut values,
                    dry_run,
                    &mut warnings,
                ),
            }
        } else {
            Step::Refuse(format!("{key:?}: the mapping names this sops key twice"))
        };
        steps.push(step);
    }
    drop(working);
    // serde_json filled the pairs and nobody wipes them, so they leave memory now.
    drop(values);

    for warning in &warnings {
        eprintln!("{warning}");
    }

    let refused: Vec<_> = steps
        .iter()
        .filter_map(|step| match step {
            Step::Refuse(reason) => Some(reason),
            Step::Import { .. } | Step::Preview { .. } | Step::Skip { .. } => None,
        })
        .collect();
    if !refused.is_empty() {
        for reason in &refused {
            eprintln!("refuse {reason}");
        }
        return Err(ImportError::Refused(refused.len()));
    }
    Steps(steps).publish(dry_run)
}

/// The facts of a value from sops, which has no provider record, as a token set by hand.
fn facts(definition: &Definition, value: &Value) -> Facts {
    let certificate = certificate::expires(value.expose()).and_then(Certificate::date);
    let (expires, issuer) = match &definition.issuer {
        Some(declaration) => {
            let plugin =
                issuer::find(&declaration.r#type).expect("the manifest check found the plugin");
            (
                plugin
                    .expires(value)
                    .or(certificate)
                    .or_else(|| Date::today().after(declaration.days?.get())),
                Some(
                    declaration
                        .record(None)
                        .expect("a record with no ref has no ref to refuse"),
                ),
            )
        }
        None => (certificate, None),
    };
    Facts {
        version: 1,
        set: Date::today(),
        issued: None,
        expires,
        generator: None,
        issuer,
        formerly: Vec::new(),
        revoke: false,
    }
}
