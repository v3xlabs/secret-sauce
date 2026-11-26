pub mod cache;
pub mod files;
pub mod recipe;

use std::{
    collections::{BTreeMap, btree_map::Entry},
    fmt, fs, io,
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Output},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::derive::{self, Derive, DeriveError};
use crate::format::{self, Key, Name, Reader};
use crate::issuer::{self, Declaration, Input, IssuerError};
use crate::progress::Step;
use recipe::{LARGEST, Recipe};

const MANIFESTS: &str = r"machines:
builtins.mapAttrs (_: machine: machine.config.sauce.manifest) (
  builtins.removeAttrs machines (
    builtins.filter (name: !(machines.${name}.options ? sauce)) (builtins.attrNames machines)
  )
)";

const MACHINE_MANIFEST: &str =
    "machine: if machine.options ? sauce then machine.config.sauce.manifest else null";

/// Each worker starts a Nix evaluator, so cap concurrent evaluator memory use.
const RETRY_WORKERS: usize = 4;

/// The bound of a secret that declares none, whose step is the smallest one, so every short value has the same size.
const SET_BOUND: usize = 252;

#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error("nix eval failed with {status}\n{stderr}")]
    Eval { status: ExitStatus, stderr: String },
    #[error("{0}")]
    FailedMachines(MachineFailures),
    #[error("cannot read {}: {source}", path.display())]
    File {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("the manifest is not valid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cannot run nix: {0}")]
    Nix(#[source] io::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("{machine} declares secret {name:?}, and {source}")]
    Name {
        name: String,
        machine: String,
        #[source]
        source: crate::format::NameError,
    },
    #[error("secret {name} has the file {}, which must end in .sauce.yaml", file.display())]
    FileSuffix { name: Name, file: PathBuf },
    #[error(
        "secret {name} has maxLength {max_length}, and a file holds a value of 1 to {LARGEST} bytes"
    )]
    MaxLength { name: Name, max_length: usize },
    #[error("secret {name} has a different {field} on {} and on {}", machines[0], machines[1])]
    Redefined {
        name: Name,
        machines: [String; 2],
        field: &'static str,
    },
    #[error(
        "secret {name} has the file {file:?}, which is not a relative path of plain names, so it can point outside the source root"
    )]
    FileOutside { name: Name, file: PathBuf },
    #[error(
        "the file {} of secret {} is a folder on the way to the file of secret {}",
        file.display(),
        names[0],
        names[1]
    )]
    FileIsFolder { names: [Name; 2], file: PathBuf },
    #[error("secrets {} and {} have the same file {}", names[0], names[1], file.display())]
    SameFile { names: [Name; 2], file: PathBuf },
    #[error("{machine} reads secret {name}, and no machine defines it")]
    Undefined { name: String, machine: String },
    #[error("{machine} has {key:?} in adminRecipients.{list}, and it is not a key of that type")]
    AdminKey {
        machine: String,
        list: &'static str,
        key: String,
    },
    #[error(
        "{0}: sauce.adminRecipients.age and sauce.adminRecipients.pgp are both empty, and every secret needs the key of an admin"
    )]
    NoAdmin(String),
    #[error("{machine} has a sauce.recipient that sauce cannot use, because {source}")]
    Recipient {
        machine: String,
        #[source]
        source: crate::identity::ssh::KeyError,
    },
    #[error("secret {0} has issuer and also generator or once; a secret can have only one of them")]
    IssuerWithRecipe(Name),
    #[error(
        "secret {0} has derive and also generator, once or issuer; sauce writes a derived value from its passwords"
    )]
    DeriveWithOrigin(Name),
    #[error(transparent)]
    Issuer(#[from] IssuerError),
    #[error(transparent)]
    Derive(#[from] DeriveError),
}

#[derive(Debug, thiserror::Error)]
pub enum FolderError {
    #[error("the folder {} of {name} is a symbolic link", folder.display())]
    Link { name: Name, folder: PathBuf },
    #[error("cannot read {}: {source}", folder.display())]
    Read {
        folder: PathBuf,
        #[source]
        source: io::Error,
    },
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Definition {
    pub file: PathBuf,
    pub generator: Option<Generator>,
    pub once: Option<Once>,
    pub issuer: Option<Declaration>,
    pub derive: Option<Derive>,
    #[serde(rename = "maxLength")]
    pub max_length: Option<usize>,
    pub note: Option<String>,
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Generator {
    pub encoding: Option<String>,
    pub min: Option<u32>,
    pub max: Option<u32>,
    pub bytes: Option<u32>,
    pub prefix: Option<String>,
    pub keypair: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Machines(BTreeMap<String, Manifest>);

pub enum ReadManifests {
    Complete(Machines),
    Partial(PartialManifests),
}

pub struct PartialManifests {
    machines: Machines,
    failures: MachineFailures,
}

#[derive(Debug)]
pub struct MachineFailures(BTreeMap<String, ReadError>);

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    recipient: String,
    admin_recipients: AdminRecipients,
    secrets: BTreeMap<String, Definition>,
    read: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AdminRecipients {
    age: Vec<String>,
    pgp: Vec<String>,
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Once {
    pub encoding: Option<String>,
    pub min: Option<u32>,
    pub max: Option<u32>,
    pub bytes: Option<u32>,
    pub prefix: Option<String>,
}

#[derive(Debug)]
pub struct Secret<'a> {
    pub definition: &'a Definition,
    pub machines: Vec<&'a str>,
    pub readers: Vec<Reader>,
    /// Omits references to undeclared secrets, which only a partial read allows.
    pub inputs: Vec<Input>,
    pub rank: usize,
}

impl AdminRecipients {
    fn readers(&self) -> impl Iterator<Item = (&'static str, Reader)> {
        let admin = |key| Reader {
            r#for: String::from("admin"),
            key,
        };
        let age = self
            .age
            .iter()
            .map(move |key| ("age", admin(Key::Age(key.clone()))));
        let pgp = self
            .pgp
            .iter()
            .map(move |key| ("pgp", admin(Key::Pgp(key.clone()))));
        age.chain(pgp)
    }
}

impl Manifest {
    fn age_recipient(&self, machine: &str) -> Result<String, RuleError> {
        if self.recipient.starts_with("age1") {
            return Ok(self.recipient.clone());
        }
        crate::identity::ssh::recipient(&self.recipient)
            .map(|recipient| recipient.to_string())
            .map_err(|source| RuleError::Recipient {
                machine: machine.to_owned(),
                source,
            })
    }

    fn eval(flake: &Path, machine: &str, write_lock: bool) -> Result<Option<Self>, ReadError> {
        let name = machine
            .replace('\\', "\\\\")
            .replace('\r', "\\r")
            .replace('"', "\\\"")
            .replace("${", "\\${");
        let apply =
            format!("machines: ({MACHINE_MANIFEST}) (builtins.getAttr \"{name}\" machines)");
        let output = nix_eval(flake, &apply, write_lock)?;
        Ok(serde_json::from_slice(&output.stdout)?)
    }
}

impl Definition {
    #[must_use]
    pub fn declaration(&self) -> Option<String> {
        match (&self.generator, &self.once) {
            (Some(generator), _) => Some(generator.to_string()),
            (None, Some(once)) => Some(once.to_string()),
            (None, None) => self.derive.as_ref().map(ToString::to_string),
        }
    }

    #[must_use]
    pub fn made_by(&self) -> String {
        if let Some(issuer) = &self.issuer {
            return issuer.r#type.clone();
        }
        if let Some(derive) = &self.derive {
            return derive.made_by();
        }
        let prefix = if self.once.is_some() { "once " } else { "" };
        match (&self.generator, &self.once) {
            (
                Some(Generator {
                    encoding: None,
                    min: None,
                    max: None,
                    bytes: None,
                    prefix: None,
                    keypair: Some(keypair),
                }),
                None,
            ) => keypair.clone(),
            (
                Some(Generator {
                    encoding: Some(encoding),
                    min: Some(min),
                    max: Some(max),
                    bytes: None,
                    prefix: None,
                    keypair: None,
                }),
                None,
            )
            | (
                None,
                Some(Once {
                    encoding: Some(encoding),
                    min: Some(min),
                    max: Some(max),
                    bytes: None,
                    prefix: None,
                }),
            ) => {
                if min == max {
                    format!("{prefix}{encoding}, {min}")
                } else {
                    format!("{prefix}{encoding}, {min}<{max}")
                }
            }
            (
                Some(Generator {
                    encoding: Some(encoding),
                    min: None,
                    max: None,
                    prefix: None,
                    bytes: Some(bytes),
                    keypair: None,
                }),
                None,
            )
            | (
                None,
                Some(Once {
                    encoding: Some(encoding),
                    min: None,
                    max: None,
                    prefix: None,
                    bytes: Some(bytes),
                }),
            ) => format!("{prefix}{encoding}, {bytes} B"),
            _ => self.declaration().unwrap_or_else(|| String::from("set")),
        }
    }

    #[must_use]
    pub fn digest(&self) -> Option<[u8; 32]> {
        self.declaration()
            .map(|declaration| Sha256::digest(declaration).into())
    }

    /// The bound that `maxLength`, the recipe or `derive` states, which a value passes only with a warning.
    #[must_use]
    pub fn declared_bound(&self, recipe: Option<&Recipe>) -> Option<usize> {
        self.max_length.or_else(|| match (recipe, &self.derive) {
            (Some(recipe), _) => Some(recipe.bound()),
            (None, Some(derive)) => Some(derive.bound()),
            (None, None) => None,
        })
    }

    /// The bound whose step pads a value that fits it.
    #[must_use]
    pub fn bound(&self, recipe: Option<&Recipe>) -> usize {
        self.declared_bound(recipe).unwrap_or(SET_BOUND)
    }

    fn check(&self, name: &Name) -> Result<(), RuleError> {
        if !format::has_suffix(&self.file) {
            return Err(RuleError::FileSuffix {
                name: name.clone(),
                file: self.file.clone(),
            });
        }
        if let Some(max_length) = self.max_length
            && !(1..=LARGEST).contains(&max_length)
        {
            return Err(RuleError::MaxLength {
                name: name.clone(),
                max_length,
            });
        }
        if self.issuer.is_some() && (self.generator.is_some() || self.once.is_some()) {
            return Err(RuleError::IssuerWithRecipe(name.clone()));
        }
        if self.derive.is_some()
            && (self.generator.is_some() || self.once.is_some() || self.issuer.is_some())
        {
            return Err(RuleError::DeriveWithOrigin(name.clone()));
        }
        Ok(())
    }

    fn difference(&self, other: &Self) -> Option<&'static str> {
        [
            ("file", self.file != other.file),
            ("generator", self.generator != other.generator),
            ("once", self.once != other.once),
            ("issuer", self.issuer != other.issuer),
            ("derive", self.derive != other.derive),
            ("maxLength", self.max_length != other.max_length),
            ("note", self.note != other.note),
        ]
        .into_iter()
        .find_map(|(field, differs)| differs.then_some(field))
    }
}

impl<'a> Secret<'a> {
    fn new(definition: &'a Definition, machine: &'a str) -> Self {
        Self {
            definition,
            machines: vec![machine],
            readers: Vec::new(),
            inputs: Vec::new(),
            rank: 0,
        }
    }

    pub fn path(&self, name: &Name, root: &Path) -> Result<PathBuf, FolderError> {
        checked_path(name, &self.definition.file, root)
    }

    fn add_readers(
        &mut self,
        manifests: &BTreeMap<String, Manifest>,
        recipients: &mut BTreeMap<&'a str, String>,
    ) -> Result<(), RuleError> {
        self.machines.sort_unstable();
        self.machines.dedup();
        for machine in &self.machines {
            for (_, admin) in manifests[*machine].admin_recipients.readers() {
                if !self.readers.contains(&admin) {
                    self.readers.push(admin);
                }
            }
        }
        for machine in &self.machines {
            let recipient = match recipients.entry(machine) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(manifests[*machine].age_recipient(machine)?),
            };
            self.readers.push(Reader {
                r#for: (*machine).to_owned(),
                key: Key::Age(recipient.clone()),
            });
        }
        Ok(())
    }
}

impl fmt::Display for Generator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("generator")?;
        if let Some(encoding) = &self.encoding {
            write!(f, " encoding={encoding}")?;
        }
        if let Some(min) = self.min {
            write!(f, " min={min}")?;
        }
        if let Some(max) = self.max {
            write!(f, " max={max}")?;
        }
        if let Some(bytes) = self.bytes {
            write!(f, " bytes={bytes}")?;
        }
        if let Some(prefix) = &self.prefix {
            write!(f, " prefix={prefix:?}")?;
        }
        if let Some(keypair) = &self.keypair {
            write!(f, " keypair={keypair}")?;
        }
        Ok(())
    }
}

impl fmt::Display for MachineFailures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (name, error)) in self.0.iter().enumerate() {
            if i != 0 {
                writeln!(f)?;
            }
            write!(f, "cannot evaluate machine {name:?}: {error}")?;
        }
        Ok(())
    }
}

impl From<Machines> for ReadManifests {
    fn from(machines: Machines) -> Self {
        Self::Complete(machines)
    }
}

impl ReadManifests {
    pub(crate) fn eval(flake: &Path) -> Result<Self, ReadError> {
        match Machines::eval_bulk(flake, false) {
            Ok(machines) => Ok(Self::Complete(machines)),
            Err(error @ ReadError::Eval { .. }) => PartialManifests::eval(flake, false)
                .map(Self::Partial)
                .ok_or(error),
            Err(error) => Err(error),
        }
    }

    #[must_use]
    pub fn failures(&self) -> Option<&MachineFailures> {
        match self {
            Self::Complete(_) => None,
            Self::Partial(partial) => Some(&partial.failures),
        }
    }

    pub fn secrets(&self) -> Result<BTreeMap<Name, Secret<'_>>, RuleError> {
        match self {
            Self::Complete(machines) => machines.secrets(),
            Self::Partial(partial) => partial.machines.join_secrets(true),
        }
    }
}

impl Machines {
    pub fn eval(flake: &Path) -> Result<Self, ReadError> {
        Self::eval_with_lock_write(flake, true)
    }

    pub fn eval_read_only(flake: &Path) -> Result<Self, ReadError> {
        Self::eval_with_lock_write(flake, false)
    }

    fn eval_with_lock_write(flake: &Path, write_lock: bool) -> Result<Self, ReadError> {
        match Self::eval_bulk(flake, write_lock) {
            Ok(machines) => Ok(machines),
            Err(error @ ReadError::Eval { .. }) => Err(PartialManifests::eval(flake, write_lock)
                .map_or(error, |partial| ReadError::FailedMachines(partial.failures))),
            Err(error) => Err(error),
        }
    }

    fn eval_bulk(flake: &Path, write_lock: bool) -> Result<Self, ReadError> {
        let output = {
            let _step = Step::show("Evaluating machines…");
            nix_eval(flake, MANIFESTS, write_lock)?
        };
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    pub fn read(file: &Path) -> Result<Self, ReadError> {
        let json = fs::read(file).map_err(|source| ReadError::File {
            path: file.to_owned(),
            source,
        })?;
        Ok(serde_json::from_slice(&json)?)
    }

    pub fn secrets(&self) -> Result<BTreeMap<Name, Secret<'_>>, RuleError> {
        self.join_secrets(false)
    }

    fn join_secrets(&self, partial: bool) -> Result<BTreeMap<Name, Secret<'_>>, RuleError> {
        let mut secrets = BTreeMap::new();
        for (machine, manifest) in &self.0 {
            let admins = &manifest.admin_recipients;
            if admins.age.is_empty() && admins.pgp.is_empty() {
                return Err(RuleError::NoAdmin(machine.clone()));
            }
            if let Some((list, admin)) = admins.readers().find(|(_, admin)| !admin.is_valid()) {
                return Err(RuleError::AdminKey {
                    machine: machine.clone(),
                    list,
                    key: admin.key.as_str().to_owned(),
                });
            }
            for (name, definition) in &manifest.secrets {
                let name = name.parse::<Name>().map_err(|source| RuleError::Name {
                    name: name.clone(),
                    machine: machine.clone(),
                    source,
                })?;
                definition.check(&name)?;
                match secrets.entry(name) {
                    Entry::Vacant(entry) => {
                        entry.insert(Secret::new(definition, machine));
                    }
                    Entry::Occupied(mut entry) => {
                        let first = entry.get().machines[0];
                        if let Some(field) = entry.get().definition.difference(definition) {
                            return Err(RuleError::Redefined {
                                name: entry.key().clone(),
                                machines: [first.to_owned(), machine.clone()],
                                field,
                            });
                        }
                        entry.get_mut().machines.push(machine);
                    }
                }
            }
        }
        for (machine, manifest) in &self.0 {
            for name in &manifest.read {
                let key = name.parse::<Name>().map_err(|source| RuleError::Name {
                    name: name.clone(),
                    machine: machine.clone(),
                    source,
                })?;
                match secrets.get_mut(&key) {
                    Some(secret) => secret.machines.push(machine),
                    None if partial => {}
                    None => Err(RuleError::Undefined {
                        name: name.clone(),
                        machine: machine.clone(),
                    })?,
                }
            }
        }
        let mut recipients = BTreeMap::new();
        for secret in secrets.values_mut() {
            secret.add_readers(&self.0, &mut recipients)?;
        }
        check_files(&secrets)?;
        for (rank, (name, inputs)) in issuer::resolve(&secrets, partial)?.into_iter().enumerate() {
            let secret = secrets
                .get_mut(&name)
                .expect("the check of the issuers names the secrets that it got");
            secret.inputs = inputs;
            secret.rank = rank;
        }
        derive::check(&secrets, partial)?;
        Ok(secrets)
    }
}

impl PartialManifests {
    fn eval(flake: &Path, write_lock: bool) -> Option<Self> {
        let _step = Step::show("Evaluating each machine on its own…");
        let output = nix_eval(flake, "builtins.attrNames", write_lock).ok()?;
        let names: Vec<String> = serde_json::from_slice(&output.stdout).ok()?;
        let next = AtomicUsize::new(0);
        let mut machines = BTreeMap::new();
        let mut failures = BTreeMap::new();
        thread::scope(|scope| {
            let workers: Vec<_> = (0..names.len().min(RETRY_WORKERS))
                .map(|_| {
                    scope.spawn(|| {
                        std::iter::from_fn(|| names.get(next.fetch_add(1, Ordering::Relaxed)))
                            .map(|name| (name, Manifest::eval(flake, name, write_lock)))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            for worker in workers {
                for (name, result) in worker.join().expect("manifest evaluation worker panicked") {
                    match result {
                        Ok(Some(manifest)) => {
                            machines.insert(name.clone(), manifest);
                        }
                        Ok(None) => {}
                        Err(error) => {
                            failures.insert(name.clone(), error);
                        }
                    }
                }
            }
        });
        (!failures.is_empty()).then_some(Self {
            machines: Machines(machines),
            failures: MachineFailures(failures),
        })
    }
}

impl fmt::Display for Once {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("once")?;
        if let Some(encoding) = &self.encoding {
            write!(f, " encoding={encoding}")?;
        }
        if let Some(min) = self.min {
            write!(f, " min={min}")?;
        }
        if let Some(max) = self.max {
            write!(f, " max={max}")?;
        }
        if let Some(bytes) = self.bytes {
            write!(f, " bytes={bytes}")?;
        }
        if let Some(prefix) = &self.prefix {
            write!(f, " prefix={prefix:?}")?;
        }
        Ok(())
    }
}

/// Nix copies the git repository that holds the flake, or the flake folder alone outside git.
#[must_use]
pub fn source_root(flake: &Path) -> &Path {
    flake
        .ancestors()
        .find(|dir| dir.join(".git").exists())
        .unwrap_or(flake)
}

/// A folder that becomes a link after this check still takes the write where it points.
pub fn checked_path(name: &Name, file: &Path, root: &Path) -> Result<PathBuf, FolderError> {
    let mut folder = root.to_path_buf();
    for part in file.parent().into_iter().flat_map(Path::components) {
        folder.push(part);
        match fs::symlink_metadata(&folder) {
            Ok(metadata) if metadata.is_symlink() => {
                return Err(FolderError::Link {
                    name: name.clone(),
                    folder,
                });
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(source) => return Err(FolderError::Read { folder, source }),
        }
    }
    Ok(root.join(file))
}

fn check_files(secrets: &BTreeMap<Name, Secret<'_>>) -> Result<(), RuleError> {
    let mut files = BTreeMap::new();
    for (name, secret) in secrets {
        let file = &secret.definition.file;
        // --manifest can give any path, unlike the Nix module.
        if file
            .as_os_str()
            .as_encoded_bytes()
            .split(|byte| *byte == b'/')
            .any(|part| matches!(part, b"" | b"." | b".."))
        {
            return Err(RuleError::FileOutside {
                name: name.clone(),
                file: file.clone(),
            });
        }
        if let Some(other) = files.insert(file.as_path(), name) {
            return Err(RuleError::SameFile {
                names: [other.clone(), name.clone()],
                file: file.clone(),
            });
        }
    }
    for (file, name) in &files {
        if let Some((folder, other)) = file
            .ancestors()
            .skip(1)
            .find_map(|folder| files.get_key_value(folder))
        {
            return Err(RuleError::FileIsFolder {
                names: [(*other).clone(), (*name).clone()],
                file: folder.to_path_buf(),
            });
        }
    }
    Ok(())
}

fn nix_eval(flake: &Path, apply: &str, write_lock: bool) -> Result<Output, ReadError> {
    let mut command = Command::new("nix");
    crate::identity::without_key(&mut command);
    command.args(["eval", "--json"]);
    if !write_lock {
        command.arg("--no-write-lock-file");
    }
    let output = command
        .current_dir(flake)
        .args(["--option", "allow-import-from-derivation", "false"])
        .args([".#nixosConfigurations", "--apply", apply])
        .output()
        .map_err(ReadError::Nix)?;
    if !output.status.success() {
        return Err(ReadError::Eval {
            status: output.status,
            stderr: String::from_utf8_lossy(&output.stderr)
                .trim_end()
                .to_owned(),
        });
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use crate::format::Key;

    use super::{Definition, Machines, RuleError};

    #[test]
    fn declaration_that_sauce_cannot_make_keeps_its_long_form() {
        let definition: Definition = serde_json::from_str(
            r#"{ "file": "secrets/a.sauce.yaml", "generator": { "encoding": "alphanum", "min": 40 } }"#,
        )
        .unwrap();

        assert_eq!(definition.made_by(), "generator encoding=alphanum min=40");
    }

    #[test]
    fn equal_bounds_show_one_length() {
        let definition: Definition = serde_json::from_str(
            r#"{ "file": "secrets/a.sauce.yaml", "generator": { "encoding": "hex", "min": 32, "max": 32 } }"#,
        )
        .unwrap();

        assert_eq!(definition.made_by(), "hex, 32");
    }

    #[test]
    fn two_generators_for_one_name_stop() {
        let machines: Machines = serde_json::from_str(
            r#"{
                "backup": {
                    "recipient": "age1backup",
                    "adminRecipients": { "age": ["age1admin"], "pgp": [] },
                    "read": [],
                    "secrets": {
                        "backup/ssh-key": {
                            "file": "secrets/backup/ssh-key.sauce.yaml",
                            "generator": { "keypair": "ssh-ed25519" }
                        }
                    }
                },
                "offsite": {
                    "recipient": "age1offsite",
                    "adminRecipients": { "age": ["age1admin"], "pgp": [] },
                    "read": [],
                    "secrets": {
                        "backup/ssh-key": {
                            "file": "secrets/backup/ssh-key.sauce.yaml",
                            "generator": { "keypair": "ssh-rsa" }
                        }
                    }
                }
            }"#,
        )
        .unwrap();

        let error = machines.secrets().unwrap_err();

        assert!(
            matches!(
                &error,
                RuleError::Redefined { name, field: "generator", .. } if name.as_str() == "backup/ssh-key"
            ),
            "{error:?}"
        );
    }

    #[test]
    fn file_that_can_leave_the_source_root_stops() {
        for (file, outside) in [
            ("kanidm/freshrss-oauth.sauce.yaml", false),
            ("secrets/..data.sauce.yaml", false),
            ("/etc/a.sauce.yaml", true),
            ("../a.sauce.yaml", true),
            ("secrets/../../a.sauce.yaml", true),
            ("./a.sauce.yaml", true),
            ("secrets//a.sauce.yaml", true),
            ("secrets/a.sauce.yaml/", true),
        ] {
            let machines: Machines = serde_json::from_value(serde_json::json!({
                "notes": {
                    "recipient": "age1notes",
                    "adminRecipients": { "age": ["age1admin"], "pgp": [] },
                    "read": [],
                    "secrets": { "notes/a": { "file": file } }
                }
            }))
            .unwrap();

            let result = machines.secrets();

            assert_eq!(
                matches!(result, Err(RuleError::FileOutside { .. })),
                outside,
                "{file:?}: {:?}",
                result.err()
            );
        }
    }

    #[test]
    fn file_that_is_a_folder_of_another_file_stops() {
        for (other, conflict) in [
            ("secrets/a.sauce.yaml/b.sauce.yaml", true),
            ("secrets/a.sauce.yaml/deeper/b.sauce.yaml", true),
            ("secrets/a.sauce.yamlb/b.sauce.yaml", false),
            ("secrets/a/b.sauce.yaml", false),
        ] {
            let machines: Machines = serde_json::from_value(serde_json::json!({
                "notes": {
                    "recipient": "age1notes",
                    "adminRecipients": { "age": ["age1admin"], "pgp": [] },
                    "read": [],
                    "secrets": {
                        "notes/a": { "file": "secrets/a.sauce.yaml" },
                        "notes/b": { "file": other }
                    }
                }
            }))
            .unwrap();

            let result = machines.secrets();

            assert_eq!(
                matches!(
                    &result,
                    Err(RuleError::FileIsFolder { names, file })
                        if names[0].as_str() == "notes/a" && file.as_os_str() == "secrets/a.sauce.yaml"
                ),
                conflict,
                "{other:?}: {:?}",
                result.err()
            );
        }
    }

    #[test]
    fn max_length_outside_what_a_file_holds_stops() {
        for (max_length, refused) in [(0, true), (1, false), (65_532, false), (65_533, true)] {
            let machines: Machines = serde_json::from_value(serde_json::json!({
                "notes": {
                    "recipient": "age1notes",
                    "adminRecipients": { "age": ["age1admin"], "pgp": [] },
                    "read": [],
                    "secrets": { "notes/a": { "file": "secrets/a.sauce.yaml", "maxLength": max_length } }
                }
            }))
            .unwrap();

            let result = machines.secrets();

            assert_eq!(
                matches!(result, Err(RuleError::MaxLength { .. })),
                refused,
                "{max_length}: {:?}",
                result.err()
            );
        }
    }

    #[test]
    fn admin_key_in_the_wrong_list_stops() {
        let fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567";
        let lower = fingerprint.to_lowercase();
        for (age, pgp, refused) in [
            ("age1admin", fingerprint, None),
            (fingerprint, fingerprint, Some("age")),
            ("age1admin", "age1admin", Some("pgp")),
            ("age1admin", lower.as_str(), Some("pgp")),
        ] {
            let machines: Machines = serde_json::from_value(serde_json::json!({
                "notes": {
                    "recipient": "age1notes",
                    "adminRecipients": { "age": [age], "pgp": [pgp] },
                    "read": [],
                    "secrets": { "notes/a": { "file": "secrets/a.sauce.yaml" } }
                }
            }))
            .unwrap();

            let result = machines.secrets();

            match (&result, refused) {
                (Err(RuleError::AdminKey { list, .. }), Some(expected)) => {
                    assert_eq!(*list, expected);
                }
                (Ok(secrets), None) => {
                    let secret = secrets.values().next().unwrap();
                    let readers: Vec<_> = secret
                        .readers
                        .iter()
                        .map(|reader| (reader.r#for.as_str(), &reader.key))
                        .collect();
                    assert_eq!(
                        readers,
                        [
                            ("admin", &Key::Age(String::from("age1admin"))),
                            ("admin", &Key::Pgp(String::from(fingerprint))),
                            ("notes", &Key::Age(String::from("age1notes"))),
                        ]
                    );
                }
                _ => panic!("{age:?} and {pgp:?}: {:?}", result.err()),
            }
        }
    }

    #[test]
    fn machine_with_no_admin_key_stops() {
        let machines: Machines = serde_json::from_value(serde_json::json!({
            "backup": {
                "recipient": "age1backup",
                "adminRecipients": { "age": ["age1admin"], "pgp": [] },
                "read": [],
                "secrets": { "backup/a": { "file": "secrets/a.sauce.yaml" } }
            },
            "offsite": {
                "recipient": "age1offsite",
                "adminRecipients": { "age": [], "pgp": [] },
                "read": ["backup/a"],
                "secrets": {}
            }
        }))
        .unwrap();

        let error = machines.secrets().unwrap_err();

        assert_eq!(
            error.to_string(),
            "offsite: sauce.adminRecipients.age and sauce.adminRecipients.pgp are both empty, and every secret needs the key of an admin"
        );
    }

    #[test]
    fn unknown_admin_list_stops() {
        let machines = serde_json::from_value::<Machines>(serde_json::json!({
            "notes": {
                "recipient": "age1notes",
                "adminRecipients": { "age": ["age1admin"], "pgp": [], "gpg": ["0123456789ABCDEF0123456789ABCDEF01234567"] },
                "read": [],
                "secrets": {}
            }
        }));

        let error = machines.unwrap_err().to_string();

        assert!(error.contains("unknown field `gpg`"), "{error}");
    }
}
