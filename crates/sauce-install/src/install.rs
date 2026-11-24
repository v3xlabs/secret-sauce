use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::process::Command;

use age::x25519;
use sauce::format::{self, Name, NameError, Opener, ReadError};
use sauce::ssh::{self, KeyError};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::generations::{GenerationError, Generations};
use crate::ids::{Gid, Ids, Uid};
use crate::key::{KeyFile, KeyFileError};

const CHUNK: usize = 8192;
const RENDERED: &str = "rendered";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Config {
    identity_file: Option<PathBuf>,
    link: PathBuf,
    mount_point: PathBuf,
    secrets: Vec<Secret>,
    ssh_key_paths: Vec<PathBuf>,
    templates: Vec<Template>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Delivery {
    group: String,
    mode: String,
    name: String,
    owner: String,
    reload_units: Vec<String>,
    restart_units: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot parse {path}: {source}")]
    Config {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("{action} {path}: {source}")]
    Io {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    #[error(
        "{0} is full, so the new files do not fit and the current files stay, and a file that a service made larger can be the cause"
    )]
    Full(PathBuf),
    #[error("{0} holds no age X25519 identity")]
    Identity(PathBuf),
    #[error(transparent)]
    Generation(#[from] GenerationError),
    #[error(transparent)]
    KeyFile(#[from] KeyFileError),
    #[error(
        "this machine has no key, because sauce.identityFile is not set and no path in sauce.age.sshKeyPaths holds an ed25519 key that sauce-install can read"
    )]
    NoKey,
    #[error("cannot use {path}, because {source}")]
    SshKey { path: PathBuf, source: KeyError },
    #[error("{name} has the mode {mode}, which is not an octal number up to 7777")]
    Mode { mode: String, name: String },
    #[error("{name} is not a valid name: {source}")]
    Name { name: String, source: NameError },
    #[error("sauce.secrets.\"{0}\" has no .sauce.yaml file, so run `sauce generate` first")]
    NoFile(String),
    #[error("cannot open the .sauce.yaml file of sauce.secrets.\"{name}\": {source}")]
    Open { name: String, source: ReadError },
    #[error("cannot run systemctl {verb}: {source}")]
    Systemctl {
        source: io::Error,
        verb: &'static str,
    },
    #[error("systemctl {verb} failed for {units}")]
    SystemctlFailed { units: String, verb: &'static str },
    #[error("{name} has the {kind} {id}, which {file} does not list")]
    UnknownId {
        file: &'static str,
        id: String,
        kind: &'static str,
        name: String,
    },
}

struct Output<'a> {
    delivery: &'a Delivery,
    gid: Gid,
    mode: u32,
    relative: PathBuf,
    uid: Uid,
    value: Value,
}

#[derive(Deserialize)]
struct Secret {
    #[serde(flatten)]
    delivery: Delivery,
    file: Option<PathBuf>,
    placeholder: String,
}

#[derive(Deserialize)]
struct Template {
    content: String,
    #[serde(flatten)]
    delivery: Delivery,
}

#[derive(Default)]
struct Units {
    reload: Vec<String>,
    restart: Vec<String>,
}

struct Value(Zeroizing<Vec<u8>>);

impl Config {
    fn identities(&self) -> Result<Vec<x25519::Identity>, Error> {
        let owner = Uid::effective().map_err(Error::io("cannot read", "/proc/self"))?;
        let mut identities = Vec::with_capacity(self.ssh_key_paths.len() + 1);
        if let Some(path) = &self.identity_file {
            let key = KeyFile::open(path, owner)?.read()?;
            let identity = std::str::from_utf8(&key)
                .ok()
                .and_then(|text| {
                    text.lines()
                        .map(str::trim)
                        .find(|line| !line.is_empty() && !line.starts_with('#'))
                })
                .and_then(|line| line.parse().ok())
                .ok_or_else(|| Error::Identity(path.clone()))?;
            identities.push(identity);
        }
        for path in &self.ssh_key_paths {
            let identity = KeyFile::open(path, owner)
                .and_then(KeyFile::read)
                .map_err(Error::from)
                .and_then(|key| {
                    ssh::identity(&key).map_err(|source| Error::SshKey {
                        path: path.clone(),
                        source,
                    })
                });
            match identity {
                Ok(identity) => identities.push(identity),
                // sshd makes its host keys after the first run at boot, so a key that is not there yet only warns.
                Err(error) => eprintln!("sauce-install: {error}, so sauce-install skips it"),
            }
        }
        if identities.is_empty() {
            return Err(Error::NoKey);
        }
        Ok(identities)
    }

    fn pending(&self) -> PathBuf {
        self.mount_point.join("pending")
    }

    fn switch(
        &self,
        generations: &Generations,
        next: &Path,
        outputs: &[Output],
    ) -> Result<(Units, PathBuf), Error> {
        for output in outputs {
            output.write(next)?;
        }
        // Before systemd runs, at boot, no unit has started yet, so there is nothing to restart.
        let booted = Path::new("/run/systemd/system").exists();
        let pending = self.pending();
        let units = if booted {
            Units::changed(generations.link(), outputs, &pending)?
        } else {
            Units::default()
        };
        // A run that fails after the switch leaves the units in `pending`, so the next run restarts them.
        units
            .save(&pending)
            .map_err(Error::io("cannot write", &pending))?;
        let served = generations.publish(next)?;
        Ok((units, served))
    }
}

impl Error {
    fn io(action: &'static str, path: impl AsRef<Path>) -> impl FnOnce(io::Error) -> Self {
        let path = path.as_ref().to_owned();
        move |source| Self::Io {
            action,
            path,
            source,
        }
    }
}

impl<'a> Output<'a> {
    fn new(
        delivery: &'a Delivery,
        relative: PathBuf,
        value: Value,
        users: &Ids<Uid>,
        groups: &Ids<Gid>,
    ) -> Result<Self, Error> {
        let _: Name = delivery.name.parse().map_err(|source| Error::Name {
            name: delivery.name.clone(),
            source,
        })?;
        let unknown = |kind, file, id: &String| Error::UnknownId {
            file,
            id: id.clone(),
            kind,
            name: delivery.name.clone(),
        };
        let uid = users
            .get(&delivery.owner)
            .ok_or_else(|| unknown("owner", "/etc/passwd", &delivery.owner))?;
        let gid = groups
            .get(&delivery.group)
            .ok_or_else(|| unknown("group", "/etc/group", &delivery.group))?;
        let mode = u32::from_str_radix(&delivery.mode, 8)
            .ok()
            .filter(|mode| *mode <= 0o7777)
            .ok_or_else(|| Error::Mode {
                mode: delivery.mode.clone(),
                name: delivery.name.clone(),
            })?;
        Ok(Self {
            delivery,
            gid,
            mode,
            relative,
            uid,
            value,
        })
    }

    fn write(&self, generation: &Path) -> Result<(), Error> {
        let mut folder = generation.to_path_buf();
        if let Some(parent) = self.relative.parent() {
            for name in parent.components() {
                folder.push(name);
                match DirBuilder::new().mode(0o700).create(&folder) {
                    // The mode follows `mkdir`, because a umask such as `0077` would close the folder to the owners of its files.
                    Ok(()) => fs::set_permissions(&folder, Permissions::from_mode(0o751))
                        .map_err(Error::io("cannot set the mode of", &folder))?,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(Error::io("cannot create", &folder)(error)),
                }
            }
        }
        let path = generation.join(&self.relative);
        // Mode 0600 and the owner of this process, so no other user reads the file before its owner and mode are set.
        let write = || -> io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            file.write_all(self.value.as_bytes())?;
            fchown(&file, Some(self.uid.into()), Some(self.gid.into()))?;
            file.set_permissions(Permissions::from_mode(self.mode))
        };
        write().map_err(Error::io("cannot write", &path))
    }
}

impl Secret {
    fn open(&self, identities: &[x25519::Identity]) -> Result<Value, Error> {
        let name = &self.delivery.name;
        let expected: Name = name.parse().map_err(|source| Error::Name {
            name: name.clone(),
            source,
        })?;
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| Error::NoFile(name.clone()))?;
        let text = format::load(file).map_err(Error::io("cannot read", file))?;
        // A wrap that fails for one identity can sit next to the wrap of another, so only a success or a failure of the whole file ends the search.
        let mut failure = None;
        let read = identities
            .iter()
            .find_map(
                |identity| match format::read(&text, &expected, Opener::Age(identity)) {
                    Err(ReadError::NotAReader) => None,
                    Err(error @ (ReadError::Unwrap(_) | ReadError::Commitment)) => {
                        failure.get_or_insert(error);
                        None
                    }
                    read => Some(read),
                },
            )
            .unwrap_or_else(|| Err(failure.unwrap_or(ReadError::NotAReader)));
        let (value, _facts) = read.map_err(|source| Error::Open {
            name: name.clone(),
            source,
        })?;
        Ok(Value(Zeroizing::new(value.expose().to_vec())))
    }
}

impl Template {
    /// A value goes in as it is and is never searched again, so a value that holds a placeholder cannot pull in another secret.
    fn render(&self, secrets: &[Secret], values: &[Value]) -> Value {
        let content = self.content.as_bytes();
        let mut rendered = Zeroizing::new(Vec::with_capacity(content.len()));
        let mut at = 0;
        while at < content.len() {
            let rest = &content[at..];
            let found = secrets.iter().zip(values).find(|(secret, _)| {
                !secret.placeholder.is_empty() && rest.starts_with(secret.placeholder.as_bytes())
            });
            if let Some((secret, value)) = found {
                rendered.extend_from_slice(value.as_bytes());
                at += secret.placeholder.len();
            } else {
                rendered.push(content[at]);
                at += 1;
            }
        }
        Value(rendered)
    }
}

impl Units {
    fn apply(&self) -> Result<(), Error> {
        for (verb, units) in [
            ("try-restart", &self.restart),
            ("try-reload-or-restart", &self.reload),
        ] {
            if units.is_empty() {
                continue;
            }
            let status = Command::new("systemctl")
                .args(["--no-block", verb])
                .args(units)
                .status()
                .map_err(|source| Error::Systemctl { source, verb })?;
            if !status.success() {
                return Err(Error::SystemctlFailed {
                    units: units.join(" "),
                    verb,
                });
            }
        }
        Ok(())
    }

    fn changed(link: &Path, outputs: &[Output], pending: &Path) -> Result<Self, Error> {
        let mut units = Self::load(pending).map_err(Error::io("cannot read", pending))?;
        // A pending unit that no file declares any more is dropped, so a removed unit does not fail every later run.
        units.restart.retain(|unit| {
            outputs
                .iter()
                .any(|output| output.delivery.restart_units.contains(unit))
        });
        units.reload.retain(|unit| {
            outputs
                .iter()
                .any(|output| output.delivery.reload_units.contains(unit))
        });
        let mut added = Vec::new();
        let mut modified = Vec::new();
        for output in outputs {
            let same =
                File::open(link.join(&output.relative)).and_then(|old| output.value.holds(old));
            match same {
                Ok(true) => continue,
                Ok(false) => modified.push(output.delivery.name.as_str()),
                Err(_) => added.push(output.delivery.name.as_str()),
            }
            units
                .restart
                .extend_from_slice(&output.delivery.restart_units);
            units
                .reload
                .extend_from_slice(&output.delivery.reload_units);
        }
        for (verb, names) in [("adding", added), ("modifying", modified)] {
            if !names.is_empty() {
                eprintln!("sauce-install: {verb} {}", names.join(", "));
            }
        }
        for list in [&mut units.restart, &mut units.reload] {
            list.sort();
            list.dedup();
        }
        Ok(units)
    }

    fn load(path: &Path) -> io::Result<Self> {
        let mut units = Self::default();
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(units),
            Err(error) => return Err(error),
        };
        for line in text.lines() {
            match line.split_once(' ') {
                Some(("restart", unit)) => units.restart.push(unit.to_owned()),
                Some(("reload", unit)) => units.reload.push(unit.to_owned()),
                _ => {}
            }
        }
        Ok(units)
    }

    fn save(&self, path: &Path) -> io::Result<()> {
        let lines: String = [("restart", &self.restart), ("reload", &self.reload)]
            .into_iter()
            .flat_map(|(verb, units)| units.iter().map(move |unit| format!("{verb} {unit}\n")))
            .collect();
        fs::write(path, lines)
    }
}

impl Value {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Reads at most one byte past `self`, because a service that owns the old file can make it longer than memory without filling the tmpfs, as a sparse file.
    fn holds(&self, old: impl Read) -> io::Result<bool> {
        let mut rest = self.as_bytes();
        let mut old = old.take(rest.len() as u64 + 1);
        let mut chunk = Zeroizing::new([0; CHUNK]);
        loop {
            let read = match old.read(chunk.as_mut_slice()) {
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if read == 0 {
                return Ok(rest.is_empty());
            }
            match rest.split_at_checked(read) {
                Some((head, tail)) if head == &chunk[..read] => rest = tail,
                _ => return Ok(false),
            }
        }
    }
}

/// Everything is opened and rendered before anything is written, so a failure leaves the current generation as it is.
pub fn run(config_path: &Path) -> Result<(), Error> {
    let text = fs::read(config_path).map_err(Error::io("cannot read", config_path))?;
    let config: Config = serde_json::from_slice(&text).map_err(|source| Error::Config {
        path: config_path.to_owned(),
        source,
    })?;
    let generations = Generations::new(&config.link, &config.mount_point);
    let _lock = generations.lock()?;
    // Before anything that can fail, so a run that fails still removes what a stopped run left.
    generations.clean()?;
    let identities = config.identities()?;
    let values = config
        .secrets
        .iter()
        .map(|secret| secret.open(&identities))
        .collect::<Result<Vec<_>, _>>()?;
    let rendered: Vec<_> = config
        .templates
        .iter()
        .map(|template| template.render(&config.secrets, &values))
        .collect();

    let users: Ids<Uid> =
        Ids::load(Path::new("/etc/passwd")).map_err(Error::io("cannot read", "/etc/passwd"))?;
    let groups: Ids<Gid> =
        Ids::load(Path::new("/etc/group")).map_err(Error::io("cannot read", "/etc/group"))?;
    let secrets = config.secrets.iter().zip(values).map(|(secret, value)| {
        Output::new(
            &secret.delivery,
            PathBuf::from(&secret.delivery.name),
            value,
            &users,
            &groups,
        )
    });
    let templates = config
        .templates
        .iter()
        .zip(rendered)
        .map(|(template, value)| {
            let relative = Path::new(RENDERED).join(&template.delivery.name);
            Output::new(&template.delivery, relative, value, &users, &groups)
        });
    let outputs = secrets.chain(templates).collect::<Result<Vec<_>, _>>()?;

    let full = |error| match error {
        Error::Io {
            ref path,
            ref source,
            ..
        }
        | Error::Generation(GenerationError::Io {
            ref path,
            ref source,
            ..
        }) if source.kind() == io::ErrorKind::StorageFull
            && path.starts_with(&config.mount_point) =>
        {
            Error::Full(config.mount_point.clone())
        }
        error => error,
    };
    let next = generations.stage().map_err(|error| full(error.into()))?;
    let (units, served) = match config.switch(&generations, &next, &outputs) {
        Ok(switched) => switched,
        Err(error) => {
            generations.discard();
            return Err(full(error));
        }
    };
    // Retire before the restarts: staging holds the old generation, which a former owner of a changed file can still open.
    generations.retire(&served)?;
    units.apply()?;
    let pending = config.pending();
    match fs::remove_file(&pending) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            Err(Error::io("cannot remove", &pending)(error))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use zeroize::Zeroizing;

    use super::{CHUNK, Value};

    fn value(bytes: Vec<u8>) -> Value {
        Value(Zeroizing::new(bytes))
    }

    #[test]
    fn an_endless_old_file_differs_and_is_read_only_past_the_value() {
        assert!(!value(vec![0; CHUNK * 3]).holds(io::repeat(0)).unwrap());
    }

    #[test]
    fn only_the_same_bytes_hold_the_value() {
        let bytes: Vec<u8> = (0..=u8::MAX).cycle().take(CHUNK * 2 + 7).collect();
        let longer = [bytes.as_slice(), &[0]].concat();
        let mut changed = bytes.clone();
        changed[CHUNK + 1] ^= 1;
        let expected = value(bytes.clone());

        assert!(expected.holds(bytes.as_slice()).unwrap());
        assert!(!expected.holds(longer.as_slice()).unwrap());
        assert!(!expected.holds(&bytes[..bytes.len() - 1]).unwrap());
        assert!(!expected.holds(changed.as_slice()).unwrap());
        assert!(value(Vec::new()).holds(&b""[..]).unwrap());
    }
}
