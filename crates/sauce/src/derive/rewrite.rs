use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};

use crate::{
    format::{self, Date, Facts, Name, Reader, Value},
    identity::{Admin, OpenError, gpg},
    manifest::{FolderError, Secret},
    progress::Step,
    publish::{Snapshot, Update},
};

use super::{Derive, Lines};

#[derive(Debug, thiserror::Error)]
pub enum RewriteError {
    #[error(transparent)]
    Folder(#[from] FolderError),
    #[error("cannot read {}: {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Open(#[from] OpenError),
    #[error(
        "{0} has other readers than the machines declare, and sauce writes it with its passwords\nhint: run sauce generate first"
    )]
    Readers(Name),
    #[error(
        "{name} hashes the value of {password}, and that value {problem}\nhint: run sauce set {password} to replace it"
    )]
    Password {
        name: Name,
        password: Name,
        problem: &'static str,
    },
    #[error("{0} is at the last version that a file can count")]
    Version(Name),
    #[error("cannot encrypt {name}: {source}")]
    Encrypt {
        name: Name,
        #[source]
        source: Box<format::WriteError>,
    },
}

/// A derived secret and its file as they were before a write of its passwords.
pub struct Derived<'a> {
    name: &'a Name,
    secret: &'a Secret<'a>,
    derive: &'a Derive,
    path: PathBuf,
    stored: Option<Stored>,
}

struct Stored {
    text: String,
    readers: Vec<Reader>,
    value: Value,
    facts: Facts,
}

impl<'a> Derived<'a> {
    /// Opens each derived secret that hashes one of `passwords`, and refuses one whose readers changed, because only `sauce generate` asks about readers.
    pub fn of(
        secrets: &'a BTreeMap<Name, Secret<'a>>,
        passwords: &[&Name],
        root: &Path,
        admin: &Admin,
    ) -> Result<Vec<Self>, RewriteError> {
        let mut found = Vec::new();
        for (name, secret) in secrets {
            let Some(derive) = &secret.definition.derive else {
                continue;
            };
            if !passwords.iter().any(|password| derive.reads(password)) {
                continue;
            }
            let derived = Self::load(name, secret, root, admin)?;
            if derived.readers_changed() {
                return Err(RewriteError::Readers(name.clone()));
            }
            found.push(derived);
        }
        Ok(found)
    }

    pub fn load(
        name: &'a Name,
        secret: &'a Secret<'a>,
        root: &Path,
        admin: &Admin,
    ) -> Result<Self, RewriteError> {
        let derive = secret
            .definition
            .derive
            .as_ref()
            .expect("only a secret with `derive` is derived");
        let path = secret.path(name, root)?;
        let stored = match format::load(&path) {
            Ok(text) => {
                let _step = Step::show(format!("Opening {name}…"));
                let (value, facts) = admin.open(&text, name)?;
                // `open` authenticates the readers of the file, so an admin wrote this list.
                let (_, readers) = format::look(&text).expect("`open` parsed the same text");
                Some(Stored {
                    text,
                    readers,
                    value,
                    facts,
                })
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(source) => return Err(RewriteError::Read { path, source }),
        };
        Ok(Self {
            name,
            secret,
            derive,
            path,
            stored,
        })
    }

    #[must_use]
    pub fn name(&self) -> &'a Name {
        self.name
    }

    #[must_use]
    pub fn readers_changed(&self) -> bool {
        self.stored.as_ref().is_some_and(|stored| {
            !stored
                .readers
                .iter()
                .all(|reader| self.secret.readers.contains(reader))
                || !self
                    .secret
                    .readers
                    .iter()
                    .all(|reader| stored.readers.contains(reader))
        })
    }

    /// The file holds lines of the declaration of now, so a line of a password that did not change is still right.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.stored
            .as_ref()
            .is_some_and(|stored| stored.facts.generator == self.secret.definition.digest())
    }

    #[must_use]
    pub fn version(&self) -> Option<u32> {
        self.stored
            .as_ref()
            .map_or(Some(1), |stored| stored.facts.version.checked_add(1))
    }

    /// Hashes each changed password, keeps the line of a password that did not change, and gives `None` when the file would not change or is absent with no password that has a value.
    pub fn seal(
        &self,
        secrets: &BTreeMap<Name, Secret<'_>>,
        root: &Path,
        written: &[(&Name, &Value)],
        admin: &Admin,
    ) -> Result<Option<Sealed<'_>>, RewriteError> {
        let scheme = self.derive.scheme;
        let old = self
            .stored
            .as_ref()
            .map(|stored| Lines::parse(stored.value.expose()))
            .unwrap_or_default();
        for (password, value) in written {
            if self.derive.reads(password) {
                self.inspect(password, value)?;
            }
        }
        let current = self.is_current();
        let mut lines = Lines::default();
        let mut snapshots = Vec::new();
        for (user, password) in &self.derive.htpasswd {
            let password = password
                .parse::<Name>()
                .expect("the manifest check parsed every password");
            let kept = old.0.get(user);
            let hash = if let Some((_, value)) = written.iter().find(|(name, _)| **name == password)
            {
                match kept {
                    Some(hash) if scheme.verify(value.expose(), hash) => hash.clone(),
                    _ => scheme.hash(value.expose()),
                }
            } else {
                let snapshot = snapshot(&secrets[&password], &password, root)?;
                let hash = match (&snapshot.text, kept) {
                    (None, _) => None,
                    (Some(_), Some(hash)) if current => Some(hash.clone()),
                    (Some(text), kept) => {
                        let value = self.open(text, &password, admin)?;
                        Some(match kept {
                            Some(hash) if scheme.verify(value.expose(), hash) => hash.clone(),
                            _ => scheme.hash(value.expose()),
                        })
                    }
                };
                snapshots.push(snapshot);
                let Some(hash) = hash else {
                    continue;
                };
                hash
            };
            lines.0.insert(user.clone(), hash);
        }
        if lines.0.is_empty() && self.stored.is_none() {
            return Ok(None);
        }
        if let Some(stored) = &self.stored
            && current
            && !self.readers_changed()
            && lines.value().expose() == stored.value.expose()
        {
            return Ok(None);
        }
        let facts = self.facts(&old, &lines)?;
        let text = format::write(
            self.name,
            &lines.value(),
            &facts,
            self.secret.definition.bound(None),
            &self.secret.readers,
            gpg::wrap,
        )
        .map_err(|source| RewriteError::Encrypt {
            name: self.name.clone(),
            source: Box::new(source),
        })?;
        Ok(Some(Sealed {
            update: Update {
                path: &self.path,
                read: self.stored.as_ref().map(|stored| stored.text.as_str()),
                text,
                public: None,
            },
            snapshots,
        }))
    }

    fn facts(&self, old: &Lines, lines: &Lines) -> Result<Facts, RewriteError> {
        // A former reader knows each kept line, so only new lines clear `revoke`, as in a re-encryption.
        let retained = lines
            .0
            .iter()
            .any(|(user, hash)| old.0.get(user) == Some(hash));
        let revoke = retained
            && self.stored.as_ref().is_some_and(|stored| {
                stored.facts.revoke
                    || stored
                        .readers
                        .iter()
                        .any(|reader| !self.secret.readers.contains(reader))
            });
        Ok(Facts {
            version: self
                .version()
                .ok_or_else(|| RewriteError::Version(self.name.clone()))?,
            set: Date::today(),
            issued: None,
            expires: None,
            generator: self.secret.definition.digest(),
            issuer: None,
            formerly: self
                .stored
                .as_ref()
                .map(|stored| stored.facts.formerly.clone())
                .unwrap_or_default(),
            revoke,
        })
    }

    fn open(&self, text: &str, password: &Name, admin: &Admin) -> Result<Value, RewriteError> {
        let (value, _) = {
            let _step = Step::show(format!("Opening {password}…"));
            admin.open(text, password)?
        };
        self.inspect(password, &value)?;
        Ok(value)
    }

    fn inspect(&self, password: &Name, value: &Value) -> Result<(), RewriteError> {
        self.derive
            .scheme
            .inspect(value.expose())
            .map_err(|problem| RewriteError::Password {
                name: self.name.clone(),
                password: password.clone(),
                problem,
            })
    }
}

/// The new file of a derived secret, and the passwords that it read and did not write, which the publish checks with the lock held.
pub struct Sealed<'a> {
    pub update: Update<'a>,
    pub snapshots: Vec<Snapshot>,
}

fn snapshot(secret: &Secret<'_>, name: &Name, root: &Path) -> Result<Snapshot, RewriteError> {
    let path = secret.path(name, root)?;
    let text = match format::load(&path) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(source) => return Err(RewriteError::Read { path, source }),
    };
    Ok(Snapshot { path, text })
}
