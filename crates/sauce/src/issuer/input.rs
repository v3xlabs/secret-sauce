use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    path::{Path, PathBuf},
};

use crate::format::{self, InputVersion, Issuer, Name, Value};

use super::{Plugin, find, order};
use crate::{
    identity::{Admin, OpenError},
    manifest::{FolderError, Secret},
    progress::Step,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Url,
    Credential,
}

/// No `Debug`, because the address is the value of a secret.
pub struct Address<'a>(&'a str);

#[derive(Debug, thiserror::Error)]
pub enum InputError {
    #[error("{name} needs {dependency}; {dependency} has no value; run `sauce set {dependency}`")]
    Missing { name: Name, dependency: Name },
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
        "{name} uses {dependency} as its {role}; the value of {dependency} {problem}; run `sauce set {dependency}` to replace it"
    )]
    Role {
        name: Name,
        dependency: Name,
        role: Role,
        problem: &'static str,
    },
}

#[derive(Default)]
pub struct Opened {
    entries: Vec<Entry>,
}

struct Entry {
    key: &'static InputKey,
    secret: Name,
    version: u32,
    value: Value,
}

pub struct Moved<'a> {
    pub secret: &'a Name,
    pub version: u32,
    pub kept: Option<(&'a Name, u32)>,
}

impl fmt::Display for Moved<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (secret, version) = (self.secret, self.version);
        match self.kept {
            Some((kept, before)) if kept == secret => {
                write!(f, "{secret} changed from v{before} to v{version}")
            }
            Some((kept, before)) => {
                write!(
                    f,
                    "the address moved from {kept} v{before} to {secret} v{version}"
                )
            }
            None => write!(
                f,
                "{secret} is at v{version}, and the token kept no address"
            ),
        }
    }
}

#[derive(Debug)]
pub struct InputKey {
    pub key: &'static str,
    pub role: Role,
}

#[derive(Default)]
pub struct Inputs<'a> {
    values: BTreeMap<&'static str, &'a Value>,
}

#[derive(Debug)]
pub struct Input {
    pub key: &'static InputKey,
    pub secret: Name,
}

impl Role {
    pub(crate) fn kept(self) -> bool {
        matches!(self, Self::Url)
    }

    /// The words never quote the value.
    pub(crate) fn inspect(self, value: &Value) -> Result<(), &'static str> {
        match self {
            Self::Url => Address::try_from(value).map(|_| ()),
            Self::Credential => Ok(()),
        }
    }
}

impl<'a> TryFrom<&'a Value> for Address<'a> {
    type Error = &'static str;

    fn try_from(value: &'a Value) -> Result<Self, &'static str> {
        let value = value.expose();
        if !value.iter().all(u8::is_ascii_graphic) {
            return Err("has a space, a line break or a character outside ASCII");
        }
        // `http` only for loopback, where a request never leaves the machine.
        let loopback = |rest: &[u8]| {
            let host = rest
                .split(|byte| matches!(byte, b':' | b'/' | b'?' | b'#'))
                .next()
                .unwrap_or_default();
            host == b"localhost" || host == b"127.0.0.1"
        };
        let rest = value
            .strip_prefix(b"https://")
            .or_else(|| value.strip_prefix(b"http://").filter(|rest| loopback(rest)))
            .ok_or("does not start with https://")?;
        let end = rest
            .iter()
            .position(|byte| matches!(byte, b'/' | b'?' | b'#'))
            .unwrap_or(rest.len());
        let authority = &rest[..end];
        let (host, port) = match authority.iter().rposition(|byte| *byte == b':') {
            Some(colon) => (&authority[..colon], Some(&authority[colon + 1..])),
            None => (authority, None),
        };
        let label = |label: &[u8]| {
            (1..=63).contains(&label.len())
                && label
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
                && !label.starts_with(b"-")
                && !label.ends_with(b"-")
        };
        if host.len() > 253 || !host.split(|byte| *byte == b'.').all(label) {
            return Err("has no host after https://, such as home.example.org");
        }
        let port_number = |port: &[u8]| {
            std::str::from_utf8(port)
                .ok()
                .filter(|port| port.bytes().all(|byte| byte.is_ascii_digit()))
                .and_then(|port| port.parse::<u16>().ok())
                .is_some_and(|port| port > 0)
        };
        if port.is_some_and(|port| !port_number(port)) {
            return Err("has a port that is not a number from 1 to 65535");
        }
        Ok(Self(
            std::str::from_utf8(value).expect("the url check passes only ASCII"),
        ))
    }
}

impl<'a> Address<'a> {
    #[must_use]
    pub fn host(&self) -> &'a str {
        let rest = self.0.split_once("://").map_or(self.0, |(_, rest)| rest);
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        &rest[..end]
    }

    pub(crate) fn base(&self) -> &'a str {
        let end = self.0.find(['?', '#']).unwrap_or(self.0.len());
        self.0[..end].trim_end_matches('/')
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Url => "url",
            Self::Credential => "credential",
        })
    }
}

impl InputKey {
    #[must_use]
    pub fn recorded(&self, secret: &Name, version: u32) -> Option<InputVersion> {
        self.role.kept().then(|| {
            InputVersion::new(self.key, secret.clone(), version)
                .expect("the key of a built-in plugin is a valid input key")
        })
    }
}

impl<'a> Inputs<'a> {
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&'a Value> {
        self.values.get(key).copied()
    }

    pub(crate) fn address(&self, key: &str) -> Option<Address<'a>> {
        self.get(key).map(|value| {
            Address(
                std::str::from_utf8(value.expose())
                    .expect("the check of the url role passes only ASCII"),
            )
        })
    }
}

impl<'a> FromIterator<(&'static str, &'a Value)> for Inputs<'a> {
    fn from_iter<T: IntoIterator<Item = (&'static str, &'a Value)>>(values: T) -> Self {
        Self {
            values: values.into_iter().collect(),
        }
    }
}

impl Opened {
    #[must_use]
    pub fn inputs(&self) -> Inputs<'_> {
        self.entries
            .iter()
            .map(|entry| (entry.key.key, &entry.value))
            .collect()
    }

    #[must_use]
    pub fn versions(&self) -> Vec<InputVersion> {
        self.entries
            .iter()
            .filter_map(|entry| entry.key.recorded(&entry.secret, entry.version))
            .collect()
    }

    #[must_use]
    pub fn moved<'a>(&'a self, record: Option<&'a Issuer>) -> Option<Moved<'a>> {
        self.entries
            .iter()
            .filter(|entry| entry.key.role == Role::Url)
            .find_map(|entry| {
                let kept = record
                    .and_then(|record| {
                        record
                            .inputs()
                            .iter()
                            .find(|kept| kept.key() == entry.key.key)
                    })
                    .map(|kept| (kept.secret(), kept.version()));
                (kept != Some((&entry.secret, entry.version))).then_some(Moved {
                    secret: &entry.secret,
                    version: entry.version,
                    kept,
                })
            })
    }
}

pub fn open(
    secrets: &BTreeMap<Name, Secret<'_>>,
    root: &Path,
    admin: &Admin,
    name: &Name,
) -> Result<Opened, InputError> {
    open_where(secrets, root, admin, name, |_| true)
}

pub fn open_urls(
    secrets: &BTreeMap<Name, Secret<'_>>,
    root: &Path,
    admin: &Admin,
    name: &Name,
) -> Result<Opened, InputError> {
    open_where(secrets, root, admin, name, |role| role == Role::Url)
}

fn open_where(
    secrets: &BTreeMap<Name, Secret<'_>>,
    root: &Path,
    admin: &Admin,
    name: &Name,
    keep: impl Fn(Role) -> bool,
) -> Result<Opened, InputError> {
    let mut entries = Vec::new();
    for input in secrets[name]
        .inputs
        .iter()
        .filter(|input| keep(input.key.role))
    {
        let dependency = &input.secret;
        let text = load(secrets, root, name, dependency)?;
        let (value, version) = unlock(admin, &text, dependency)?;
        check(name, dependency, input.key.role, &value)?;
        entries.push(Entry {
            key: input.key,
            secret: dependency.clone(),
            version,
            value,
        });
    }
    Ok(Opened { entries })
}

pub fn load(
    secrets: &BTreeMap<Name, Secret<'_>>,
    root: &Path,
    name: &Name,
    dependency: &Name,
) -> Result<String, InputError> {
    let path = secrets[dependency].path(dependency, root)?;
    format::load(&path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            InputError::Missing {
                name: name.clone(),
                dependency: dependency.clone(),
            }
        } else {
            InputError::Read { path, source }
        }
    })
}

pub fn unlock(admin: &Admin, text: &str, dependency: &Name) -> Result<(Value, u32), InputError> {
    let _step = Step::show(format!("Opening {dependency}…"));
    let (value, facts) = admin.open(text, dependency)?;
    Ok((value, facts.version))
}

pub fn check(name: &Name, dependency: &Name, role: Role, value: &Value) -> Result<(), InputError> {
    role.inspect(value).map_err(|problem| InputError::Role {
        name: name.clone(),
        dependency: dependency.clone(),
        role,
        problem,
    })
}

#[must_use]
pub fn dependencies<'a>(secrets: &'a BTreeMap<Name, Secret<'_>>, name: &Name) -> Vec<&'a Name> {
    let mut found = BTreeSet::new();
    let mut next = vec![name];
    while let Some(current) = next.pop() {
        for input in &secrets[current].inputs {
            if found.insert(&input.secret) {
                next.push(&input.secret);
            }
        }
    }
    order(secrets)
        .into_iter()
        .filter(|secret| found.contains(secret))
        .collect()
}

#[must_use]
pub fn url_readers(secrets: &BTreeMap<Name, Secret<'_>>, name: &Name) -> Vec<&'static dyn Plugin> {
    let mut plugins: Vec<&'static dyn Plugin> = Vec::new();
    for secret in secrets.values() {
        let Some(declaration) = &secret.definition.issuer else {
            continue;
        };
        let reads_url = secret
            .inputs
            .iter()
            .any(|input| input.secret == *name && input.key.role == Role::Url);
        let plugin = find(&declaration.r#type).expect("the manifest check found the plugin");
        if reads_url
            && plugins
                .iter()
                .all(|known| known.r#type() != plugin.r#type())
        {
            plugins.push(plugin);
        }
    }
    plugins
}

pub fn inspect(
    secrets: &BTreeMap<Name, Secret<'_>>,
    name: &Name,
    value: &Value,
) -> Result<(), &'static str> {
    for secret in secrets.values() {
        for input in &secret.inputs {
            if input.secret == *name {
                input.key.role.inspect(value)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::format::Value;

    use super::Address;

    #[test]
    fn an_address_gives_its_host_and_a_base_for_paths() {
        for (value, host, base) in [
            (
                "https://chat.example.org/mattermost/?q=1#top",
                "chat.example.org",
                "https://chat.example.org/mattermost",
            ),
            (
                "http://127.0.0.1:8123",
                "127.0.0.1:8123",
                "http://127.0.0.1:8123",
            ),
            (
                "https://home.example.org:8123/",
                "home.example.org:8123",
                "https://home.example.org:8123",
            ),
            (
                "https://home.example.org?kiosk",
                "home.example.org",
                "https://home.example.org",
            ),
        ] {
            let value = Value::from(value.as_bytes().to_vec());
            let address = Address::try_from(&value).unwrap();

            assert_eq!(address.host(), host, "{value:?}");
            assert_eq!(address.base(), base, "{value:?}");
        }
    }

    #[test]
    fn only_an_https_address_with_a_host_passes() {
        for (value, passes) in [
            ("https://home.example.org", true),
            ("https://home.example.org:8123/", true),
            ("https://10.0.0.5:8123", true),
            ("https://chat.example.org/mattermost", true),
            ("http://home.example.org", false),
            ("http://127.0.0.1:8065", true),
            ("http://localhost/mattermost", true),
            ("http://127.0.0.1.example.org", false),
            ("http://localhost.example.org", false),
            ("home.example.org", false),
            ("https://", false),
            ("https://:8123", false),
            ("https://user@home.example.org", false),
            ("https://home..example.org", false),
            ("https://home.example.org:0", false),
            ("https://home.example.org:99999", false),
            ("https://home.example.org\n", false),
            ("https://home.example.org/a b", false),
        ] {
            let bytes = Value::from(value.as_bytes().to_vec());
            assert_eq!(Address::try_from(&bytes).is_ok(), passes, "{value:?}");
        }
    }
}
