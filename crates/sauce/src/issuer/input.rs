//! The values of other secrets that a plugin reads, from the references of a declaration.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    path::{Path, PathBuf},
};

use sauce::format::{self, InputVersion, Issuer, Name, Value};

use super::{Plugin, find, order};
use crate::{
    identity::{Admin, OpenError},
    manifest::{FolderError, Secret},
    spinner::Step,
};

/// What a plugin does with the value of a secret that its declaration refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The address of the provider, where the plugin finds the token.
    Url,
    /// A token that can make, change or revoke the token.
    Credential,
}

/// The address of a provider, such as `https://chat.example.org/mattermost`, with the shape that the `url` role checks.
///
/// It has no `Debug`, because the address is the value of a secret.
pub struct Address<'a>(&'a str);

/// A secret that a declaration refers to and that a command outside `sauce set` cannot use.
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

/// The values of the secrets that a declaration refers to, opened with the key of an admin and checked by their roles.
#[derive(Default)]
pub struct Opened {
    entries: Vec<Entry>,
}

/// One opened input.
struct Entry {
    key: &'static InputKey,
    secret: Name,
    version: u32,
    value: Value,
}

/// A `url` input that is not the one that the facts of the token kept.
pub struct Moved<'a> {
    pub secret: &'a Name,
    pub version: u32,
    /// The secret and its version that the facts kept at the same key, or `None` when they kept none.
    pub kept: Option<(&'a Name, u32)>,
}

/// What changed, such as "mattermost/url changed from v1 to v2".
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

/// A key of a declaration where a plugin reads the value of another secret.
#[derive(Debug)]
pub struct InputKey {
    pub key: &'static str,
    pub role: Role,
}

/// The values of the secrets that a declaration refers to, by the key of each reference.
///
/// A key has no value when the manifests are read with no values, as the check of every command does.
#[derive(Default)]
pub struct Inputs<'a> {
    values: BTreeMap<&'static str, &'a Value>,
}

/// A reference of a declaration at a key that its plugin reads, to a secret that a machine declares.
#[derive(Debug)]
pub struct Input {
    pub key: &'static InputKey,
    pub secret: Name,
}

impl Role {
    /// Whether the facts of a token keep the version of an input of this role.
    ///
    /// A new credential leaves the tokens that the old one made as they are, so its version is not kept.
    pub fn kept(self) -> bool {
        matches!(self, Self::Url)
    }

    /// Why `value` cannot be an input of this role, from its shape, in words that never quote the value.
    pub fn inspect(self, value: &Value) -> Result<(), &'static str> {
        match self {
            Self::Url => url(value.expose()),
            Self::Credential => Ok(()),
        }
    }
}

impl<'a> TryFrom<&'a Value> for Address<'a> {
    type Error = &'static str;

    fn try_from(value: &'a Value) -> Result<Self, &'static str> {
        url(value.expose())?;
        Ok(Self(
            std::str::from_utf8(value.expose()).expect("the url check passes only ASCII"),
        ))
    }
}

impl<'a> Address<'a> {
    /// The host and port, such as `home.example.org:8123`, for a line that names where a request goes.
    pub fn host(&self) -> &'a str {
        let rest = self.0.split_once("://").map_or(self.0, |(_, rest)| rest);
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        &rest[..end]
    }

    /// The scheme, host, port and path, with no query, fragment or slash at the end, so that a path can follow it.
    pub fn base(&self) -> &'a str {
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
    /// The version of `secret` that the facts of a token keep at this key, or `None` for a role whose version is not kept.
    pub fn recorded(&self, secret: &Name, version: u32) -> Option<InputVersion> {
        self.role.kept().then(|| {
            InputVersion::new(self.key, secret.clone(), version)
                .expect("the key of a built-in plugin is a valid input key")
        })
    }
}

impl<'a> Inputs<'a> {
    pub fn get(&self, key: &str) -> Option<&'a Value> {
        self.values.get(key).copied()
    }

    /// The `url` input at `key` as an address, with no second check, because `sauce` checks every `url` input by its role before a plugin sees it.
    pub fn address(&self, key: &str) -> Option<Address<'a>> {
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
    pub fn inputs(&self) -> Inputs<'_> {
        self.entries
            .iter()
            .map(|entry| (entry.key.key, &entry.value))
            .collect()
    }

    /// The versions of the `url` inputs, for the issuer fact of a token made or changed with these inputs.
    pub fn versions(&self) -> Vec<InputVersion> {
        self.entries
            .iter()
            .filter_map(|entry| entry.key.recorded(&entry.secret, entry.version))
            .collect()
    }

    /// The `url` input whose secret or version is not what `record` kept at its key, or that `record` kept nothing for, or that no record kept, so the token may belong to another address.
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

/// Opens the secrets that the declaration of `name` refers to with the key of `admin`, and checks each by its role before a plugin sees it.
pub fn open(
    secrets: &BTreeMap<Name, Secret<'_>>,
    root: &Path,
    admin: &Admin,
    name: &Name,
) -> Result<Opened, InputError> {
    open_where(secrets, root, admin, name, |_| true)
}

/// Like [`open`], for the `url` inputs only, which is all that a check of a token reads, so that a check never opens a credential.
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

/// The text of the file of `dependency`, the secret that `name` needs, which is missing when the file does not exist.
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

/// The value and the version of `dependency` in `text`, its file, opened with the key of `admin`.
pub fn unlock(admin: &Admin, text: &str, dependency: &Name) -> Result<(Value, u32), InputError> {
    let _step = Step::show(format!("Opening {dependency}…"));
    let (value, facts) = admin.open(text, dependency)?;
    Ok((value, facts.version))
}

/// Checks the value of `dependency`, which `name` reads in `role`, before the plugin of `name` sees it, by its shape with no network.
pub fn check(name: &Name, dependency: &Name, role: Role, value: &Value) -> Result<(), InputError> {
    role.inspect(value).map_err(|problem| InputError::Role {
        name: name.clone(),
        dependency: dependency.clone(),
        role,
        problem,
    })
}

/// The secrets that `name` refers to, and the secrets that those refer to, each after the secrets it refers to.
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

/// The plugins of the declarations that read `name` as their `url`, each once.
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

/// Why `value` cannot be the value of `name`, from the roles in which the declarations of `secrets` read it.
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

/// Why `value` is not an `https` address with a host, such as `https://home.example.org:8123`.
///
/// `http` is taken for `localhost` and `127.0.0.1` only, because a request there never leaves the machine.
/// Only the shape is checked, with no network.
fn url(value: &[u8]) -> Result<(), &'static str> {
    if !value.iter().all(u8::is_ascii_graphic) {
        return Err("has a space, a line break or a character outside ASCII");
    }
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use sauce::format::Value;

    use super::{Address, url};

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
            assert_eq!(url(value.as_bytes()).is_ok(), passes, "{value:?}");
        }
    }
}
