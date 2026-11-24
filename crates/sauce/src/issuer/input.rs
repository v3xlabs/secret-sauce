//! The values of other secrets that a plugin reads, from the references of a declaration.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    path::{Path, PathBuf},
};

use sauce::format::{self, InputVersion, Issuer, Name, Value};

use super::{Declaration, Plugin, find, order};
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

/// A reference of a declaration at a key that its plugin reads.
pub struct Input<'a> {
    pub key: &'static InputKey,
    pub secret: &'a Name,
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

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Url => "url",
            Self::Credential => "credential",
        })
    }
}

impl<'a> Inputs<'a> {
    pub fn get(&self, key: &str) -> Option<&'a Value> {
        self.values.get(key).copied()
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
            .filter(|entry| entry.key.role.kept())
            .map(|entry| {
                InputVersion::new(entry.key.key, entry.secret.clone(), entry.version)
                    .expect("the key of a built-in plugin is a valid input key")
            })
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
    declaration: &Declaration,
) -> Result<Opened, InputError> {
    open_where(secrets, root, admin, name, declaration, |_| true)
}

/// Like [`open`], for the `url` inputs only, which is all that a check of a token reads, so that a check never opens a credential.
pub fn open_urls(
    secrets: &BTreeMap<Name, Secret<'_>>,
    root: &Path,
    admin: &Admin,
    name: &Name,
    declaration: &Declaration,
) -> Result<Opened, InputError> {
    open_where(secrets, root, admin, name, declaration, |role| {
        role == Role::Url
    })
}

fn open_where(
    secrets: &BTreeMap<Name, Secret<'_>>,
    root: &Path,
    admin: &Admin,
    name: &Name,
    declaration: &Declaration,
    keep: impl Fn(Role) -> bool,
) -> Result<Opened, InputError> {
    let mut entries = Vec::new();
    for input in inputs(secrets, declaration)
        .into_iter()
        .filter(|input| keep(input.key.role))
    {
        let dependency = input.secret;
        let path = secrets[dependency].path(dependency, root)?;
        let text = format::load(&path).map_err(|source| {
            if source.kind() == io::ErrorKind::NotFound {
                InputError::Missing {
                    name: name.clone(),
                    dependency: dependency.clone(),
                }
            } else {
                InputError::Read {
                    path: path.clone(),
                    source,
                }
            }
        })?;
        let (value, facts) = {
            let _step = Step::show(format!("Opening {dependency}…"));
            admin.open(&text, dependency)?
        };
        let role = input.key.role;
        role.inspect(&value).map_err(|problem| InputError::Role {
            name: name.clone(),
            dependency: dependency.clone(),
            role,
            problem,
        })?;
        entries.push(Entry {
            key: input.key,
            secret: dependency.clone(),
            version: facts.version,
            value,
        });
    }
    Ok(Opened { entries })
}

/// The references of `declaration` at keys that its plugin reads, to secrets that a machine declares.
pub fn inputs<'a>(
    secrets: &'a BTreeMap<Name, Secret<'_>>,
    declaration: &Declaration,
) -> Vec<Input<'a>> {
    let plugin = find(&declaration.r#type).expect("the manifest check found the plugin");
    declaration
        .references()
        .into_iter()
        .filter_map(|reference| {
            let key = plugin
                .reads()
                .iter()
                .find(|read| read.key == reference.key)?;
            let target = reference.secret.parse::<Name>().ok()?;
            let (secret, _) = secrets.get_key_value(&target)?;
            Some(Input { key, secret })
        })
        .collect()
}

/// The secrets that `name` refers to, and the secrets that those refer to, each after the secrets it refers to.
pub fn dependencies<'a>(secrets: &'a BTreeMap<Name, Secret<'_>>, name: &Name) -> Vec<&'a Name> {
    let mut found = BTreeSet::new();
    let mut next = vec![name];
    while let Some(current) = next.pop() {
        let Some(declaration) = &secrets[current].definition.issuer else {
            continue;
        };
        for input in inputs(secrets, declaration) {
            if found.insert(input.secret) {
                next.push(input.secret);
            }
        }
    }
    order(secrets, true)
        .expect("the manifest check ordered the secrets")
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
        let reads_url = inputs(secrets, declaration)
            .iter()
            .any(|input| input.secret == name && input.key.role == Role::Url);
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
        let Some(declaration) = &secret.definition.issuer else {
            continue;
        };
        for input in inputs(secrets, declaration) {
            if input.secret == name {
                input.key.role.inspect(value)?;
            }
        }
    }
    Ok(())
}

/// The host and port of an address that passed the check of the `url` role, such as `home.example.org:8123`, for a line that names where a request goes.
pub fn host_of(value: &Value) -> String {
    let text = String::from_utf8_lossy(value.expose());
    let rest = text.split_once("://").map_or(&*text, |(_, rest)| rest);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    rest[..end].to_owned()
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
    use super::url;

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
