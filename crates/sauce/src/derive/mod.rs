pub mod rewrite;

use std::{collections::BTreeMap, fmt};

use serde::{Deserialize, Serialize};

use crate::format::{Name, NameError, Value};
use crate::manifest::{
    Secret,
    recipe::{LARGEST, Recipe},
};

/// Radicale hashes the password of each request at this cost, so a higher cost slows every sync.
/// It is the cost of `htpasswd -nBC 10`, and a change reaches a line only when its password changes.
const BCRYPT_COST: u32 = 10;

/// bcrypt reads at most 72 bytes of a password, so a longer one would log in with its first 72.
const BCRYPT_LONGEST: usize = 72;

/// `$2b$`, two digits of cost, `$`, and 53 characters of salt and hash.
const BCRYPT_LENGTH: usize = 60;

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Derive {
    pub scheme: Scheme,
    /// The user of each line, and the secret that holds the password of that user.
    pub htpasswd: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Bcrypt,
}

#[derive(Debug, thiserror::Error)]
pub enum DeriveError {
    #[error("secret {0} derives an htpasswd file with no user")]
    NoUser(Name),
    #[error(
        "secret {name} has the htpasswd user {user:?}; a user is visible ASCII with no `:` and does not start with `#`"
    )]
    User { name: Name, user: String },
    #[error("secret {name} reads the password of {user} from {password:?}; {source}")]
    Name {
        name: Name,
        user: String,
        password: String,
        #[source]
        source: NameError,
    },
    #[error(
        "secret {name} reads the password of {user} from {password}; no machine declares {password}"
    )]
    Undeclared {
        name: Name,
        user: String,
        password: Name,
    },
    #[error("secret {name} reads the password of {user} from {password}, which is {what}")]
    Unusable {
        name: Name,
        user: String,
        password: Name,
        what: &'static str,
    },
    #[error(
        "secret {name} reads the password of {user} from {password}, whose generator makes values of up to {longest} bytes, and bcrypt reads {BCRYPT_LONGEST}"
    )]
    Longer {
        name: Name,
        user: String,
        password: Name,
        longest: usize,
    },
    #[error("secret {name} holds htpasswd lines of up to {bound} bytes, more than {limit}")]
    Bound {
        name: Name,
        bound: usize,
        limit: usize,
    },
}

/// The lines of an htpasswd file, by user.
#[derive(Default)]
struct Lines(BTreeMap<String, String>);

impl Derive {
    #[must_use]
    pub fn bound(&self) -> usize {
        self.htpasswd
            .keys()
            .map(|user| user.len() + ":".len() + self.scheme.length() + "\n".len())
            .sum()
    }

    pub fn passwords(&self) -> impl Iterator<Item = &str> {
        self.htpasswd.values().map(String::as_str)
    }

    #[must_use]
    pub fn reads(&self, password: &Name) -> bool {
        self.passwords().any(|name| name == password.as_str())
    }

    #[must_use]
    pub fn made_by(&self) -> String {
        format!("{} htpasswd", self.scheme)
    }

    fn check(
        &self,
        name: &Name,
        max_length: Option<usize>,
        secrets: &BTreeMap<Name, Secret<'_>>,
        partial: bool,
    ) -> Result<(), DeriveError> {
        if self.htpasswd.is_empty() {
            return Err(DeriveError::NoUser(name.clone()));
        }
        for (user, password) in &self.htpasswd {
            if !is_user(user) {
                return Err(DeriveError::User {
                    name: name.clone(),
                    user: user.clone(),
                });
            }
            let password = password
                .parse::<Name>()
                .map_err(|source| DeriveError::Name {
                    name: name.clone(),
                    user: user.clone(),
                    password: password.clone(),
                    source,
                })?;
            let Some(source) = secrets.get(&password) else {
                if partial {
                    continue;
                }
                return Err(DeriveError::Undeclared {
                    name: name.clone(),
                    user: user.clone(),
                    password,
                });
            };
            let definition = source.definition;
            let recipe = Recipe::new(definition).ok().flatten();
            let what = if definition.derive.is_some() {
                Some("derived itself")
            } else if definition.issuer.is_some() {
                Some("a token of an issuer")
            } else if recipe.as_ref().is_some_and(Recipe::is_key_pair) {
                Some("a key pair")
            } else {
                None
            };
            if let Some(what) = what {
                return Err(DeriveError::Unusable {
                    name: name.clone(),
                    user: user.clone(),
                    password,
                    what,
                });
            }
            if let Some(longest) = recipe
                .map(|recipe| recipe.bound())
                .filter(|longest| *longest > BCRYPT_LONGEST)
            {
                return Err(DeriveError::Longer {
                    name: name.clone(),
                    user: user.clone(),
                    password,
                    longest,
                });
            }
        }
        let limit = max_length.unwrap_or(LARGEST);
        if self.bound() > limit {
            return Err(DeriveError::Bound {
                name: name.clone(),
                bound: self.bound(),
                limit,
            });
        }
        Ok(())
    }
}

impl fmt::Display for Derive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "derive scheme={} htpasswd", self.scheme)?;
        for (user, password) in &self.htpasswd {
            write!(f, " {user:?}={password}")?;
        }
        Ok(())
    }
}

impl Scheme {
    const fn length(self) -> usize {
        match self {
            Self::Bcrypt => BCRYPT_LENGTH,
        }
    }

    /// The words never quote the value.
    pub fn inspect(self, password: &[u8]) -> Result<(), &'static str> {
        match self {
            Self::Bcrypt if password.len() > BCRYPT_LONGEST => {
                Err("is longer than the 72 bytes that bcrypt reads")
            }
            Self::Bcrypt if password.contains(&0) => {
                Err("has a NUL byte, which bcrypt cannot hash")
            }
            Self::Bcrypt => Ok(()),
        }
    }

    fn hash(self, password: &[u8]) -> String {
        match self {
            Self::Bcrypt => {
                let hash = bcrypt::hash_bytes(password, BCRYPT_COST)
                    .expect("BCRYPT_COST is a cost that bcrypt takes");
                String::from_utf8(hash.to_vec()).expect("a bcrypt hash is ASCII")
            }
        }
    }

    fn verify(self, password: &[u8], hash: &str) -> bool {
        match self {
            Self::Bcrypt => bcrypt::verify(password, hash).unwrap_or(false),
        }
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bcrypt => "bcrypt",
        })
    }
}

impl Lines {
    /// Keeps each `user:hash` line, because sauce wrote the file.
    fn parse(value: &[u8]) -> Self {
        Self(
            String::from_utf8_lossy(value)
                .lines()
                .filter_map(|line| line.split_once(':'))
                .map(|(user, hash)| (user.to_owned(), hash.to_owned()))
                .collect(),
        )
    }

    fn value(&self) -> Value {
        let mut text = Vec::new();
        for (user, hash) in &self.0 {
            text.extend_from_slice(user.as_bytes());
            text.push(b':');
            text.extend_from_slice(hash.as_bytes());
            text.push(b'\n');
        }
        Value::from(text)
    }
}

pub fn check(secrets: &BTreeMap<Name, Secret<'_>>, partial: bool) -> Result<(), DeriveError> {
    for (name, secret) in secrets {
        if let Some(derive) = &secret.definition.derive {
            derive.check(name, secret.definition.max_length, secrets, partial)?;
        }
    }
    Ok(())
}

/// Checks a new value of `name` against every scheme that hashes it.
pub fn inspect(
    secrets: &BTreeMap<Name, Secret<'_>>,
    name: &Name,
    value: &Value,
) -> Result<(), &'static str> {
    for secret in secrets.values() {
        if let Some(derive) = &secret.definition.derive
            && derive.reads(name)
        {
            derive.scheme.inspect(value.expose())?;
        }
    }
    Ok(())
}

/// The derived secrets that hash the value of `password`.
pub fn hashing<'a>(
    secrets: &'a BTreeMap<Name, Secret<'a>>,
    password: &Name,
) -> impl Iterator<Item = &'a Name> {
    secrets.iter().filter_map(move |(derived, secret)| {
        secret
            .definition
            .derive
            .as_ref()
            .is_some_and(|derive| derive.reads(password))
            .then_some(derived)
    })
}

/// Visible ASCII, because Radicale splits a line at its first `:` and skips a line that starts with `#`.
fn is_user(user: &str) -> bool {
    !user.is_empty()
        && !user.starts_with('#')
        && user
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b':')
}

#[cfg(test)]
mod tests {
    use crate::format::Value;

    use super::{BCRYPT_LENGTH, Lines, Scheme};

    #[test]
    fn a_bcrypt_line_is_2b_and_verifies() {
        let hash = Scheme::Bcrypt.hash(b"correct horse");

        assert_eq!(hash.len(), BCRYPT_LENGTH);
        assert!(hash.starts_with("$2b$10$"), "{hash}");
        assert!(bcrypt::verify(b"correct horse", &hash).unwrap());
        assert!(!bcrypt::verify(b"correct horsf", &hash).unwrap());
    }

    #[test]
    fn bcrypt_takes_a_password_of_up_to_72_bytes_without_nul() {
        assert!(Scheme::Bcrypt.inspect(&[b'a'; 72]).is_ok());
        assert!(Scheme::Bcrypt.inspect(&[b'a'; 73]).is_err());
        assert!(Scheme::Bcrypt.inspect(b"a\0b").is_err());
    }

    #[test]
    fn lines_come_back_as_written() {
        let mut lines = Lines::default();
        lines
            .0
            .insert(String::from("luc"), String::from("$2b$10$a"));
        lines
            .0
            .insert(String::from("bob"), String::from("$2b$10$b"));

        let value: Value = lines.value();

        assert_eq!(value.expose(), b"bob:$2b$10$b\nluc:$2b$10$a\n");
        assert_eq!(Lines::parse(value.expose()).0, lines.0);
    }
}
