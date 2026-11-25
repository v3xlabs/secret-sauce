use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

use sauce::{
    format::{self, Facts, Issuer, Name, NameError, Value},
    identity::{Admin, IdentityError, OpenError, gpg},
    issuer::{
        self, NoReference, Plugin, RequestError,
        input::{self, InputError, Opened},
    },
    manifest::{FolderError, ReadManifests, RuleError, Secret},
    progress::Step,
    publish::{self, Lock, PublishError},
};

use crate::terminal::{
    address,
    color::Color,
    credential::Resolved,
    say::{Mark, Paint, Request, Say},
};

#[derive(Debug, thiserror::Error)]
pub enum RevokeError {
    #[error(transparent)]
    Name(#[from] NameError),
    #[error(transparent)]
    Rule(#[from] RuleError),
    #[error("no machine declares secret {0}")]
    NotDeclared(Name),
    #[error(transparent)]
    Input(#[from] InputError),
    #[error(transparent)]
    Folder(#[from] FolderError),
    #[error("{0} has no value, so there is no token to revoke")]
    Missing(Name),
    #[error("cannot read {}: {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot run git in {}: {source}", folder.display())]
    Git {
        folder: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("git failed in {}: {message}", folder.display())]
    GitFailed { folder: PathBuf, message: String },
    #[error("nothing to revoke: git has no earlier value of {0} that differs from the current one")]
    NoEarlier(Name),
    #[error(
        "nothing to revoke: {host} rotated the token in place, so the previous value already stopped working"
    )]
    SameToken { host: String },
    #[error("the file of {0} has no issuer record, so sauce does not know where its token is")]
    NoRecord(Name),
    #[error("the record of {name} names the issuer type {type}, which this sauce does not know")]
    UnknownType { name: Name, r#type: String },
    #[error(
        "cannot revoke {name} by API; {type} is made by hand\nhint: delete it on the website of the provider"
    )]
    NoCredential { name: Name, r#type: &'static str },
    #[error(
        "sauce does not know the token ID of {0}, because it was set with no check\nhint: delete it on the website of the provider"
    )]
    NoReference(Name),
    #[error("sauce does not know the token ID of {name}\n  {reason}\nhint: delete it at {page}")]
    Unreferenced {
        name: Name,
        reason: &'static str,
        page: &'static str,
    },
    #[error("cannot ask: {0}")]
    Prompt(#[source] io::Error),
    #[error("no credential for {0}, and no terminal to ask for one")]
    NoCredentialGiven(String),
    #[error(
        "the declaration of {0} has no provider address now\nhint: delete the token on the website of the provider"
    )]
    NoHost(Name),
    #[error("cannot write the file of {name} with no token ID: {problem}\nNothing was sent.")]
    Unwritable { name: Name, problem: String },
    #[error(
        "revoked the token of {name}, but its file was not updated: {problem}\nhint: run sauce set {name} to give it a new value"
    )]
    Forget { name: Name, problem: String },
    #[error("{source}\ncannot remove the staged file {}: {unlink}", path.display())]
    Leftover {
        #[source]
        source: Box<RevokeError>,
        path: PathBuf,
        unlink: io::Error,
    },
    #[error(transparent)]
    Moved(#[from] address::Refused),
    #[error("cannot revoke the token of {name}: {source}")]
    Request {
        name: Name,
        #[source]
        source: RequestError,
    },
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Open(#[from] OpenError),
    #[error(transparent)]
    Publish(#[from] PublishError),
}

impl RevokeError {
    fn unreferenced(name: &Name, plugin: &dyn Plugin) -> Self {
        match plugin.no_reference() {
            Some(NoReference { reason, page }) => Self::Unreferenced {
                name: name.clone(),
                reason,
                page,
            },
            None => Self::NoReference(name.clone()),
        }
    }

    fn discard(self, staged: &Path) -> Self {
        match fs::remove_file(staged) {
            Ok(()) => self,
            Err(unlink) => Self::Leftover {
                source: Box::new(self),
                path: staged.to_owned(),
                unlink,
            },
        }
    }
}

struct SecretFile {
    name: Name,
    path: PathBuf,
    text: String,
}

impl SecretFile {
    fn read(name: Name, path: PathBuf) -> Result<Self, RevokeError> {
        match format::load(&path) {
            Ok(text) => Ok(Self { name, path, text }),
            Err(source) if source.kind() == io::ErrorKind::NotFound => {
                Err(RevokeError::Missing(name))
            }
            Err(source) => Err(RevokeError::Read { path, source }),
        }
    }

    fn lock(&self, root: &Path) -> Result<Lock, RevokeError> {
        let lock = publish::lock(root)?;
        lock.check(&self.path, Some(&self.text))?;
        Ok(lock)
    }

    fn stage(&self, value: &Value, facts: Facts) -> Result<PathBuf, RevokeError> {
        let facts = Facts {
            issuer: facts.issuer.map(Issuer::without_reference),
            ..facts
        };
        let unwritable = |problem: String| RevokeError::Unwritable {
            name: self.name.clone(),
            problem,
        };
        // `open` authenticated these readers, and a revoke never changes them.
        let (_, readers) =
            format::look(&self.text).map_err(|error| unwritable(error.to_string()))?;
        let bound =
            format::value_bound(&self.text).map_err(|error| unwritable(error.to_string()))?;
        let new = format::write(&self.name, value, &facts, bound, &readers, gpg::wrap)
            .map_err(|error| unwritable(error.to_string()))?;
        publish::stage(&self.path, new.as_bytes()).map_err(|error| unwritable(error.to_string()))
    }

    fn install(&self, lock: &Lock, staged: &Path) -> Result<(), RevokeError> {
        let forget = |problem: String| {
            RevokeError::Forget {
                name: self.name.clone(),
                problem,
            }
            .discard(staged)
        };
        lock.check(&self.path, Some(&self.text))
            .map_err(|error| forget(error.to_string()))?;
        fs::rename(staged, &self.path).map_err(|error| forget(error.to_string()))
    }

    fn earlier(&self, current: &Value, admin: &Admin) -> Result<Facts, RevokeError> {
        let file = self
            .path
            .file_name()
            .and_then(OsStr::to_str)
            .expect("a checked secret path ends in a file name of UTF-8");
        let _step = Step::show(format!("Reading the history of {}…", self.name));
        let commits = self.git(&["log", "--diff-filter=d", "--format=%H", "--", file])?;
        for commit in commits.lines() {
            let text = self.git(&["show", &format!("{commit}:./{file}")])?;
            let (value, facts) = admin.open(&text, &self.name)?;
            if value.expose() != current.expose() {
                return Ok(facts);
            }
        }
        Err(RevokeError::NoEarlier(self.name.clone()))
    }

    fn git(&self, args: &[&str]) -> Result<String, RevokeError> {
        let folder = self.path.parent().unwrap_or(Path::new("."));
        let output = Command::new("git")
            .arg("-C")
            .arg(folder)
            .args(args)
            .output()
            .map_err(|source| RevokeError::Git {
                folder: folder.to_owned(),
                source,
            })?;
        if !output.status.success() {
            return Err(RevokeError::GitFailed {
                folder: folder.to_owned(),
                message: issuer::printable(
                    String::from_utf8_lossy(&output.stderr)
                        .lines()
                        .next()
                        .unwrap_or_default(),
                ),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn report(&self, out: &Paint, previous: bool) {
        let name = out.name(self.name.as_str());
        if previous {
            println!(
                "{} Revoked the previous token of {name}",
                out.mark(Mark::Done)
            );
        } else {
            println!("{} Revoked {name}", out.mark(Mark::Done));
            println!(
                "{} get a new value with sauce rotate {name}",
                out.dim("hint:")
            );
        }
    }
}

struct Token {
    record: Issuer,
    plugin: &'static dyn Plugin,
    opened: Opened,
    host: String,
}

impl Token {
    fn find(
        file: &SecretFile,
        record: Option<Issuer>,
        secrets: &BTreeMap<Name, Secret<'_>>,
        secret: &Secret<'_>,
        root: &Path,
        admin: &Admin,
    ) -> Result<Self, RevokeError> {
        let record = record.ok_or_else(|| RevokeError::NoRecord(file.name.clone()))?;
        let plugin = issuer::find(record.r#type()).ok_or_else(|| RevokeError::UnknownType {
            name: file.name.clone(),
            r#type: record.r#type().to_owned(),
        })?;
        if plugin.credential().is_none() {
            return Err(RevokeError::NoCredential {
                name: file.name.clone(),
                r#type: plugin.r#type(),
            });
        }
        let opened = match &secret.definition.issuer {
            Some(declaration) if declaration.r#type == plugin.r#type() => {
                input::open(secrets, root, admin, &file.name)?
            }
            _ => Opened::default(),
        };
        let host = plugin
            .host(&opened.inputs())
            .ok_or_else(|| RevokeError::NoHost(file.name.clone()))?;
        Ok(Self {
            record,
            plugin,
            opened,
            host,
        })
    }
}

pub fn revoke(
    machines: &ReadManifests,
    root: &Path,
    name: &str,
    previous: bool,
    identity: Option<&Path>,
) -> Result<(), RevokeError> {
    let name = name.parse::<Name>()?;
    let secrets = machines.secrets()?;
    let secret = secrets
        .get(&name)
        .ok_or_else(|| RevokeError::NotDeclared(name.clone()))?;
    let say = Say::new(&secrets);
    let path = secret.path(&name, root)?;
    let file = SecretFile::read(name, path)?;
    let admin = Admin::find(identity)?;
    let (value, now) = {
        let _step = Step::show(format!("Opening {}…", file.name));
        admin.open(&file.text, &file.name)?
    };
    let facts = if previous {
        file.earlier(&value, &admin)?
    } else {
        now.clone()
    };

    let Token {
        record,
        plugin,
        opened,
        host,
    } = Token::find(&file, facts.issuer, &secrets, secret, root, &admin)?;
    let inputs = opened.inputs();
    if previous {
        distinct(&host, now.issuer.as_ref(), Some(&record))?;
    }
    let reference = record
        .reference()
        .ok_or_else(|| RevokeError::unreferenced(&file.name, plugin))?;
    let err = &say.err;
    if let Some(moved) = opened.moved(Some(&record))
        && !address::confirm(err, &file.name, &moved, plugin, &host, "revoke")
            .map_err(RevokeError::Prompt)?
    {
        return Err(address::Refused::new(&file.name, &moved, host).into());
    }
    if !previous {
        let (machines, uses) = match secret.machines.as_slice() {
            [machine] => ((*machine).to_owned(), "uses"),
            machines => (machines.join(" and "), "use"),
        };
        eprintln!(
            "{} {machines} {uses} this token. It fails at {} until you rotate and deploy.",
            err.mark(Mark::Warning),
            err.host(plugin, &host)
        );
    }
    let purpose = format!(
        " to {} {}",
        err.paint(Color::Red, "revoke"),
        err.name(file.name.as_str())
    );
    let resolved = Resolved::new(
        err,
        plugin,
        &inputs,
        &host,
        "Revoke",
        &purpose,
        "Enter to cancel",
    )
    .map_err(RevokeError::Prompt)?;
    let credential = match &resolved {
        Resolved::Declared(credential) => *credential,
        Resolved::Asked(credential) => credential,
        Resolved::NoTerminal => return Err(RevokeError::NoCredentialGiven(host)),
        Resolved::Cancelled => {
            say.out.cancelled();
            return Ok(());
        }
    };
    let lock = file.lock(root)?;
    // The record with no `ref` is ready before the request, which cannot be undone.
    let staged = (!previous).then(|| file.stage(&value, now)).transpose()?;
    let request = Request::start(
        err,
        format!(
            "Revoking token {} at {}",
            err.dim(reference),
            err.host(plugin, &host)
        ),
    );
    if let Err(source) = request.end(plugin.revoke(credential, reference, &inputs)) {
        let error = RevokeError::Request {
            name: file.name,
            source,
        };
        return Err(match staged {
            Some(staged) => error.discard(&staged),
            None => error,
        });
    }
    if let Some(staged) = staged {
        file.install(&lock, &staged)?;
    }
    file.report(&say.out, previous);
    Ok(())
}

/// A provider that rolls a token in place leaves the earlier record naming the current token.
fn distinct(host: &str, now: Option<&Issuer>, earlier: Option<&Issuer>) -> Result<(), RevokeError> {
    let (Some(now), Some(earlier)) = (now, earlier) else {
        return Ok(());
    };
    match now.reference() {
        Some(reference)
            if now.r#type() == earlier.r#type() && earlier.reference() == Some(reference) =>
        {
            Err(RevokeError::SameToken {
                host: host.to_owned(),
            })
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use sauce::format::Issuer;

    use super::{RevokeError, distinct};

    fn issuer(r#type: &str, reference: Option<&str>) -> Issuer {
        let issuer = Issuer::new(r#type, [1; 32]).unwrap();
        match reference {
            Some(reference) => issuer.with_reference(reference).unwrap(),
            None => issuer,
        }
    }

    #[test]
    fn an_earlier_value_of_the_same_token_is_not_ended() {
        let host = "api.cloudflare.com";
        let rolled = issuer("cloudflare-token", Some("0123456789abcdef0123456789abcdef"));
        let other = issuer("cloudflare-token", Some("fedcba9876543210fedcba9876543210"));

        assert!(matches!(
            distinct(host, Some(&rolled), Some(&rolled.clone())),
            Err(RevokeError::SameToken { .. })
        ));
        assert!(distinct(host, Some(&rolled), Some(&other)).is_ok());
        assert!(distinct(host, Some(&issuer("cloudflare-token", None)), Some(&rolled)).is_ok());
    }
}
