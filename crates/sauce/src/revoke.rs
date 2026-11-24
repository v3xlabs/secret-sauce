use std::{
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

use sauce::format::{self, Facts, Issuer, Name, NameError, Value};

use crate::{
    check,
    color::Color,
    credential, gpg,
    identity::{Admin, IdentityError, OpenError},
    issuer::{
        self, Plugin, RequestError,
        input::{self, InputError, Opened},
    },
    manifest::{FolderError, ReadManifests, RuleError},
    publish::{self, Lock, PublishError},
    say::{self, Mark, Paint, Request, Say},
    spinner::Step,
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
    /// An error after which the file that sauce staged, which holds the value encrypted, is still next to the file of the secret.
    #[error("{source}\ncannot remove the staged file {}: {unlink}", path.display())]
    Leftover {
        #[source]
        source: Box<RevokeError>,
        path: PathBuf,
        unlink: io::Error,
    },
    #[error(
        "{name} was not sent to {host}: {change}\nhint: run sauce set {name} to record the new address"
    )]
    Moved {
        name: Name,
        host: String,
        change: String,
    },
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
    /// The error for a record with no `ref`, with the reason and the page that the plugin gives when `sauce set` cannot help.
    fn unreferenced(name: &Name, plugin: &dyn Plugin) -> Self {
        match (plugin.no_reference(), plugin.keys_page()) {
            (Some(reason), Some(page)) => Self::Unreferenced {
                name: name.clone(),
                reason,
                page,
            },
            _ => Self::NoReference(name.clone()),
        }
    }
}

/// Revokes the token of `name` at its provider, or with `previous` the token of the latest earlier value in git that differs from the value now.
///
/// The command names one secret, so it asks no question, unless the address of the token changed since it was set.
/// Without `previous` it stages the value with no `ref` in its record before the request, and puts it in place after the request.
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
    let text = load(&path, &name)?;
    let admin = Admin::find(identity)?;
    let (value, now) = {
        let _step = Step::show(format!("Opening {name}…"));
        admin.open(&text, &name)?
    };
    let facts = if previous {
        earlier(&path, &name, &value, &admin)?
    } else {
        now.clone()
    };

    let record = facts
        .issuer
        .ok_or_else(|| RevokeError::NoRecord(name.clone()))?;
    let plugin = plugin_of(&name, &record)?;
    let opened = match &secret.definition.issuer {
        Some(declaration) if declaration.r#type == plugin.r#type() => {
            input::open(&secrets, root, &admin, &name, declaration)?
        }
        _ => Opened::default(),
    };
    let inputs = opened.inputs();
    let host = plugin
        .host(&inputs)
        .ok_or_else(|| RevokeError::NoHost(name.clone()))?;
    if previous {
        distinct(&host, now.issuer.as_ref(), Some(&record))?;
    }
    let reference = record
        .reference()
        .ok_or_else(|| RevokeError::unreferenced(&name, plugin))?;
    let err = &say.err;
    if let Some(moved) = opened.moved(Some(&record))
        && !check::confirm_moved(err, &name, &moved, plugin, &host, "revoke")
            .map_err(RevokeError::Prompt)?
    {
        return Err(RevokeError::Moved {
            change: moved.to_string(),
            name,
            host,
        });
    }
    if !previous {
        warn(err, &secret.machines, plugin, &host);
    }
    let asked = if credential::declared(plugin, &inputs).is_some() {
        None
    } else {
        let Some(asked) = ask_credential(&say, plugin, &host, &name)? else {
            return Ok(());
        };
        Some(asked)
    };
    let credential = asked
        .as_ref()
        .or_else(|| credential::declared(plugin, &inputs))
        .expect("the declaration names a credential, or the user gave one");
    let lock = lock(root, &path, &text)?;
    // The record with no `ref` is ready before the request, which cannot be undone.
    let staged = if previous {
        None
    } else {
        Some(stage(&name, &path, &text, &value, now)?)
    };
    let request = Request::start(
        err,
        format!(
            "Revoking token {} at {}",
            err.dim(reference),
            err.host(plugin, &host)
        ),
    );
    if let Err(source) = request.end(plugin.revoke(credential, reference, &inputs)) {
        let error = RevokeError::Request { name, source };
        return Err(match staged {
            Some(staged) => discard(&staged, error),
            None => error,
        });
    }
    if let Some(staged) = staged {
        install(&lock, &name, &path, &text, &staged)?;
    }
    revoked(&say.out, &name, previous);
    Ok(())
}

/// Prints that the token of `name` was revoked, and for the current token how it gets a new value.
fn revoked(out: &Paint, name: &Name, previous: bool) {
    if previous {
        println!(
            "{} Revoked the previous token of {}",
            out.mark(Mark::Done),
            out.name(name.as_str())
        );
        return;
    }

    println!(
        "{} Revoked {}",
        out.mark(Mark::Done),
        out.name(name.as_str())
    );
    println!(
        "{} get a new value with sauce rotate {}",
        out.dim("hint:"),
        out.name(name.as_str())
    );
}

/// The plugin of the issuer that `record` names, which revokes by API.
fn plugin_of(name: &Name, record: &Issuer) -> Result<&'static dyn Plugin, RevokeError> {
    let plugin = issuer::find(record.r#type()).ok_or_else(|| RevokeError::UnknownType {
        name: name.clone(),
        r#type: record.r#type().to_owned(),
    })?;
    if plugin.credential().is_none() {
        return Err(RevokeError::NoCredential {
            name: name.clone(),
            r#type: plugin.r#type(),
        });
    }
    Ok(plugin)
}

/// Asks for the credential that revokes the token of `name` at `host`, and gives `None` after Enter, which cancels.
fn ask_credential(
    say: &Say,
    plugin: &dyn Plugin,
    host: &str,
    name: &Name,
) -> Result<Option<Value>, RevokeError> {
    let err = &say.err;
    let purpose = format!(
        " to {} {}",
        err.paint(Color::Red, "revoke"),
        err.name(name.as_str())
    );
    let asked = credential::ask(err, plugin, host, "Revoke", &purpose, "Enter to cancel")
        .map_err(RevokeError::Prompt)?;
    if asked.is_none() {
        if !say::terminal() {
            return Err(RevokeError::NoCredentialGiven(host.to_owned()));
        }
        println!(
            "{} Cancelled. Nothing was sent.",
            say.out.mark(Mark::Skipped)
        );
    }
    Ok(asked)
}

/// The text of the file of `name`.
fn load(path: &Path, name: &Name) -> Result<String, RevokeError> {
    format::load(path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            RevokeError::Missing(name.clone())
        } else {
            RevokeError::Read {
                path: path.to_owned(),
                source,
            }
        }
    })
}

/// Takes the lock of the checkout at `root` and checks under it that `path` still holds `text`, before the provider revokes the token.
///
/// The lock holds until the record without the token is written.
fn lock(root: &Path, path: &Path, text: &str) -> Result<Lock, RevokeError> {
    let lock = publish::lock(root)?;
    lock.check(path, Some(text))?;
    Ok(lock)
}

/// Says which machines lose the token, before the request that revokes it.
fn warn(err: &Paint, machines: &[&str], plugin: &dyn Plugin, host: &str) {
    let (machines, uses) = match machines {
        [machine] => ((*machine).to_owned(), "uses"),
        machines => (machines.join(" and "), "use"),
    };
    eprintln!(
        "{} {machines} {uses} this token. It fails at {} until you rotate and deploy.",
        err.mark(Mark::Warning),
        err.host(plugin, host)
    );
}

/// Writes the same value and facts of `name` with no `ref` in its record next to its file, so that no command sends the ID of the revoked token again.
///
/// The new file keeps the readers and the padding step of `text`, so that revoking a token never changes who reads it, which needs `sauce generate`.
fn stage(
    name: &Name,
    path: &Path,
    text: &str,
    value: &Value,
    facts: Facts,
) -> Result<PathBuf, RevokeError> {
    let facts = Facts {
        issuer: facts.issuer.map(Issuer::without_reference),
        ..facts
    };
    let unwritable = |problem: String| RevokeError::Unwritable {
        name: name.clone(),
        problem,
    };
    // `open` authenticated the readers of `text`, so an admin wrote them.
    let (_, readers) = format::look(text).map_err(|error| unwritable(error.to_string()))?;
    let bound = format::value_bound(text).map_err(|error| unwritable(error.to_string()))?;
    let new = format::write(name, value, &facts, bound, &readers, gpg::wrap)
        .map_err(|error| unwritable(error.to_string()))?;
    publish::stage(path, new.as_bytes()).map_err(|error| unwritable(error.to_string()))
}

/// Puts the file that [`stage`] wrote at `staged` in place of the file of `name`, under `lock`, unless the file changed since `text`.
fn install(
    lock: &Lock,
    name: &Name,
    path: &Path,
    text: &str,
    staged: &Path,
) -> Result<(), RevokeError> {
    let forget = |problem: String| {
        discard(
            staged,
            RevokeError::Forget {
                name: name.clone(),
                problem,
            },
        )
    };
    lock.check(path, Some(text))
        .map_err(|error| forget(error.to_string()))?;
    fs::rename(staged, path).map_err(|error| forget(error.to_string()))
}

/// Removes the file that [`stage`] wrote at `staged`, and gives `error` with that path when the removal fails, because the file holds the value.
fn discard(staged: &Path, error: RevokeError) -> RevokeError {
    match fs::remove_file(staged) {
        Ok(()) => error,
        Err(unlink) => RevokeError::Leftover {
            source: Box::new(error),
            path: staged.to_owned(),
            unlink,
        },
    }
}

/// Refuses an earlier record that names the token of the value now, which a provider at `host` that rolls a value in place gives.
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

/// The facts of the latest value of `name` in git that differs from `current`.
fn earlier(path: &Path, name: &Name, current: &Value, admin: &Admin) -> Result<Facts, RevokeError> {
    let folder = path.parent().unwrap_or(Path::new("."));
    let file = path
        .file_name()
        .and_then(OsStr::to_str)
        .expect("a checked secret path ends in a file name of UTF-8");
    let _step = Step::show(format!("Reading the history of {name}…"));
    // `d` leaves out the commit that deleted the file, where it has no text to show.
    let commits = git(
        folder,
        &["log", "--diff-filter=d", "--format=%H", "--", file],
    )?;
    for commit in commits.lines() {
        let text = git(folder, &["show", &format!("{commit}:./{file}")])?;
        let (value, facts) = admin.open(&text, name)?;
        if value.expose() != current.expose() {
            return Ok(facts);
        }
    }
    Err(RevokeError::NoEarlier(name.clone()))
}

/// The output of `git` with `args`, run in `folder`.
fn git(folder: &Path, args: &[&str]) -> Result<String, RevokeError> {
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
