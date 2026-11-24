use std::{
    io,
    path::{Path, PathBuf},
};

use sauce::format::{self, Date, Facts, IssuerReferenceError, Name, NameError, Value};

use crate::{
    address,
    credential::{self, Resolved},
    gpg,
    identity::{Admin, IdentityError, OpenError},
    issuer::{
        self, Declaration, Inputs, NoReference, Plan, Plugin, RequestError,
        input::{self, InputError, Opened as OpenedInputs},
    },
    manifest::{FolderError, Machines, RuleError, Secret},
    publish::{self, Lock, PublishError, Update},
    say::{self, Mark, Request, Say},
    spinner::Step,
};

#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error(transparent)]
    Name(#[from] NameError),
    #[error(transparent)]
    Rule(#[from] RuleError),
    #[error("no machine declares secret {0}")]
    NotDeclared(Name),
    #[error(transparent)]
    Input(#[from] InputError),
    #[error("{0} has no issuer, so there is no token to update")]
    NoIssuer(Name),
    #[error(transparent)]
    Folder(#[from] FolderError),
    #[error("{0} has no value yet\nhint: run sauce set {0}")]
    Missing(Name),
    #[error("cannot read {}: {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{} is not a .sauce.yaml file: {source}", path.display())]
    Parse {
        path: PathBuf,
        #[source]
        source: format::ParseError,
    },
    #[error("the readers of {0} differ from the declaration\nhint: run sauce generate first")]
    Readers(Name),
    #[error(
        "the value of {0} has another padding step than its declaration\nhint: run sauce generate first"
    )]
    Padding(Name),
    #[error(
        "sauce does not know the token ID of {0}, because it was set with no check\nhint: run sauce set {0} and let it check the token"
    )]
    NoReference(Name),
    #[error(
        "sauce does not know the token ID of {name}\n  {reason}\nhint: change or delete it at {page}"
    )]
    Unreferenced {
        name: Name,
        reason: &'static str,
        page: &'static str,
    },
    #[error("cannot ask: {0}")]
    Prompt(#[source] io::Error),
    #[error("nothing was recorded")]
    NotConfirmed,
    #[error("no credential for {0}, and no terminal to ask for one")]
    NoCredential(String),
    #[error(transparent)]
    Moved(#[from] address::Refused),
    #[error("cannot update {name}: {source}\nNothing changed.")]
    Request {
        name: Name,
        #[source]
        source: RequestError,
    },
    /// The update request failed after the provider may have taken it, which changes the settings of the token and keeps its value.
    #[error(
        "cannot update {name}: {source}\nThe settings of the token of {name} may have changed; check it at {page}."
    )]
    Sent {
        name: Name,
        page: String,
        #[source]
        source: Box<RequestError>,
    },
    #[error(
        "the record of {name} has the token ID {reference:?}, which sauce cannot use: {source}"
    )]
    Reference {
        name: Name,
        reference: String,
        #[source]
        source: IssuerReferenceError,
    },
    #[error(
        "{host} changed the token {reference} of {name} to {change}, but the file was not updated: {source}\nhint: run sauce update {name} again to send the same change and save it"
    )]
    Unrecorded {
        name: Name,
        host: String,
        reference: String,
        change: String,
        #[source]
        source: Box<UpdateError>,
    },
    #[error(transparent)]
    Encrypt(#[from] format::WriteError),
    #[error(transparent)]
    Publish(#[from] PublishError),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Open(#[from] OpenError),
}

/// One secret file with an issuer, opened for an update.
struct Opened<'a> {
    name: Name,
    secret: &'a Secret<'a>,
    root: &'a Path,
    path: PathBuf,
    text: String,
    value: Value,
    facts: Facts,
}

impl UpdateError {
    /// The error for a record with no `ref`, with the reason and the page that the plugin gives when `sauce set` cannot help.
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

    /// The error for a failed update request of `name` at `host`, which says that nothing changed only when `source` shows it.
    fn request(name: &Name, plugin: &dyn Plugin, host: &str, source: RequestError) -> Self {
        if source.changed_nothing() {
            return Self::Request {
                name: name.clone(),
                source,
            };
        }
        Self::Sent {
            name: name.clone(),
            page: plugin.keys_page().unwrap_or(host).to_owned(),
            source: Box::new(source),
        }
    }
}

impl Opened<'_> {
    /// Refuses a file that `write` cannot rewrite as it is: readers other than the declared ones, or another padding step.
    fn writable(&self) -> Result<(), UpdateError> {
        let (_, readers) = format::look(&self.text).map_err(|source| UpdateError::Parse {
            path: self.path.clone(),
            source,
        })?;
        let declared = readers
            .iter()
            .all(|reader| self.secret.readers.contains(reader))
            && self
                .secret
                .readers
                .iter()
                .all(|reader| readers.contains(reader));
        if !declared {
            return Err(UpdateError::Readers(self.name.clone()));
        }
        if !format::has_step(&self.text, self.secret.definition.bound(None)).map_err(|source| {
            UpdateError::Parse {
                path: self.path.clone(),
                source,
            }
        })? {
            return Err(UpdateError::Padding(self.name.clone()));
        }
        Ok(())
    }

    /// The file that holds the same value and version with `facts`, after [`Opened::writable`] passed.
    fn seal(&self, facts: &Facts) -> Result<String, UpdateError> {
        let _step = Step::show(format!("Encrypting {}…", self.name));
        Ok(format::write(
            &self.name,
            &self.value,
            facts,
            self.secret.definition.bound(None),
            &self.secret.readers,
            gpg::wrap,
        )?)
    }

    /// Writes the same value and version with `facts` under `lock`, after [`Opened::writable`] passed, unless the file changed since `sauce update` opened it.
    fn write(&self, lock: &Lock, facts: &Facts) -> Result<(), UpdateError> {
        let update = Update {
            path: &self.path,
            read: Some(&self.text),
            text: self.seal(facts)?,
            public: None,
        };
        lock.publish(&[update])?;
        Ok(())
    }

    /// Changes the token that `reference` finds at the provider of `plugin` to `declaration`, and then writes the new record.
    ///
    /// The command names the secret, so it asks no question, unless the address of the token changed since it was set.
    /// With `renew` the token expires `days` from now, and its record takes today as `issued`.
    fn apply(
        &self,
        say: &Say,
        plugin: &dyn Plugin,
        declaration: &Declaration,
        reference: &str,
        opened: &OpenedInputs,
        renew: bool,
    ) -> Result<(), UpdateError> {
        let name = &self.name;
        self.writable()?;
        let inputs = opened.inputs();
        let host = plugin
            .host(&inputs)
            .expect("a plugin that updates in place has a host");
        let err = &say.err;
        if let Some(moved) = opened.moved(self.facts.issuer.as_ref())
            && !address::confirm(err, name, &moved, plugin, &host, "update")
                .map_err(UpdateError::Prompt)?
        {
            return Err(address::Refused::new(name, &moved, host).into());
        }
        let resolved =
            credential::resolve(err, plugin, &inputs, &host, "Update", "", "Enter to cancel")
                .map_err(UpdateError::Prompt)?;
        let credential = match &resolved {
            Resolved::Declared(credential) => *credential,
            Resolved::Asked(credential) => credential,
            Resolved::NoTerminal => return Err(UpdateError::NoCredential(host)),
            Resolved::Cancelled => {
                credential::cancelled(&say.out);
                return Ok(());
            }
        };
        let issuer = declaration
            .record(Some(reference))
            .map(|issuer| issuer.with_inputs(opened.versions()))
            .map_err(|source| UpdateError::Reference {
                name: name.clone(),
                reference: reference.to_owned(),
                source,
            })?;
        // Everything that can fail here fails before the provider changes the token, and the lock holds from the check of the file to its write.
        let lock = publish::lock(self.root)?;
        lock.check(&self.path, Some(&self.text))?;
        self.seal(&Facts {
            issuer: Some(issuer.clone()),
            ..self.facts.clone()
        })?;
        let request = Request::start(
            err,
            format!(
                "Updating {} at {}",
                err.name(name.as_str()),
                err.host(plugin, &host)
            ),
        );
        let expires = request
            .end(plugin.update(credential, reference, name, declaration, renew, &inputs))
            .map_err(|source| UpdateError::request(name, plugin, &host, source))?;
        let facts = Facts {
            issued: if renew {
                Some(Date::today())
            } else {
                self.facts.issued
            },
            expires,
            issuer: Some(issuer),
            ..self.facts.clone()
        };
        self.write(&lock, &facts)
            .map_err(|source| UpdateError::Unrecorded {
                name: name.clone(),
                host: host.clone(),
                reference: reference.to_owned(),
                change: change(renew, expires),
                source: Box::new(source),
            })?;
        let out = &say.out;
        println!(
            "{} Updated {} at {} {}",
            out.mark(Mark::Done),
            out.name(name.as_str()),
            out.host(plugin, &host),
            out.dim("(value unchanged, no deploy needed)")
        );
        Ok(())
    }

    /// Records `declaration` for a value that has no record, such as one from `sauce import`, after a yes on the terminal.
    fn adopt(
        &self,
        say: &Say,
        declaration: &Declaration,
        dry_run: bool,
    ) -> Result<(), UpdateError> {
        let name = &self.name;
        let out = &say.out;
        println!(
            "{} {} has no record of the declaration that its token was made for",
            out.mark(Mark::Warning),
            out.name(name.as_str())
        );
        if dry_run {
            return Ok(());
        }
        self.writable()?;
        let question = format!(
            "Does the token of {} match its declaration now?",
            say.err.name(name.as_str())
        );
        if !say::ask(&say.err, question, false).map_err(UpdateError::Prompt)? {
            return Err(UpdateError::NotConfirmed);
        }
        let issuer = declaration
            .record(None)
            .expect("a record with no ref has no ref to refuse");
        self.write(
            &publish::lock(self.root)?,
            &Facts {
                issuer: Some(issuer),
                ..self.facts.clone()
            },
        )?;
        println!(
            "{} Recorded the declaration of {}",
            out.mark(Mark::Done),
            out.name(name.as_str())
        );
        Ok(())
    }
}

/// Brings the token of `name` to its declaration, by the plan of its plugin, and keeps the value and the version.
///
/// With `dry_run` it prints the plan, sends nothing and writes nothing.
/// A token with no record of its declaration gets one after a yes on the terminal.
pub fn update(
    machines: &Machines,
    root: &Path,
    name: &str,
    dry_run: bool,
    identity: Option<&Path>,
) -> Result<(), UpdateError> {
    let name = name.parse::<Name>()?;
    let secrets = machines.secrets()?;
    let secret = secrets
        .get(&name)
        .ok_or_else(|| UpdateError::NotDeclared(name.clone()))?;
    let declaration = secret
        .definition
        .issuer
        .as_ref()
        .ok_or_else(|| UpdateError::NoIssuer(name.clone()))?;
    let plugin = issuer::find(&declaration.r#type).expect("the manifest check found the plugin");
    let path = secret.path(&name, root)?;
    let text = format::load(&path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            UpdateError::Missing(name.clone())
        } else {
            UpdateError::Read {
                path: path.clone(),
                source,
            }
        }
    })?;
    let admin = Admin::find(identity)?;
    let (value, facts) = {
        let _step = Step::show(format!("Opening {name}…"));
        admin.open(&text, &name)?
    };
    let opened = Opened {
        name,
        secret,
        root,
        path,
        text,
        value,
        facts,
    };
    let name = &opened.name;
    let say = Say::new(&secrets);
    let out = &say.out;

    let Some(record) = &opened.facts.issuer else {
        return opened.adopt(&say, declaration, dry_run);
    };
    let Some(plan) = Plan::decide(record, declaration, &opened.facts) else {
        println!(
            "{} {} is up to date",
            out.mark(Mark::Done),
            out.name(name.as_str())
        );
        return Ok(());
    };
    let renew = match &plan {
        Plan::Api { renew } => {
            let host = plugin
                .host(&Inputs::default())
                .map(|host| format!(" at {}", out.host(plugin, host)))
                .unwrap_or_default();
            println!(
                "{}  {plan}{host} {}",
                out.name(name.as_str()),
                out.dim("(value unchanged)")
            );
            *renew
        }
        Plan::New(reason) => {
            println!(
                "{} {}  requires a new token {}",
                out.mark(Mark::Warning),
                out.name(name.as_str()),
                out.dim(format!("({reason})"))
            );
            println!(
                "{} run sauce set {}",
                out.dim("hint:"),
                out.name(name.as_str())
            );
            return Ok(());
        }
    };
    if dry_run {
        println!("{}", out.dim("Dry run. Nothing was sent."));
        return Ok(());
    }

    let reference = record
        .reference()
        .ok_or_else(|| UpdateError::unreferenced(name, plugin))?;
    let inputs = input::open(&secrets, root, &admin, name)?;
    opened.apply(&say, plugin, declaration, reference, &inputs, renew)
}

/// What `sauce update` changed at the provider, for an error after the change.
fn change(renew: bool, expires: Option<Date>) -> String {
    match (renew, expires) {
        (true, Some(expires)) => format!("the current declaration, with the new expiry {expires}"),
        (true, None) => String::from("the current declaration, with no expiry"),
        (false, _) => String::from("the current declaration, with the expiry it had"),
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use age::x25519::Identity;
    use sauce::format::{Date, Facts, Key, Name, Reader, Value, write};
    use serde_json::json;

    use super::{UpdateError, update};
    use crate::{issuer::Declaration, manifest::Machines};

    fn date(text: &str) -> Date {
        text.parse().unwrap()
    }

    fn facts(issued: Option<&str>, expires: Option<&str>) -> Facts {
        Facts {
            version: 1,
            set: date("2026-11-24"),
            issued: issued.map(date),
            expires: expires.map(date),
            generator: None,
            issuer: None,
            formerly: Vec::new(),
            revoke: false,
        }
    }

    /// Runs `sauce update` of a secret whose file records `old`, with no `ref`, and whose declaration is now `new`, with no terminal to ask for a credential.
    fn update_with_no_ref(
        old: serde_json::Value,
        new: &serde_json::Value,
    ) -> Result<(), UpdateError> {
        let key = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../example/snakeoil/admin.key");
        let identity: Identity = fs::read_to_string(&key)
            .unwrap()
            .lines()
            .find(|line| line.starts_with("AGE-SECRET-KEY-1"))
            .unwrap()
            .parse()
            .unwrap();
        let admin = identity.to_public().to_string();
        let name: Name = "token/acme".parse().unwrap();
        let record = serde_json::from_value::<Declaration>(old)
            .unwrap()
            .record(None)
            .unwrap();
        let text = write(
            &name,
            &Value::from(b"a value".to_vec()),
            &Facts {
                issuer: Some(record),
                ..facts(None, None)
            },
            252,
            &[Reader {
                r#for: "admin".to_owned(),
                key: Key::Age(admin.clone()),
            }],
            |_, _| Ok(Vec::new()),
        )
        .unwrap();
        let root = std::env::temp_dir().join(format!("sauce-update-{}", std::process::id()));
        fs::create_dir_all(root.join("secrets")).unwrap();
        fs::write(root.join("secrets/acme.sauce.yaml"), text).unwrap();
        let machines: Machines = serde_json::from_value(json!({
            "notes": {
                "recipient": admin,
                "adminRecipients": { "age": [admin], "pgp": [] },
                "read": [],
                "secrets": {
                    "token/acme": { "file": "secrets/acme.sauce.yaml", "issuer": new }
                }
            }
        }))
        .unwrap();

        let result = update(&machines, &root, "token/acme", false, Some(&key));

        fs::remove_dir_all(&root).unwrap();
        result
    }

    #[test]
    fn a_record_with_no_ref_is_refused_before_a_credential_is_asked_for() {
        let reasoned = update_with_no_ref(
            json!({ "type": "openrouter-key", "limit": 25, "limit_reset": "monthly" }),
            &json!({ "type": "openrouter-key", "limit": 50, "limit_reset": "monthly" }),
        );
        let plain = update_with_no_ref(
            json!({ "type": "cloudflare-token", "zones": ["023e105f4ecef8ad9ca31a8372d0c353"], "permissions": ["Zone Read", "DNS Write"] }),
            &json!({ "type": "cloudflare-token", "zones": ["023e105f4ecef8ad9ca31a8372d0c353"], "permissions": ["Zone Read"] }),
        );

        assert!(
            matches!(
                &reasoned,
                Err(UpdateError::Unreferenced {
                    page: "https://openrouter.ai/settings/keys",
                    ..
                })
            ),
            "{reasoned:?}"
        );
        assert!(
            matches!(&plain, Err(UpdateError::NoReference(_))),
            "{plain:?}"
        );
    }
}
