use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
};

use sauce::{
    format::{self, Date, Facts, Name, NameError, Value},
    identity::{Admin, IdentityError, OpenError},
    issuer::{
        self, Check, Inputs, Plugin,
        input::{self, Opened},
    },
    manifest::{FolderError, ReadManifests, RuleError, Secret},
    progress::Step,
};

use crate::{
    command::rotate,
    terminal::{
        address,
        color::Color,
        say::{self, Mark, Paint, Request, Say},
    },
};

#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    #[error(transparent)]
    Name(#[from] NameError),
    #[error(transparent)]
    Rule(#[from] RuleError),
    #[error("no machine declares secret {0}")]
    NotDeclared(Name),
    #[error("{0} has no issuer, and sauce checks only tokens with an issuer")]
    NoIssuer(Name),
    #[error("{name} is a {type} token, and sauce cannot check this type")]
    NoCheck { name: Name, r#type: &'static str },
    #[error("no token that sauce can check matches {0}")]
    NoMatch(String),
    #[error(
        "no terminal to confirm sending tokens to providers\nhint: add --yes to send them without a question"
    )]
    NoTerminal,
    #[error(transparent)]
    Folder(#[from] FolderError),
    #[error("cannot read {}: {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot ask on the terminal: {0}")]
    Prompt(#[source] io::Error),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Open(#[from] OpenError),
    #[error("{failed} of {checked} tokens did not pass the check{}", CheckError::hint(.fixes))]
    Failed {
        failed: usize,
        checked: usize,
        fixes: Vec<Name>,
    },
}

impl CheckError {
    fn hint(fixes: &[Name]) -> String {
        if fixes.is_empty() {
            return String::new();
        }
        let commands: Vec<String> = fixes
            .iter()
            .map(|name| format!("sauce set {name}"))
            .collect();
        format!("\nhint: run {}", commands.join(" and "))
    }
}

struct Target<'a> {
    name: &'a Name,
    plugin: &'static dyn Plugin,
    host: Option<String>,
    state: State,
}

enum State {
    Ready {
        value: Value,
        facts: Box<Facts>,
        opened: Opened,
    },
    Failed {
        reason: String,
        set_fixes: bool,
    },
}

enum Outcome {
    Works {
        expires: Option<Date>,
        file: Option<String>,
    },
    Rejected,
    Failed {
        reason: String,
        set_fixes: bool,
    },
}

impl<'a> Target<'a> {
    fn open(
        secrets: &BTreeMap<Name, Secret<'_>>,
        root: &Path,
        admin: &Admin,
        name: &'a Name,
        secret: &Secret<'_>,
        plugin: &'static dyn Plugin,
    ) -> Result<Self, CheckError> {
        let fixed_host = plugin.host(&Inputs::default());
        let failed = |host, reason, set_fixes| Self {
            name,
            plugin,
            host,
            state: State::Failed { reason, set_fixes },
        };
        let path = secret.path(name, root)?;
        let text = match format::load(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(failed(fixed_host, String::from("no value"), true));
            }
            Err(source) => return Err(CheckError::Read { path, source }),
        };
        let opened = match input::open_urls(secrets, root, admin, name) {
            Ok(opened) => opened,
            Err(error) => return Ok(failed(fixed_host, error.to_string(), false)),
        };
        let Some(host) = plugin.host(&opened.inputs()) else {
            return Ok(failed(
                None,
                String::from("not sent, no provider address"),
                false,
            ));
        };
        let (value, facts) = {
            let _step = Step::show(format!("Opening {name}…"));
            admin.open(&text, name)?
        };
        if let Err(problem) = plugin.inspect(&value) {
            return Ok(failed(
                Some(host),
                format!("not sent, the value {problem}"),
                true,
            ));
        }
        Ok(Self {
            name,
            plugin,
            host: Some(host),
            state: State::Ready {
                value,
                facts: Box::new(facts),
                opened,
            },
        })
    }

    fn confirm_address(&mut self, err: &Paint, glob: bool) -> Result<(), CheckError> {
        let State::Ready { facts, opened, .. } = &self.state else {
            return Ok(());
        };
        let Some(moved) = opened.moved(facts.issuer.as_ref()) else {
            return Ok(());
        };
        let host = self.host.as_deref().expect("a ready target has a host");
        let confirmed = !glob
            && address::confirm(err, self.name, &moved, self.plugin, host, "check")
                .map_err(CheckError::Prompt)?;
        if !confirmed {
            self.state = State::Failed {
                reason: format!("not sent, {moved}"),
                set_fixes: true,
            };
        }
        Ok(())
    }

    fn ask(targets: &[Self], err: &Paint) -> io::Result<bool> {
        let ready: Vec<&Self> = targets
            .iter()
            .filter(|target| matches!(target.state, State::Ready { .. }))
            .collect();
        let mut hosts: Vec<String> = Vec::new();
        for target in &ready {
            let host = target.host.as_deref().unwrap_or_default();
            let shown = err.host(target.plugin, host).to_string();
            if !hosts.contains(&shown) {
                hosts.push(shown);
            }
        }
        let last = hosts.pop().unwrap_or_default();
        let hosts = if hosts.is_empty() {
            last
        } else {
            format!(
                "{} {} {last}",
                hosts.join(&err.dim(", ").to_string()),
                err.dim("and")
            )
        };
        let count = match ready.len() {
            1 => String::from("1 token goes to"),
            count => format!("{count} tokens go to"),
        };
        eprintln!("  {} {hosts}", err.dim(count));
        say::ask(err, "Send them to check them?", false)
    }

    fn send(&self, say: &Say, glob: bool) -> Outcome {
        let (value, facts, opened) = match &self.state {
            State::Ready {
                value,
                facts,
                opened,
            } => (value, facts, opened),
            State::Failed { reason, set_fixes } => {
                return Outcome::Failed {
                    reason: reason.clone(),
                    set_fixes: *set_fixes,
                };
            }
        };
        let name = self.name;
        let plugin = self.plugin;
        let host = self.host.as_deref().expect("a ready target has a host");
        let inputs = opened.inputs();
        let err = &say.err;
        let reply = if glob {
            let _step = Step::show(format!("Checking {name} at {host}…"));
            plugin.check(value, &inputs)
        } else {
            let request = Request::start(
                err,
                format!(
                    "Checking {} at {}",
                    err.name(name.as_str()),
                    err.host(plugin, host)
                ),
            );
            let reply = plugin.check(value, &inputs);
            match &reply {
                Ok(Check::Works { .. }) => request.done(),
                Ok(Check::Refused) => request.rejected(),
                Err(error) => request.fail(error),
            }
            reply
        };
        match reply {
            Ok(Check::Works { expires, .. }) => Outcome::Works {
                expires,
                file: expires
                    .is_some_and(|expires| facts.expires != Some(expires))
                    .then(|| {
                        facts
                            .expires
                            .map_or_else(|| String::from("no expiry"), |date| date.to_string())
                    }),
            },
            Ok(Check::Refused) => Outcome::Rejected,
            Err(error) => Outcome::Failed {
                reason: format!("failed, {error}"),
                set_fixes: false,
            },
        }
    }

    fn report(
        &self,
        out: &Paint,
        outcome: &Outcome,
        glob: bool,
        (name_width, host_width): (usize, usize),
    ) {
        let (mark, result) = match outcome {
            Outcome::Works { expires, .. } => (
                Mark::Done,
                format!(
                    "works{}",
                    expires
                        .map(|expires| out.dim(format!(", expires {expires}")).to_string())
                        .unwrap_or_default()
                ),
            ),
            Outcome::Rejected => (Mark::Failed, out.paint(Color::Red, "rejected").to_string()),
            Outcome::Failed { reason, .. } => {
                let (word, rest) = reason.split_once(", ").unwrap_or((reason, ""));
                let rest = if rest.is_empty() {
                    String::new()
                } else {
                    out.dim(format!(", {rest}")).to_string()
                };
                (
                    Mark::Failed,
                    format!("{}{rest}", out.paint(Color::Red, word)),
                )
            }
        };
        let name = self.name.as_str();
        if glob {
            let host = self.host.as_deref().unwrap_or_default();
            println!(
                "{} {}{:name_pad$}  {}{:host_pad$}  {result}",
                out.mark(mark),
                out.name(name),
                "",
                out.host(self.plugin, host),
                "",
                name_pad = name_width - name.len(),
                host_pad = host_width - host.len(),
            );
        } else {
            println!("{} {} {result}", out.mark(mark), out.name(name));
        }
        if let Outcome::Works {
            expires: Some(expires),
            file: Some(file),
        } = outcome
        {
            println!(
                "  {}",
                out.dim(format!(
                    "the file says {file}; run sauce expire {name} {expires}"
                ))
            );
        }
    }
}

pub fn check(
    machines: &ReadManifests,
    root: &Path,
    pattern: &str,
    identity: Option<&Path>,
    yes: bool,
) -> Result<(), CheckError> {
    let secrets = machines.secrets()?;
    let say = Say::new(&secrets);
    let glob = rotate::Pattern::new(pattern).is_glob();
    let mut found = Vec::new();
    if glob {
        for (name, secret) in &secrets {
            if let Some(plugin) =
                plugin(secret).filter(|_| rotate::Pattern::new(pattern).matches(name.as_str()))
                && plugin.checks()
            {
                found.push((name, secret, plugin));
            }
        }
        if found.is_empty() {
            return Err(CheckError::NoMatch(pattern.to_owned()));
        }
    } else {
        let name = pattern.parse::<Name>()?;
        let (name, secret) = secrets
            .get_key_value(&name)
            .ok_or(CheckError::NotDeclared(name))?;
        let plugin = plugin(secret).ok_or_else(|| CheckError::NoIssuer(name.clone()))?;
        if !plugin.checks() {
            return Err(CheckError::NoCheck {
                name: name.clone(),
                r#type: plugin.r#type(),
            });
        }
        found.push((name, secret, plugin));
    }

    let admin = Admin::find(identity)?;
    let mut targets = Vec::new();
    for &(name, secret, plugin) in &found {
        targets.push(Target::open(&secrets, root, &admin, name, secret, plugin)?);
    }
    for target in &mut targets {
        target.confirm_address(&say.err, glob)?;
    }
    let sendable = targets
        .iter()
        .any(|target| matches!(target.state, State::Ready { .. }));
    if glob && !yes && sendable {
        if !say::terminal() {
            return Err(CheckError::NoTerminal);
        }
        if !Target::ask(&targets, &say.err).map_err(CheckError::Prompt)? {
            println!("{} Nothing was sent.", say.out.mark(Mark::Skipped));
            return Ok(());
        }
    }

    let widths = (
        targets
            .iter()
            .map(|target| target.name.as_str().len())
            .max()
            .unwrap_or(0),
        targets
            .iter()
            .filter_map(|target| target.host.as_ref())
            .map(String::len)
            .max()
            .unwrap_or(0),
    );
    let mut fixes = Vec::new();
    let mut failed = 0;
    for target in &targets {
        let outcome = target.send(&say, glob);
        let passed = matches!(outcome, Outcome::Works { .. });
        if !passed {
            failed += 1;
        }
        if matches!(
            outcome,
            Outcome::Rejected
                | Outcome::Failed {
                    set_fixes: true,
                    ..
                }
        ) {
            fixes.push(target.name.clone());
        }
        target.report(&say.out, &outcome, glob, widths);
    }
    if failed > 0 {
        return Err(CheckError::Failed {
            failed,
            checked: targets.len(),
            fixes,
        });
    }
    Ok(())
}
fn plugin(secret: &Secret<'_>) -> Option<&'static dyn Plugin> {
    let declaration = secret.definition.issuer.as_ref()?;
    Some(issuer::find(&declaration.r#type).expect("the manifest check found the plugin"))
}
