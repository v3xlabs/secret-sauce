mod command {
    pub mod check;
    pub mod edit;
    pub mod expire;
    pub mod generate;
    pub mod get;
    pub mod import;
    pub mod list;
    pub mod remove;
    pub mod revoke;
    pub mod rotate;
    pub mod search;
    pub mod set;
    pub mod status;
    pub mod update;
}
mod complete;
mod terminal {
    pub mod address;
    pub mod clipboard;
    pub mod color;
    pub mod credential;
    pub mod readers;
    pub mod say;
    pub mod spinner;
}

use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Args, CommandFactory as _, Parser, Subcommand};
use clap_complete::{CompleteEnv, engine::ArgValueCompleter};
use sauce::{
    format::Date,
    manifest::{self, Machines, ReadError, ReadManifests, cache},
    progress,
};

use crate::{
    command::{
        check, edit, expire, generate,
        get::{self, Out},
        import, list, remove, revoke, rotate, search,
        set::{self, Dates},
        status, update,
    },
    terminal::{say, spinner},
};

/// Keeps the secrets of NixOS machines in git.
#[derive(Parser)]
#[command(name = "sauce", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List every secret that a machine of the flake declares, one row for each secret, and with the private key of an admin mark a secret that needs attention.
    List {
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        identity: Identity,
    },
    /// Create every secret that sauce can make and that has no file, and re-encrypt every file whose readers changed.
    Generate {
        /// Show what would change without writing files or using a private key.
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        identity: Identity,
    },
    /// Give a secret a value from a hidden prompt on a terminal, which asks once before each provider action and names its requests, or from stdin, which sends no request. A value of an unusual shape or longer than its declared bound gets a warning, and only a value longer than 65532 bytes is refused.
    Set {
        #[arg(add = ArgValueCompleter::new(complete::names))]
        name: String,
        /// The date the secret stops working, as YYYY-MM-DD.
        #[arg(long)]
        expires: Option<Date>,
        /// The date a provider issued the secret, as YYYY-MM-DD.
        #[arg(long)]
        issued: Option<Date>,
        /// Approve a change of readers with no question, such as when stdin gives the value.
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        identity: Identity,
    },
    /// Change the date a secret stops working, or clear it, and keep the value.
    Expire {
        #[arg(add = ArgValueCompleter::new(complete::names))]
        name: String,
        /// The new date, as YYYY-MM-DD.
        #[arg(required_unless_present = "clear", conflicts_with = "clear")]
        date: Option<Date>,
        /// Remove the date.
        #[arg(long)]
        clear: bool,
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        identity: Identity,
    },
    /// Make new values for the secrets that match a name or a pattern with `*`, and ask first for a pattern. A provider that makes tokens makes a new one, and the old one works until `sauce revoke --previous`.
    Rotate {
        /// A name, or a pattern where `*` stands for any text, such as 'sso/*'.
        #[arg(add = ArgValueCompleter::new(complete::patterns))]
        pattern: String,
        /// Approve each request that makes or replaces a token with no question, such as with no terminal.
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        identity: Identity,
    },
    /// Delete the .sauce.yaml file of a secret that no machine declares, and ask first on a terminal.
    Remove {
        /// A name, or a quoted pattern where `*` stands for any text, such as 'sso/*'.
        #[arg(add = ArgValueCompleter::new(complete::leftovers))]
        pattern: String,
        /// List the files that would be removed, and remove nothing.
        #[arg(long)]
        dry_run: bool,
        /// Remove with no question, which a command without a terminal needs.
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        source: Source,
    },
    /// List what needs attention, one row for each problem, and with the private key of an admin also expiry and revoke.
    Status {
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        identity: Identity,
    },
    /// Ask the provider of each secret with an issuer whether it takes the value, for the secrets that match a name or a pattern with `*`, and write no file.
    Check {
        /// A name, or a quoted pattern where `*` stands for any text, such as 'github/*'.
        #[arg(default_value = "*", add = ArgValueCompleter::new(complete::patterns))]
        pattern: String,
        /// Send each value with no question, which a command without a terminal needs.
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        identity: Identity,
    },
    /// Bring the token of a secret to a changed issuer declaration, in place where the provider allows it, and keep its value.
    Update {
        #[arg(add = ArgValueCompleter::new(complete::names))]
        name: String,
        /// Print the plan, and send and write nothing.
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        identity: Identity,
    },
    /// Revoke the token of a secret at its provider for good, and keep the value with no token ID in its record.
    Revoke {
        #[arg(add = ArgValueCompleter::new(complete::names))]
        name: String,
        /// Revoke the token of the latest earlier value in git, such as after `sauce rotate` and a deploy.
        #[arg(long)]
        previous: bool,
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        identity: Identity,
    },
    /// Open the secrets that match a name or a pattern in one YAML buffer in $EDITOR, and encrypt the values that changed.
    Edit {
        /// A name, or a quoted pattern where `*` stands for any text, such as 'sso/*'.
        #[arg(add = ArgValueCompleter::new(complete::patterns))]
        pattern: String,
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        identity: Identity,
    },
    /// Write the secrets that a mapping file names from a sops file, each for the readers that the machines declare, and never overwrite a .sauce.yaml file. It sends no request to a provider, and a value of an unusual shape gets a warning on stderr.
    Import {
        /// The sops file, which `sops decrypt` on PATH opens with your sops key.
        sops: PathBuf,
        /// A JSON object from each top-level key of the sops file to the name of a secret.
        mapping: PathBuf,
        /// Check every mapped key and list what sauce would write, and write nothing.
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        source: Source,
    },
    /// Pick a secret from a fuzzy list on the terminal and print its name, or print the names that hold TEXT with no terminal.
    Search {
        /// The text to start the search with.
        text: Option<String>,
        #[command(flatten)]
        source: Source,
    },
    /// Show facts about one secret. Use --copy or --print to request the value.
    Get {
        /// The exact name of the secret.
        #[arg(add = ArgValueCompleter::new(complete::names))]
        name: String,
        /// Write the value to stdout, and nothing else.
        #[arg(long, conflicts_with = "copy")]
        print: bool,
        /// Put the value on the clipboard, and take it off again after 30 seconds.
        #[arg(long)]
        copy: bool,
        #[command(flatten)]
        source: Source,
        #[command(flatten)]
        identity: Identity,
    },
}

#[derive(Args)]
struct Identity {
    /// The age identity file of an admin.
    /// Without it, sauce reads `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE`, the command `SOPS_AGE_KEY_CMD`, and then `sops/age/keys.txt` in `XDG_CONFIG_HOME` or `~/.config`, and uses the first that is set.
    /// An empty `SOPS_AGE_KEY` or `SOPS_AGE_KEY_CMD` counts as not set, and a relative `XDG_CONFIG_HOME` is ignored.
    #[arg(long = "identity", env = "SAUCE_IDENTITY")]
    file: Option<PathBuf>,
}

#[derive(Args)]
struct Source {
    /// The folder of the flake.
    #[arg(long, default_value = ".")]
    flake: PathBuf,
    /// Read the manifests from this JSON file in place of `nix eval`.
    #[arg(long)]
    manifest: Option<PathBuf>,
}

impl Source {
    fn load<T: From<Machines>>(
        &self,
        evaluate: fn(&Path) -> Result<T, ReadError>,
    ) -> Result<(T, PathBuf), ReadError> {
        let flake = fs::canonicalize(&self.flake).map_err(|source| ReadError::File {
            path: self.flake.clone(),
            source,
        })?;
        let machines = match &self.manifest {
            Some(file) => Machines::read(file)?.into(),
            None => evaluate(&flake)?,
        };
        Ok((machines, manifest::source_root(&flake).to_owned()))
    }

    fn load_read(&self) -> Result<(ReadManifests, PathBuf), ReadError> {
        let (manifests, root) = self.load(cache::load)?;
        if let Some(failures) = manifests.failures() {
            eprintln!("warning: incomplete manifest\n{failures}");
        }
        Ok((manifests, root))
    }
}

fn main() -> ExitCode {
    progress::draw_with(spinner::draw);
    CompleteEnv::with_factory(Cli::command)
        .var(complete::VARIABLE)
        .complete();
    match run(Cli::parse().command) {
        Ok(exit) => exit,
        Err(error) => {
            say::error(&*error);
            ExitCode::FAILURE
        }
    }
}

fn manifest_exit(machines: &ReadManifests) -> ExitCode {
    if machines.failures().is_some() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one match arm for each command, and each arm is a few lines"
)]
fn run(command: Command) -> Result<ExitCode, Box<dyn Error>> {
    match command {
        Command::List { source, identity } => {
            let (machines, root) = source.load_read()?;
            list::list(&machines, &root, identity.file.as_deref())?;
            return Ok(manifest_exit(&machines));
        }
        Command::Generate {
            source,
            identity,
            dry_run,
        } => {
            let evaluate = if dry_run {
                Machines::eval_read_only
            } else {
                Machines::eval
            };
            let (machines, root) = source.load(evaluate)?;
            Ok(generate::generate(
                &machines,
                &root,
                identity.file.as_deref(),
                dry_run,
            )?)
        }
        Command::Set {
            name,
            expires,
            issued,
            yes,
            source,
            identity,
        } => {
            let (machines, root) = source.load(Machines::eval)?;
            let dates = Dates { issued, expires };
            set::set(
                &machines,
                &root,
                &name,
                dates,
                identity.file.as_deref(),
                set::Choices {
                    yes,
                    create: false,
                    header_shown: false,
                },
            )?;
            Ok(())
        }
        Command::Expire {
            name,
            date,
            source,
            identity,
            ..
        } => {
            let (machines, root) = source.load(Machines::eval)?;
            Ok(expire::expire(
                &machines,
                &root,
                &name,
                date,
                identity.file.as_deref(),
            )?)
        }
        Command::Import {
            sops,
            mapping,
            dry_run,
            source,
        } => {
            let (machines, root) = source.load(Machines::eval)?;
            Ok(import::import(&machines, &root, &sops, &mapping, dry_run)?)
        }
        Command::Rotate {
            pattern,
            yes,
            source,
            identity,
        } => {
            let (machines, root) = source.load(Machines::eval)?;
            Ok(rotate::rotate(
                &machines,
                &root,
                &pattern,
                identity.file.as_deref(),
                yes,
            )?)
        }
        Command::Remove {
            pattern,
            dry_run,
            yes,
            source,
        } => {
            let evaluate = if dry_run {
                Machines::eval_read_only
            } else {
                Machines::eval
            };
            let (machines, root) = source.load(evaluate)?;
            Ok(remove::remove(&machines, &root, &pattern, dry_run, yes)?)
        }
        Command::Status { source, identity } => {
            let (machines, root) = source.load_read()?;
            status::status(&machines, &root, identity.file.as_deref())?;
            return Ok(manifest_exit(&machines));
        }
        Command::Check {
            pattern,
            yes,
            source,
            identity,
        } => {
            let (machines, root) = source.load_read()?;
            check::check(&machines, &root, &pattern, identity.file.as_deref(), yes)?;
            return Ok(manifest_exit(&machines));
        }
        Command::Update {
            name,
            dry_run,
            source,
            identity,
        } => {
            let evaluate = if dry_run {
                Machines::eval_read_only
            } else {
                Machines::eval
            };
            let (machines, root) = source.load(evaluate)?;
            Ok(update::update(
                &machines,
                &root,
                &name,
                dry_run,
                identity.file.as_deref(),
            )?)
        }
        Command::Revoke {
            name,
            previous,
            source,
            identity,
        } => {
            let (machines, root) = source.load_read()?;
            revoke::revoke(&machines, &root, &name, previous, identity.file.as_deref())?;
            return Ok(manifest_exit(&machines));
        }
        Command::Edit {
            pattern,
            source,
            identity,
        } => {
            let (machines, root) = source.load(Machines::eval)?;
            Ok(edit::edit(
                &machines,
                &root,
                &pattern,
                identity.file.as_deref(),
            )?)
        }
        Command::Search { text, source } => {
            let (machines, _) = source.load_read()?;
            Ok(search::search(&machines, text.as_deref())?)
        }
        Command::Get {
            name,
            print,
            copy,
            source,
            identity,
        } => {
            let (machines, root) = source.load_read()?;
            let out = match (print, copy) {
                (true, _) => Out::Print,
                (false, true) => Out::Copy,
                (false, false) => Out::Facts,
            };
            Ok(get::get(
                &machines,
                &root,
                &name,
                out,
                identity.file.as_deref(),
            )?)
        }
    }
    .map(|()| ExitCode::SUCCESS)
}
