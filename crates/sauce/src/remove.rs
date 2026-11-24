use std::{
    fmt, fs,
    io::{self, BufRead as _, IsTerminal as _, Write as _},
    path::{Path, PathBuf},
};

use sauce::format::{self, Name, NameError};
use sha2::{Digest as _, Sha256};

use crate::{
    files::{declared_files, sauce_files},
    manifest::{FolderError, Machines, RuleError, checked_path},
    publish::{self, PublishError},
    rotate::matches,
};

#[derive(Debug, thiserror::Error)]
pub enum RemoveError {
    #[error(transparent)]
    Name(#[from] NameError),
    #[error(transparent)]
    Rule(#[from] RuleError),
    #[error("{name} is declared by {machines}, and its declaration goes first")]
    Declared { name: Name, machines: String },
    #[error("no .sauce.yaml file of a secret that no machine declares matches {0}")]
    NoMatch(String),
    #[error(transparent)]
    Folder(#[from] FolderError),
    #[error("sauce remove asks on a terminal; use `--yes` to remove with no question")]
    NotInteractive,
    #[error("cannot ask: {0}")]
    Prompt(#[source] io::Error),
    #[error("cannot write the list of removed files, which are {}: {source}", removed.join(", "))]
    Output {
        removed: Vec<String>,
        #[source]
        source: io::Error,
    },
    #[error("{0} is not the file that sauce listed")]
    Changed(Name),
    #[error("sauce stopped at {at}: {cause}; {}", already_removed(removed))]
    Stopped {
        at: String,
        removed: Vec<String>,
        #[source]
        cause: Box<RemoveError>,
    },
    #[error("nothing was removed")]
    NotConfirmed,
    #[error("cannot remove {}: {source}", path.display())]
    Remove {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Lock(#[from] PublishError),
}

struct Leftover {
    name: Name,
    path: PathBuf,
    shown: String,
    /// The SHA-256 of the text of the file when `sauce remove` listed it.
    digest: [u8; 32],
}

impl Leftover {
    fn file(&self, root: &Path) -> &Path {
        self.path.strip_prefix(root).unwrap_or(&self.path)
    }

    fn label(&self) -> String {
        format!("{} ({})", self.name, self.shown)
    }

    /// Under the lock of [`publish::lock`], checks the folders, then that the file still holds the text that was listed, then the folders again, and deletes the file right after.
    /// A folder swapped after the last check is the limit that `checked_path` names.
    fn delete(&self, root: &Path) -> Result<(), RemoveError> {
        let _lock = publish::lock(root)?;
        checked_path(&self.name, self.file(root), root)?;
        let same = fs::symlink_metadata(&self.path).is_ok_and(|metadata| metadata.is_file())
            && format::load(&self.path)
                .is_ok_and(|text| <[u8; 32]>::from(Sha256::digest(text)) == self.digest);
        if !same {
            return Err(RemoveError::Changed(self.name.clone()));
        }
        checked_path(&self.name, self.file(root), root)?;
        fs::remove_file(&self.path).map_err(|source| RemoveError::Remove {
            path: self.path.clone(),
            source,
        })
    }
}

/// It needs no private key, because it reads only the name in the file.
pub fn remove(
    machines: &Machines,
    root: &Path,
    pattern: &str,
    dry_run: bool,
    yes: bool,
) -> Result<(), RemoveError> {
    let secrets = machines.secrets()?;
    if pattern.contains('*') {
        for (name, secret) in &secrets {
            if matches(pattern, name.as_str()) {
                println!(
                    "skipped {name}, because it is declared by {}",
                    secret.machines.join(", ")
                );
            }
        }
    } else {
        let name = pattern.parse::<Name>()?;
        if let Some(secret) = secrets.get(&name) {
            return Err(RemoveError::Declared {
                name,
                machines: secret.machines.join(", "),
            });
        }
    }

    let declared = declared_files(&secrets, root);
    let mut unreadable = Vec::new();
    let files = sauce_files(root, None, &mut unreadable);
    for (folder, error) in &unreadable {
        eprintln!(
            "warning: cannot read {}, so a file in it is not listed: {error}",
            folder.display()
        );
    }
    let mut leftovers = Vec::new();
    for path in files.into_iter().filter(|path| !declared.contains(path)) {
        let Ok(text) = format::load(&path) else {
            continue;
        };
        let Ok((name, _)) = format::look(&text) else {
            continue;
        };
        if !matches(pattern, name.as_str()) || secrets.contains_key(&name) {
            continue;
        }
        let file = path.strip_prefix(root).unwrap_or(&path);
        leftovers.push(Leftover {
            path: checked_path(&name, file, root)?,
            shown: file.display().to_string(),
            name,
            digest: Sha256::digest(&text).into(),
        });
    }
    if leftovers.is_empty() {
        return Err(RemoveError::NoMatch(pattern.to_owned()));
    }
    leftovers.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.path.cmp(&b.path)));

    if dry_run {
        for leftover in &leftovers {
            println!("would remove {} ({})", leftover.name, leftover.shown);
        }
        return Ok(());
    }
    if !yes {
        if !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
            return Err(RemoveError::NotInteractive);
        }
        let items = leftovers.iter().map(Leftover::label);
        if !confirm("These files get removed:", items, "Remove them?")
            .map_err(RemoveError::Prompt)?
        {
            return Err(RemoveError::NotConfirmed);
        }
    }
    let mut removed = Vec::new();
    for leftover in &leftovers {
        if let Err(cause) = leftover.delete(root) {
            return Err(RemoveError::Stopped {
                at: leftover.label(),
                removed,
                cause: Box::new(cause),
            });
        }
        removed.push(leftover.label());
    }
    let mut stdout = io::stdout().lock();
    let failure = removed
        .iter()
        .find_map(|label| writeln!(stdout, "removed {label}").err());
    if let Some(source) = failure {
        return Err(RemoveError::Output { removed, source });
    }
    Ok(())
}

fn already_removed(removed: &[String]) -> String {
    if removed.is_empty() {
        String::from("nothing was removed")
    } else {
        format!("it had removed {}", removed.join(", "))
    }
}

fn confirm(
    intro: &str,
    items: impl IntoIterator<Item = impl fmt::Display>,
    question: &str,
) -> io::Result<bool> {
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "{intro}")?;
    for item in items {
        writeln!(stderr, "  {item}")?;
    }
    write!(stderr, "{question} [y/N] ")?;
    stderr.flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    Ok(answer.trim() == "y")
}
