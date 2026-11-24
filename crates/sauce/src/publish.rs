//! Puts the new files of secrets in place, one writer at a time in a repository.

use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    os::unix::{ffi::OsStrExt as _, fs::symlink},
    path::{Path, PathBuf},
};

use rand::{RngCore as _, rngs::OsRng};
use sauce::format;

/// The file in the folder of the flake that writers lock, which `sauce` makes when it is missing and never removes.
///
/// Every writer of every version of `sauce` must lock this same name, or two of them can write at once, so the name never changes.
const LOCK_FILE: &str = ".sauce.lock";

#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    #[error("cannot write {}: {source}", path.display())]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot open the lock file {} for writing and lock it: {source}; sauce writes a checkout as one user at a time", path.display())]
    Lock {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot read {}: {source}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{} changed after sauce read it, and nothing was written", path.display())]
    Changed { path: PathBuf },
    #[error(
        "cannot write {}: {source}, and sauce could not put back {}",
        path.display(),
        unrestored.join("; ")
    )]
    Unrestored {
        path: PathBuf,
        #[source]
        source: io::Error,
        /// Each file that keeps its new text, with where its old text is and why it stayed.
        unrestored: Vec<String>,
    },
}

/// The new text of the file of one secret.
pub struct Update<'a> {
    pub path: &'a Path,
    /// The text of the file when the writer read it, and `None` when there was no file.
    pub read: Option<&'a str>,
    pub text: String,
    /// The text of the `.pub` file of a key pair, which changes together with `path`.
    pub public: Option<String>,
}

/// The lock of [`lock`] on a checkout, which holds until it drops.
pub struct Lock {
    _file: File,
}

/// How [`swap`] put a staged file in place.
enum Swapped {
    /// A new file, which a rollback removes.
    Created,
    /// A rename over the entry that was there, which a rollback puts back.
    Replaced(Old),
}

/// The entry that a rename replaced, as a rollback puts it back.
enum Old {
    /// The bytes of a file.
    File(Vec<u8>),
    /// The target of a symbolic link.
    Link(PathBuf),
}

impl Update<'_> {
    /// Fails when the file no longer holds the text that the writer read.
    fn check(&self) -> Result<(), PublishError> {
        unchanged(self.path, self.read)
    }
}

impl Lock {
    /// Fails when the file at `path` no longer holds `read`, the text that the writer read, and `None` for a file that was absent.
    ///
    /// A writer that is about to change something outside the checkout, such as a token at a provider, checks its file here first, so that the change and the write happen under one lock.
    #[expect(
        clippy::unused_self,
        reason = "the receiver shows that the caller holds the lock"
    )]
    pub fn check(&self, path: &Path, read: Option<&str>) -> Result<(), PublishError> {
        unchanged(path, read)
    }

    /// Writes every update, or none of them, under this lock.
    ///
    /// It checks that no file changed since its writer read it, and then renames the new files in place.
    /// A failed rename puts back every file that this call already replaced, so a key pair and its public key change together.
    #[expect(
        clippy::unused_self,
        reason = "the receiver shows that the caller holds the lock"
    )]
    pub fn publish(&self, updates: &[Update<'_>]) -> Result<(), PublishError> {
        updates.iter().try_for_each(Update::check)?;
        replace(stage_all(updates)?)
    }
}

/// Writes every update, or none of them, under the lock of [`lock`], with [`Lock::publish`].
pub fn publish(root: &Path, updates: &[Update<'_>]) -> Result<(), PublishError> {
    // With nothing to write, a read-only checkout stays as it is and gets no lock file.
    if updates.is_empty() {
        return Ok(());
    }
    lock(root)?.publish(updates)
}

/// Takes an exclusive lock on [`LOCK_FILE`] in the folder `root`, which holds until the [`Lock`] drops, so that one `sauce` at a time puts files in place.
///
/// The file opens for writing, because `flock` on NFS is a write lock that a read-only descriptor cannot take.
/// One user at a time writes a checkout, so a lock file that this user cannot write stops the write.
pub fn lock(root: &Path) -> Result<Lock, PublishError> {
    let path = root.join(LOCK_FILE);
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .and_then(|file| file.lock().map(|()| Lock { _file: file }))
        .map_err(|source| PublishError::Lock { path, source })
}

/// Fails when the file at `path` no longer holds `read`.
fn unchanged(path: &Path, read: Option<&str>) -> Result<(), PublishError> {
    let found = match format::load(path) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(PublishError::Read {
                path: path.to_owned(),
                source,
            });
        }
    };
    if found.as_deref() == read {
        Ok(())
    } else {
        Err(PublishError::Changed {
            path: path.to_owned(),
        })
    }
}

/// The `.pub` file next to the file of a key pair.
pub fn public_path(path: &Path) -> PathBuf {
    let mut path = path.with_extension("");
    path.set_extension("pub");
    path
}

/// Writes the text for `path` to a new file with a random name next to it, which a rename or a hard link then puts in place.
///
/// The file is created exclusively, so a file or symbolic link that is already at that name, maybe the staged file of another writer, stays as it is.
pub fn stage(path: &Path, text: &[u8]) -> io::Result<PathBuf> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = sibling(path, "new")?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    if let Err(error) = file.write_all(text) {
        // The file has only part of the text, and nothing links to it yet.
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(temporary)
}

/// Stages the files of every update, the `.pub` file of a key pair first, and gives each staged file with the file it replaces and whether that file must not exist.
fn stage_all(updates: &[Update<'_>]) -> Result<Vec<(PathBuf, PathBuf, bool)>, PublishError> {
    let mut staged = Vec::with_capacity(updates.len());
    let files = updates.iter().flat_map(|update| {
        let public = update
            .public
            .as_deref()
            .map(|text| (public_path(update.path), text, false));
        public.into_iter().chain([(
            update.path.to_owned(),
            update.text.as_str(),
            update.read.is_none(),
        )])
    });
    for (path, text, new) in files {
        match stage(&path, text.as_bytes()) {
            Ok(temporary) => staged.push((temporary, path, new)),
            Err(source) => {
                remove(staged.into_iter().map(|(temporary, ..)| temporary));
                return Err(PublishError::Write { path, source });
            }
        }
    }
    Ok(staged)
}

/// Puts each staged file in place, and after a failure puts back every file that it replaced.
fn replace(staged: Vec<(PathBuf, PathBuf, bool)>) -> Result<(), PublishError> {
    let mut replaced: Vec<(PathBuf, Swapped)> = Vec::with_capacity(staged.len());
    let mut files = staged.into_iter();
    while let Some((temporary, path, new)) = files.next() {
        match swap(&temporary, &path, new) {
            Ok(swapped) => replaced.push((path, swapped)),
            Err(source) => {
                remove(
                    [temporary]
                        .into_iter()
                        .chain(files.map(|(temporary, ..)| temporary)),
                );
                // A file that cannot be put back keeps its new text.
                let unrestored: Vec<_> = replaced
                    .into_iter()
                    .rev()
                    .filter_map(|(path, swapped)| {
                        let restored = match swapped {
                            Swapped::Replaced(old) => put_back(&path, &old),
                            Swapped::Created => fs::remove_file(&path),
                        };
                        restored.err().map(|error| {
                            format!("{}, which keeps its new text ({error})", path.display())
                        })
                    })
                    .collect();
                return Err(if unrestored.is_empty() {
                    PublishError::Write { path, source }
                } else {
                    PublishError::Unrestored {
                        path,
                        source,
                        unrestored,
                    }
                });
            }
        }
    }
    Ok(())
}

/// Puts `temporary` at `path`.
///
/// A file that its writer found absent, or that is gone, goes in place only if the name is still free, so a file that another program made in the meantime stays and the write fails.
/// An entry that exists is replaced with a plain rename, which refuses a folder, and its bytes or its link target stay in memory for a rollback.
fn swap(temporary: &Path, path: &Path, new: bool) -> io::Result<Swapped> {
    let create = || rename_new(temporary, path).map(|()| Swapped::Created);
    if new {
        return create();
    }
    let old = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return create(),
        Err(error) => return Err(error),
        Ok(metadata) if metadata.file_type().is_symlink() => Old::Link(fs::read_link(path)?),
        Ok(_) => Old::File(fs::read(path)?),
    };
    fs::rename(temporary, path)?;
    Ok(Swapped::Replaced(old))
}

/// Puts `old` back at `path` with a rename, through a new name next to it.
fn put_back(path: &Path, old: &Old) -> io::Result<()> {
    let staged = match old {
        Old::File(bytes) => stage(path, bytes)?,
        Old::Link(target) => {
            let staged = sibling(path, "new")?;
            symlink(target, &staged)?;
            staged
        }
    };
    fs::rename(&staged, path).inspect_err(|_| remove([staged]))
}

/// `renameat2` with `RENAME_NOREPLACE`, which the standard library does not offer.
fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both paths are NUL-terminated strings that live through the call.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A name next to `path` with a random part, that ends in `.<kind>`.
fn sibling(path: &Path, kind: &str) -> io::Result<PathBuf> {
    let mut suffix = [0; 8];
    OsRng
        .try_fill_bytes(&mut suffix)
        .map_err(|error| io::Error::other(error.to_string()))?;
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{:016x}.{kind}", u64::from_ne_bytes(suffix)));
    Ok(PathBuf::from(name))
}

/// Removes files that only this writer made, where a file that stays is clutter and nothing more.
fn remove(files: impl IntoIterator<Item = PathBuf>) {
    for file in files {
        let _ = fs::remove_file(file);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    use super::{replace, stage};

    fn folder(name: &str) -> PathBuf {
        let folder =
            std::env::temp_dir().join(format!("sauce-publish-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    fn names(folder: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// The staged private key is gone before its rename, so that rename fails after the public key is in place.
    #[test]
    fn a_failed_rename_puts_back_the_public_key() {
        let folder = folder("rollback");
        let (public, private) = (folder.join("key.pub"), folder.join("key.sauce.yaml"));
        fs::write(&public, "old public\n").unwrap();
        fs::write(&private, "old private\n").unwrap();
        let staged_private = stage(&private, b"new private\n").unwrap();
        let staged = vec![
            (
                stage(&public, b"new public\n").unwrap(),
                public.clone(),
                false,
            ),
            (staged_private.clone(), private.clone(), false),
        ];
        fs::remove_file(&staged_private).unwrap();

        assert!(replace(staged).is_err());
        assert_eq!(fs::read_to_string(&public).unwrap(), "old public\n");
        assert_eq!(fs::read_to_string(&private).unwrap(), "old private\n");
        assert_eq!(names(&folder), ["key.pub", "key.sauce.yaml"]);

        // A public key that had no file before has none after.
        fs::remove_file(&public).unwrap();
        let staged_private = stage(&private, b"new private\n").unwrap();
        let staged = vec![
            (
                stage(&public, b"new public\n").unwrap(),
                public.clone(),
                false,
            ),
            (staged_private.clone(), private, false),
        ];
        fs::remove_file(&staged_private).unwrap();
        assert!(replace(staged).is_err());
        assert_eq!(names(&folder), ["key.sauce.yaml"]);
        fs::remove_dir_all(folder).unwrap();
    }
}
