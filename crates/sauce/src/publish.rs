use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    os::unix::{ffi::OsStrExt as _, fs::symlink},
    path::{Path, PathBuf},
};

use rand::{RngCore as _, rngs::OsRng};
use sauce::format;

/// Never unlinked, because the lock lives on the inode and a new file at this name would let a second writer in.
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
        unrestored: Vec<String>,
    },
}

pub struct Update<'a> {
    pub path: &'a Path,
    /// `None` when there was no file, so the write fails if one appeared since.
    pub read: Option<&'a str>,
    pub text: String,
    pub public: Option<String>,
}

pub struct Lock {
    _file: File,
}

struct Staged {
    temporary: PathBuf,
    path: PathBuf,
    absent: bool,
}

enum Swapped {
    Created,
    Replaced(Old),
}

enum Old {
    File(Vec<u8>),
    Link(PathBuf),
}

impl Lock {
    #[expect(
        clippy::unused_self,
        reason = "the receiver shows that the caller holds the lock"
    )]
    pub fn check(&self, path: &Path, read: Option<&str>) -> Result<(), PublishError> {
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

    pub fn publish(&self, updates: &[Update<'_>]) -> Result<(), PublishError> {
        for update in updates {
            self.check(update.path, update.read)?;
        }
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
        for (path, text, absent) in files {
            match stage(&path, text.as_bytes()) {
                Ok(temporary) => staged.push(Staged {
                    temporary,
                    path,
                    absent,
                }),
                Err(source) => {
                    remove(staged.into_iter().map(|file| file.temporary));
                    return Err(PublishError::Write { path, source });
                }
            }
        }
        Staged::replace_all(staged)
    }
}

impl Staged {
    fn replace_all(staged: Vec<Self>) -> Result<(), PublishError> {
        let mut replaced: Vec<(PathBuf, Swapped)> = Vec::with_capacity(staged.len());
        let mut files = staged.into_iter();
        while let Some(file) = files.next() {
            match file.swap() {
                Ok(swapped) => replaced.push((file.path, swapped)),
                Err(source) => {
                    remove(
                        [file.temporary]
                            .into_iter()
                            .chain(files.map(|rest| rest.temporary)),
                    );
                    let unrestored: Vec<_> = replaced
                        .into_iter()
                        .rev()
                        .filter_map(|(path, swapped)| {
                            swapped.undo(&path).err().map(|error| {
                                format!("{}, which keeps its new text ({error})", path.display())
                            })
                        })
                        .collect();
                    let path = file.path;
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

    fn swap(&self) -> io::Result<Swapped> {
        let create = || -> io::Result<Swapped> {
            let from = CString::new(self.temporary.as_os_str().as_bytes())?;
            let to = CString::new(self.path.as_os_str().as_bytes())?;
            // The standard library has no rename that refuses to replace.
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
                Ok(Swapped::Created)
            } else {
                Err(io::Error::last_os_error())
            }
        };
        // A file made since the writer looked must stay, so a new or vanished file goes in only if its name is free.
        if self.absent {
            return create();
        }
        let old = match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return create(),
            Err(error) => return Err(error),
            Ok(metadata) if metadata.file_type().is_symlink() => {
                Old::Link(fs::read_link(&self.path)?)
            }
            Ok(_) => Old::File(fs::read(&self.path)?),
        };
        // A plain rename refuses a folder.
        fs::rename(&self.temporary, &self.path)?;
        Ok(Swapped::Replaced(old))
    }
}

impl Swapped {
    fn undo(&self, path: &Path) -> io::Result<()> {
        let Self::Replaced(old) = self else {
            return fs::remove_file(path);
        };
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
}

pub fn publish(root: &Path, updates: &[Update<'_>]) -> Result<(), PublishError> {
    // With nothing to write, a read-only checkout stays as it is and gets no lock file.
    if updates.is_empty() {
        return Ok(());
    }
    lock(root)?.publish(updates)
}

pub fn lock(root: &Path) -> Result<Lock, PublishError> {
    let path = root.join(LOCK_FILE);
    // Opened for writing: `flock` on NFS is a write lock that a read-only descriptor cannot take.
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .and_then(|file| file.lock().map(|()| Lock { _file: file }))
        .map_err(|source| PublishError::Lock { path, source })
}

pub fn public_path(path: &Path) -> PathBuf {
    let mut path = path.with_extension("");
    path.set_extension("pub");
    path
}

pub fn stage(path: &Path, text: &[u8]) -> io::Result<PathBuf> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = sibling(path, "new")?;
    // Exclusive: a file or symbolic link already at that name, maybe another writer's, stays as it is.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    if let Err(error) = file.write_all(text) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(temporary)
}

fn sibling(path: &Path, kind: &str) -> io::Result<PathBuf> {
    let mut suffix = [0; 8];
    OsRng
        .try_fill_bytes(&mut suffix)
        .map_err(|error| io::Error::other(error.to_string()))?;
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{:016x}.{kind}", u64::from_ne_bytes(suffix)));
    Ok(PathBuf::from(name))
}

fn remove(files: impl IntoIterator<Item = PathBuf>) {
    // A file that stays is clutter and nothing more.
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

    use super::{Staged, stage};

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

    #[test]
    fn a_failed_rename_puts_back_the_public_key() {
        let folder = folder("rollback");
        let (public, private) = (folder.join("key.pub"), folder.join("key.sauce.yaml"));
        fs::write(&public, "old public\n").unwrap();
        fs::write(&private, "old private\n").unwrap();
        let staged_private = stage(&private, b"new private\n").unwrap();
        let staged = vec![
            Staged {
                temporary: stage(&public, b"new public\n").unwrap(),
                path: public.clone(),
                absent: false,
            },
            Staged {
                temporary: staged_private.clone(),
                path: private.clone(),
                absent: false,
            },
        ];
        // Without its staged file, the rename of the private key fails after the public key is in place.
        fs::remove_file(&staged_private).unwrap();

        assert!(Staged::replace_all(staged).is_err());
        assert_eq!(fs::read_to_string(&public).unwrap(), "old public\n");
        assert_eq!(fs::read_to_string(&private).unwrap(), "old private\n");
        assert_eq!(names(&folder), ["key.pub", "key.sauce.yaml"]);

        fs::remove_file(&public).unwrap();
        let staged_private = stage(&private, b"new private\n").unwrap();
        let staged = vec![
            Staged {
                temporary: stage(&public, b"new public\n").unwrap(),
                path: public.clone(),
                absent: false,
            },
            Staged {
                temporary: staged_private.clone(),
                path: private,
                absent: false,
            },
        ];
        fs::remove_file(&staged_private).unwrap();
        assert!(Staged::replace_all(staged).is_err());
        assert_eq!(names(&folder), ["key.sauce.yaml"]);
        fs::remove_dir_all(folder).unwrap();
    }
}
