use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read as _},
    os::unix::{
        ffi::OsStrExt as _,
        fs::{MetadataExt as _, OpenOptionsExt as _},
    },
    path::{Component, Path, PathBuf},
};

use zeroize::Zeroizing;

use crate::ids::Uid;

const MAX_KEY_BYTES: usize = 16 * 1024;
const MAXSYMLINKS: usize = 40;

#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    #[error(
        "{0} is not a regular file of the user that runs sauce-install, root on a machine, with no permission for its group and other users, so sauce-install does not use it as a key"
    )]
    Access(PathBuf),
    #[error(
        "{0} goes through a folder or link that a user other than root can change, so sauce-install does not use it as a key"
    )]
    Folder(PathBuf),
    #[error("{action} {path}: {source}")]
    Io {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    #[error("{0} is larger than {MAX_KEY_BYTES} bytes, so it is not a key")]
    TooLarge(PathBuf),
}

pub struct KeyFile {
    file: File,
    path: PathBuf,
}

struct Route {
    ends_in_folder: bool,
    /// Reversed, so `pop` gives the next name.
    names: Vec<OsString>,
}

impl KeyFile {
    pub fn open(path: &Path, owner: Uid) -> Result<Self, KeyFileError> {
        let refused = || KeyFileError::Folder(path.to_owned());
        let folder = |meta: &fs::Metadata| {
            let uid = Uid::from(meta);
            meta.is_dir() && (uid == Uid::ROOT || uid == owner) && meta.mode() & 0o022 == 0
        };
        if !path.is_absolute() {
            return Err(refused());
        }
        let mut resolved = PathBuf::from("/");
        let root = fs::metadata(&resolved).map_err(KeyFileError::io("cannot read", &resolved))?;
        if !folder(&root) {
            return Err(refused());
        }
        let Route {
            ends_in_folder,
            names: mut pending,
        } = Route::new(path);
        // A trailing `/` or `/.` names a folder, which Linux refuses for a file.
        if ends_in_folder {
            return Err(refused());
        }
        let mut links = 0;
        while let Some(name) = pending.pop() {
            if name == ".." {
                resolved.pop();
                continue;
            }
            let candidate = resolved.join(&name);
            let meta = fs::symlink_metadata(&candidate)
                .map_err(KeyFileError::io("cannot read", &candidate))?;
            if meta.is_symlink() {
                links += 1;
                if links > MAXSYMLINKS {
                    return Err(refused());
                }
                let target = fs::read_link(&candidate)
                    .map_err(KeyFileError::io("cannot read", &candidate))?;
                if target.is_absolute() {
                    resolved = PathBuf::from("/");
                }
                let route = Route::new(&target);
                if route.ends_in_folder && pending.is_empty() {
                    return Err(refused());
                }
                pending.extend(route.names);
            } else if pending.is_empty() {
                return Self::open_file(&candidate, path, owner);
            } else if folder(&meta) {
                resolved = candidate;
            } else {
                return Err(refused());
            }
        }
        Err(refused())
    }

    fn open_file(resolved: &Path, path: &Path, owner: Uid) -> Result<Self, KeyFileError> {
        let file = OpenOptions::new()
            .read(true)
            // A FIFO opens at once and is refused below; a link swapped in after the walk is refused by the open.
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(resolved)
            .map_err(KeyFileError::io("cannot read", path))?;
        let meta = file
            .metadata()
            .map_err(KeyFileError::io("cannot read", path))?;
        if !meta.is_file() || Uid::from(&meta) != owner || meta.mode() & 0o077 != 0 {
            return Err(KeyFileError::Access(path.to_owned()));
        }
        Ok(Self {
            file,
            path: path.to_owned(),
        })
    }

    pub fn read(mut self) -> Result<Zeroizing<Vec<u8>>, KeyFileError> {
        // Read straight into the wiped buffer, so no unwiped copy of the key exists.
        let mut key = Zeroizing::new(vec![0; MAX_KEY_BYTES + 1]);
        let mut filled = 0;
        while filled < key.len() {
            match self.file.read(&mut key[filled..]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(KeyFileError::io("cannot read", &self.path)(error)),
            }
        }
        if filled > MAX_KEY_BYTES {
            return Err(KeyFileError::TooLarge(self.path));
        }
        key.truncate(filled);
        Ok(key)
    }
}

impl KeyFileError {
    fn io(action: &'static str, path: impl AsRef<Path>) -> impl FnOnce(io::Error) -> Self {
        let path = path.as_ref().to_owned();
        move |source| Self::Io {
            action,
            path,
            source,
        }
    }
}

impl Route {
    fn new(path: &Path) -> Self {
        let bytes = path.as_os_str().as_bytes();
        let ends_in_folder = bytes.ends_with(b"/") || bytes.ends_with(b"/.");
        let names = path
            .components()
            .filter_map(|component| match component {
                Component::Normal(name) => Some(name.to_owned()),
                Component::ParentDir => Some(OsString::from("..")),
                Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
            })
            .rev()
            .collect();
        Self {
            ends_in_folder,
            names,
        }
    }
}
