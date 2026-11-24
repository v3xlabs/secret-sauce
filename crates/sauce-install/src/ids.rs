use std::collections::HashMap;
use std::fs::{self, Metadata};
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

#[derive(Clone, Copy)]
pub struct Gid(u32);

pub struct Ids<I>(HashMap<String, I>);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Uid(u32);

impl Uid {
    pub const ROOT: Self = Self(0);

    pub fn effective() -> io::Result<Self> {
        // The owner of `/proc/self` is the effective user of this process.
        fs::metadata("/proc/self").map(|meta| Self::from(&meta))
    }
}

impl From<&Metadata> for Uid {
    fn from(meta: &Metadata) -> Self {
        Self(meta.uid())
    }
}

impl From<Gid> for u32 {
    fn from(gid: Gid) -> Self {
        gid.0
    }
}

impl From<Uid> for u32 {
    fn from(uid: Uid) -> Self {
        uid.0
    }
}

impl From<u32> for Gid {
    fn from(id: u32) -> Self {
        Self(id)
    }
}

impl From<u32> for Uid {
    fn from(id: u32) -> Self {
        Self(id)
    }
}

impl<I: Copy + From<u32>> Ids<I> {
    pub fn load(path: &Path) -> io::Result<Self> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            // `/etc/passwd` does not exist before the first activation that makes users.
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error),
        };
        let ids = text
            .lines()
            .filter_map(|line| {
                let mut fields = line.split(':');
                let name = fields.next()?;
                let id = fields.nth(1)?.parse::<u32>().ok()?;
                Some((name.to_owned(), I::from(id)))
            })
            .collect();
        Ok(Self(ids))
    }

    pub fn get(&self, name: &str) -> Option<I> {
        // `root` is 0 on every system, so it resolves before the files exist.
        if name == "root" {
            return Some(I::from(0));
        }
        self.0.get(name).copied()
    }
}
