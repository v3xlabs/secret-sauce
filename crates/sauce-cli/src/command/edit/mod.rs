mod buffer;

use std::{
    collections::BTreeMap,
    env,
    ffi::{OsStr, OsString},
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write as _},
    os::unix::{
        ffi::{OsStrExt as _, OsStringExt as _},
        fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _},
    },
    path::{Path, PathBuf},
    process::{self, Command, ExitStatus, Stdio},
};

use sauce::{
    certificate::{self, Certificate},
    derive::{
        self,
        rewrite::{Derived, RewriteError},
    },
    format::{self, Date, Facts, Name, NameError, Value},
    identity::{Admin, IdentityError, OpenError, gpg},
    issuer,
    manifest::{
        FolderError, Machines, RuleError, Secret,
        recipe::{Recipe, RecipeError},
    },
    progress::Step,
    publish::{self, PublishError, Update},
};
use zeroize::Zeroizing;

use crate::command::{
    rotate::Pattern,
    set::{self, SetError},
};
use buffer::{Buffer, Entry, Found, LeftOut, Problem, Saved};

/// No swap, viminfo, backup or undo file may keep the value; `patchmode` keeps a backup even with `nobackup`.
const VIM_OPTIONS: &str = " -n -i NONE -c 'set nobackup nowritebackup noundofile patchmode='";

const GROUP_AND_OTHER: u32 = 0o077;
const BUFFER_FILE: &str = "sauce-edit.yaml";

#[derive(Debug, thiserror::Error)]
pub enum EditError {
    #[error(transparent)]
    Name(#[from] NameError),
    #[error(transparent)]
    Rule(#[from] RuleError),
    #[error("no machine declares secret {0}; run `sauce search` to find its name")]
    NotDeclared(Name),
    #[error("no declared secret matches {0}")]
    NoMatch(String),
    #[error(
        "the pattern '*' shows every secret at once, and sauce edit opens a part of them only, such as 'sso/*'"
    )]
    Everything,
    #[error("{0} is a key pair, and `sauce rotate {0}` makes a new one with its public key")]
    KeyPair(Name),
    #[error(
        "{name} is derived, and sauce writes it when one of its passwords changes; run `sauce set {password}`"
    )]
    Derived { name: Name, password: String },
    #[error("secret {name}: {source}")]
    Recipe {
        name: Name,
        #[source]
        source: RecipeError,
    },
    #[error("{0} has no file yet, and `sauce generate` makes it")]
    Missing(Name),
    #[error(transparent)]
    Folder(#[from] FolderError),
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
    #[error("readers of {0} differ from the declaration; run `sauce generate` before editing")]
    Readers(Name),
    #[error("EDITOR is not set, and sauce edit opens the values in it")]
    NoEditor,
    #[error("XDG_RUNTIME_DIR is not set, and sauce edit keeps the values in a folder in it")]
    NoRuntimeDir,
    #[error("XDG_RUNTIME_DIR {} is not safe for the values: {reason}", path.display())]
    UnsafeRuntimeDir { path: PathBuf, reason: String },
    #[error("cannot make the buffer {}: {source}", path.display())]
    Buffer {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot start the editor: {0}")]
    Start(#[source] io::Error),
    #[error("the editor exited with {0}, and nothing was written")]
    Editor(ExitStatus),
    #[error("the saved buffer is not UTF-8 text, and nothing was written: {0}")]
    NotText(#[source] std::str::Utf8Error),
    #[error("the buffer still has errors, and nothing was written")]
    Unresolved,
    #[error("{0} is at the last version that a file can count")]
    Version(Name),
    #[error(transparent)]
    Encrypt(#[from] format::WriteError),
    #[error(transparent)]
    Publish(#[from] PublishError),
    #[error(
        "{} changed on disk while the editor was open, so that edit is lost, and the other changed secrets were written",
        .0.iter().map(Name::as_str).collect::<Vec<_>>().join(", ")
    )]
    ChangedOnDisk(Vec<Name>),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Open(#[from] OpenError),
    #[error(transparent)]
    Rewrite(#[from] RewriteError),
}

struct Folder {
    path: PathBuf,
    buffer: PathBuf,
}

struct Editor(OsString);

struct Session {
    editor: Editor,
    runtime: PathBuf,
}

struct Opened<'a> {
    name: &'a Name,
    secret: &'a Secret<'a>,
    bound: usize,
    path: PathBuf,
    stored: Option<Stored>,
}

struct Stored {
    text: String,
    value: Zeroizing<String>,
    facts: Facts,
}

struct Edited {
    version: u32,
    derived: Vec<(Name, u32)>,
}

struct Planned<'a> {
    name: &'a Name,
    secret: &'a Secret<'a>,
    bound: usize,
    path: PathBuf,
    text: Option<String>,
}

enum Plan<'a> {
    Open(Planned<'a>),
    LeaveOut(LeftOut),
}

struct Review<'a> {
    opened: &'a [Opened<'a>],
    names: &'a [&'a Name],
    secrets: &'a BTreeMap<Name, Secret<'a>>,
}

impl Folder {
    fn create(runtime: &Path) -> Result<Self, EditError> {
        let path = runtime.join(format!("sauce-edit-{}", process::id()));
        // `create` fails when the name exists, so the folder is a new one.
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|source| EditError::Buffer {
                path: path.clone(),
                source,
            })?;
        let buffer = path.join(BUFFER_FILE);
        Ok(Self { path, buffer })
    }

    fn write(&self, text: &[u8]) -> Result<(), EditError> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&self.buffer)
            .and_then(|mut file| file.write_all(text))
            .map_err(|source| self.failed(source))
    }

    fn read(&self) -> Result<Zeroizing<Vec<u8>>, EditError> {
        fs::read(&self.buffer)
            .map(Zeroizing::new)
            .map_err(|source| self.failed(source))
    }

    fn failed(&self, source: io::Error) -> EditError {
        EditError::Buffer {
            path: self.buffer.clone(),
            source,
        }
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.buffer);
        let _ = fs::remove_dir(&self.path);
    }
}

impl Editor {
    fn command(&self) -> OsString {
        let bytes = self.0.as_bytes();
        // Only `sh` knows where a quoted first word ends.
        if bytes.iter().any(|byte| matches!(byte, b'\'' | b'"')) {
            return self.0.clone();
        }
        // `sh` splits words at ASCII white space only.
        let space = |byte: &u8| matches!(byte, b' ' | b'\t' | b'\n');
        let start = bytes
            .iter()
            .position(|byte| !space(byte))
            .unwrap_or(bytes.len());
        let text = &bytes[start..];
        let (command, rest) = text.split_at(text.iter().position(space).unwrap_or(text.len()));
        let plain = !command
            .iter()
            .any(|byte| b"=<>|&;()$`\\*?[]{}~!#".contains(byte));
        let vim = plain
            && Path::new(OsStr::from_bytes(command))
                .file_name()
                .is_some_and(|name| name == "vim" || name == "nvim");
        if vim {
            let mut command = OsString::from_vec(command.to_vec());
            command.push(VIM_OPTIONS);
            command.push(OsStr::from_bytes(rest));
            command
        } else {
            self.0.clone()
        }
    }
}

impl Session {
    fn from_environment() -> Result<Self, EditError> {
        let editor = env::var_os("EDITOR")
            .filter(|editor| !editor.is_empty())
            .ok_or(EditError::NoEditor)?;
        let runtime = env::var_os("XDG_RUNTIME_DIR")
            .filter(|folder| !folder.is_empty())
            .ok_or(EditError::NoRuntimeDir)?;
        let runtime = PathBuf::from(runtime);
        let unsafe_runtime = |reason: String| EditError::UnsafeRuntimeDir {
            path: runtime.clone(),
            reason,
        };
        if !runtime.is_absolute()
            || fs::canonicalize(&runtime).ok().as_deref() != Some(runtime.as_path())
        {
            return Err(unsafe_runtime(String::from(
                "it is not an absolute path with no symbolic link",
            )));
        }
        // SAFETY: geteuid takes no argument and cannot fail.
        let user = unsafe { libc::geteuid() };
        match fs::metadata(&runtime) {
            Ok(metadata)
                if metadata.is_dir()
                    && metadata.uid() == user
                    && metadata.mode() & GROUP_AND_OTHER == 0 => {}
            _ => {
                return Err(unsafe_runtime(String::from(
                    "it is not a folder of your own with mode 0700",
                )));
            }
        }
        for parent in runtime.ancestors().skip(1) {
            match fs::metadata(parent) {
                Ok(metadata)
                    if (metadata.uid() == 0 || metadata.uid() == user)
                        && metadata.mode() & 0o022 == 0 => {}
                _ => {
                    return Err(unsafe_runtime(format!(
                        "another user can change {}",
                        parent.display()
                    )));
                }
            }
        }
        Ok(Self {
            editor: Editor(editor),
            runtime,
        })
    }

    fn run(&self, text: &[u8]) -> Result<Zeroizing<Vec<u8>>, EditError> {
        let folder = Folder::create(&self.runtime)?;
        folder.write(text)?;
        // On a signal, the shell outlives sauce and removes the buffer after the editor.
        let mut script = OsString::from("trap : HUP INT TERM; ");
        script.push(self.editor.command());
        // The parent in `/proc/$$/stat` changes as soon as sauce ends, even before it is reaped.
        script.push(
            r#" "$1"; status=$?; read -r _ _ _ parent _ < /proc/$$/stat; [ "$parent" = "$3" ] || { rm -f "$1"; rmdir "$2"; }; exit $status"#,
        );
        let mut command = Command::new("sh");
        sauce::identity::without_key(&mut command);
        command
            .arg("-c")
            .arg(script)
            .arg("sh")
            .arg(&folder.buffer)
            .arg(&folder.path)
            .arg(process::id().to_string());
        // The editor draws the value, which must not go into a redirected stdout.
        match OpenOptions::new().read(true).write(true).open("/dev/tty") {
            Ok(tty) => {
                let (output, error) = (tty.try_clone(), tty.try_clone());
                command
                    .stdin(tty)
                    .stdout(output.map_err(EditError::Start)?)
                    .stderr(error.map_err(EditError::Start)?);
            }
            Err(_) => {
                command.stdout(Stdio::null()).stderr(Stdio::null());
            }
        }
        let status = command.status().map_err(EditError::Start)?;
        if !status.success() {
            return Err(EditError::Editor(status));
        }
        let saved = folder.read();
        drop(folder);
        saved
    }
}

impl<'a> Opened<'a> {
    fn open_all(
        planned: Vec<Planned<'a>>,
        identity: Option<&Path>,
        left_out: &mut Vec<LeftOut>,
    ) -> Result<Vec<Self>, EditError> {
        let files = planned
            .iter()
            .filter(|planned| planned.text.is_some())
            .count();
        let admin = if files > 0 {
            Some(Admin::find(identity)?)
        } else {
            None
        };
        let step = Step::secrets("Opening", files);
        let mut opened = Vec::with_capacity(planned.len());
        for Planned {
            name,
            secret,
            bound,
            path,
            text,
        } in planned
        {
            let stored = match (text, &admin) {
                (Some(text), Some(admin)) => {
                    let (value, facts) = admin.open(&text, name)?;
                    let Ok(value) = std::str::from_utf8(value.expose()) else {
                        left_out.push(LeftOut::new(
                            name,
                            "not UTF-8",
                            &format!("sauce set {name}"),
                        ));
                        continue;
                    };
                    Some(Stored {
                        text,
                        value: Zeroizing::new(value.to_owned()),
                        facts,
                    })
                }
                _ => None,
            };
            opened.push(Self {
                name,
                secret,
                bound,
                path,
                stored,
            });
        }
        drop(step);
        Ok(opened)
    }

    fn cells(&self, today: Date) -> String {
        let definition = self.secret.definition;
        let mut cells = Vec::new();
        let mut recipe = false;
        if let Some(stored) = &self.stored {
            match (&definition.issuer, stored.facts.generator) {
                (Some(declaration), _) => {
                    recipe = true;
                    cells.push(declaration.r#type.clone());
                }
                (None, Some(digest)) if Some(digest) == definition.digest() => {
                    recipe = true;
                    cells.push(if definition.generator.is_some() {
                        format!("generated {}", definition.made_by())
                    } else {
                        definition.made_by()
                    });
                }
                (None, Some(_)) => cells.push(String::from("generator changed")),
                (None, None) if definition.declaration().is_some() => {
                    cells.push(String::from("set"));
                }
                (None, None) => {}
            }
        }
        if let (false, Some(max)) = (recipe, definition.max_length) {
            cells.push(format!("max {max} B"));
        }
        if let Some(expires) = self.stored.as_ref().and_then(|stored| stored.facts.expires) {
            cells.push(if expires < today {
                format!("expired {expires}")
            } else {
                format!("expires {expires}")
            });
        }
        cells.join("  ")
    }

    fn save(
        &self,
        root: &Path,
        value: &str,
        secrets: &BTreeMap<Name, Secret<'_>>,
        admin: Option<&Admin>,
    ) -> Result<Option<Edited>, EditError> {
        let name = self.name;
        let value = Value::from(value.as_bytes().to_vec());
        let certificate = certificate::expires(value.expose(), self.bound);
        let facts = match &self.stored {
            Some(stored) => Facts {
                version: stored
                    .facts
                    .version
                    .checked_add(1)
                    .ok_or_else(|| EditError::Version(name.clone()))?,
                set: Date::today(),
                expires: certificate.map_or(stored.facts.expires, Certificate::date),
                generator: None,
                issuer: None,
                revoke: false,
                ..stored.facts.clone()
            },
            None => Facts {
                version: 1,
                set: Date::today(),
                issued: None,
                expires: certificate.and_then(Certificate::date),
                generator: None,
                issuer: None,
                formerly: Vec::new(),
                revoke: false,
            },
        };
        let facts = match &self.secret.definition.issuer {
            Some(declaration) => {
                let plugin =
                    issuer::find(&declaration.r#type).expect("the manifest check found the plugin");
                Facts {
                    issued: None,
                    expires: plugin
                        .expires(&value)
                        .or_else(|| certificate.and_then(Certificate::date))
                        .or_else(|| Date::today().after(declaration.days?.get())),
                    issuer: Some(
                        declaration
                            .record(None)
                            .expect("a record with no ref has no ref to refuse"),
                    ),
                    ..facts
                }
            }
            None => facts,
        };
        let derived = match admin {
            Some(admin) => Derived::of(secrets, &[name], root, admin)?,
            None => Vec::new(),
        };
        let _step = Step::show(format!("Encrypting {name}…"));
        let mut updates = vec![Update {
            path: &self.path,
            read: self.stored.as_ref().map(|stored| stored.text.as_str()),
            text: format::write(
                name,
                &value,
                &facts,
                self.bound,
                &self.secret.readers,
                gpg::wrap,
            )?,
            public: None,
        }];
        let mut versions = Vec::with_capacity(derived.len());
        let mut snapshots = Vec::new();
        if let Some(admin) = admin {
            for derived in &derived {
                if let Some(sealed) = derived.seal(secrets, root, &[(name, &value)], admin)? {
                    updates.push(sealed.update);
                    snapshots.extend(sealed.snapshots);
                    versions.push((
                        derived.name().clone(),
                        derived
                            .version()
                            .expect("a sealed derived secret has a next version"),
                    ));
                }
            }
        }
        match publish::publish_reading(root, &snapshots, &updates) {
            Ok(()) => Ok(Some(Edited {
                version: facts.version,
                derived: versions,
            })),
            Err(PublishError::Changed { .. }) => Ok(None),
            Err(PublishError::Read { source, .. })
                if matches!(
                    source.kind(),
                    io::ErrorKind::InvalidData
                        | io::ErrorKind::FileTooLarge
                        | io::ErrorKind::IsADirectory
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    }
}

impl<'a> Plan<'a> {
    fn new(
        name: &'a Name,
        secret: &'a Secret<'a>,
        root: &Path,
        exact: bool,
    ) -> Result<Self, EditError> {
        if let Some(derive) = &secret.definition.derive {
            let password = derive.passwords().next().unwrap_or_default();
            if exact {
                return Err(EditError::Derived {
                    name: name.clone(),
                    password: password.to_owned(),
                });
            }
            return Ok(Self::LeaveOut(LeftOut::new(
                name,
                "derived",
                &format!("sauce set {password}"),
            )));
        }
        let recipe = Recipe::new(secret.definition).map_err(|source| EditError::Recipe {
            name: name.clone(),
            source,
        })?;
        if exact && matches!(recipe, Some(Recipe::Ed25519)) {
            return Err(EditError::KeyPair(name.clone()));
        }
        let issuer = secret.definition.issuer.is_some();
        let bound = secret.definition.bound(recipe.as_ref());
        let path = secret.path(name, root)?;
        let text = match format::load(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return match (recipe, exact) {
                    (None, _) if !issuer => Ok(Self::Open(Planned {
                        name,
                        secret,
                        bound,
                        path,
                        text: None,
                    })),
                    (None, _) => Ok(Self::LeaveOut(LeftOut::new(
                        name,
                        "no file yet",
                        &format!("sauce set {name}"),
                    ))),
                    (Some(_), true) => Err(EditError::Missing(name.clone())),
                    (Some(_), false) => Ok(Self::LeaveOut(LeftOut::new(
                        name,
                        "no file yet",
                        "sauce generate",
                    ))),
                };
            }
            Err(source) => return Err(EditError::Read { path, source }),
        };
        let (_, readers) = format::look(&text).map_err(|source| EditError::Parse {
            path: path.clone(),
            source,
        })?;
        // An edit never changes who can read a value.
        let declared = readers.iter().all(|reader| secret.readers.contains(reader))
            && secret.readers.iter().all(|reader| readers.contains(reader));
        if !declared {
            return Err(EditError::Readers(name.clone()));
        }
        if matches!(recipe, Some(Recipe::Ed25519)) {
            return Ok(Self::LeaveOut(LeftOut::new(
                name,
                "key pair",
                &format!("sauce rotate {name}"),
            )));
        }
        Ok(Self::Open(Planned {
            name,
            secret,
            bound,
            path,
            text: Some(text),
        }))
    }
}

impl<'a> Review<'a> {
    fn run(
        &self,
        session: &Session,
        mut shown: Buffer,
    ) -> Result<Vec<(&'a Opened<'a>, Zeroizing<String>)>, EditError> {
        let mut body_before: Option<Zeroizing<String>> = None;
        let mut errors_before = 0;
        loop {
            let bytes = session.run(shown.as_str().as_bytes())?;
            let text = std::str::from_utf8(&bytes).map_err(EditError::NotText)?;
            let saved = Saved::new(text);
            let body = match &body_before {
                None => text,
                Some(before)
                    if saved.without_comments() == Saved::new(before).without_comments() =>
                {
                    return Err(EditError::Unresolved);
                }
                Some(_) => saved.without_problems(errors_before),
            };
            let problems = match self.check(body) {
                Ok(changed) => return Ok(changed),
                Err(problems) => problems,
            };
            errors_before = problems.len();
            body_before = Some(Zeroizing::new(body.to_owned()));
            shown = Buffer::reopened(problems, body);
        }
    }

    fn check(&self, text: &str) -> Result<Vec<(&'a Opened<'a>, Zeroizing<String>)>, Vec<Problem>> {
        let (found, mut problems) = Saved::new(text).parse(self.names);
        let mut changed = Vec::new();
        for Found { name, value, line } in found {
            let opened = self
                .opened
                .iter()
                .find(|opened| *opened.name == name)
                .expect("parse gives only names of the buffer");
            let stored = opened.stored.as_ref().map(|stored| stored.value.as_str());
            if value.is_empty() {
                if stored.is_some() {
                    problems.push(Problem::at(
                        line,
                        format!("{name} is empty, and sauce edit does not delete secrets"),
                    ));
                }
                continue;
            }
            if stored == Some(value.as_str()) {
                continue;
            }
            if value.len() > opened.bound {
                problems.push(Problem::at(
                    line,
                    format!("{name} exceeds max {} B", opened.bound),
                ));
                continue;
            }
            if let Err(error) =
                set::check_value(self.secrets, &name, &Value::from(value.as_bytes().to_vec()))
            {
                let problem = match error {
                    SetError::Prefix { prefix, .. } => format!("{name} must start with {prefix}"),
                    SetError::Shape { problem, .. } => format!("{name} {problem}"),
                    error => error.to_string(),
                };
                problems.push(Problem::at(line, problem));
                continue;
            }
            changed.push((opened, value));
        }
        if problems.is_empty() {
            Ok(changed)
        } else {
            problems.sort_by_key(|problem| problem.line);
            Err(problems)
        }
    }
}

pub fn edit(
    machines: &Machines,
    root: &Path,
    pattern: &str,
    identity: Option<&Path>,
) -> Result<(), EditError> {
    let secrets = machines.secrets()?;
    let exact = !Pattern::new(pattern).is_glob();
    let chosen: Vec<(&Name, &Secret<'_>)> = if exact {
        let name = pattern.parse::<Name>()?;
        let found = secrets
            .get_key_value(&name)
            .ok_or_else(|| EditError::NotDeclared(name.clone()))?;
        vec![found]
    } else {
        if pattern == "*" {
            return Err(EditError::Everything);
        }
        secrets
            .iter()
            .filter(|(name, _)| Pattern::new(pattern).matches(name.as_str()))
            .collect()
    };
    if chosen.is_empty() {
        return Err(EditError::NoMatch(pattern.to_owned()));
    }

    let mut left_out = Vec::new();
    let mut planned = Vec::new();
    for (name, secret) in chosen {
        match Plan::new(name, secret, root, exact)? {
            Plan::Open(open) => planned.push(open),
            Plan::LeaveOut(row) => left_out.push(row),
        }
    }
    let opened = Opened::open_all(planned, identity, &mut left_out)?;
    let today = Date::today();
    let entries: Vec<Entry<'_>> = opened
        .iter()
        .map(|opened| Entry {
            name: opened.name,
            note: opened.secret.definition.note.as_deref(),
            cells: opened.cells(today),
            machines: opened.secret.machines.join(","),
            stored: opened.stored.as_ref().map(|stored| stored.value.as_str()),
        })
        .collect();
    let (shown, omitted) = Buffer::render(pattern, &entries, &mut left_out);
    let names: Vec<&Name> = opened
        .iter()
        .map(|opened| opened.name)
        .filter(|name| !omitted.contains(name))
        .collect();
    if names.is_empty() {
        eprintln!("No secret that matches {pattern} opens in the buffer:");
        for row in &left_out {
            eprintln!("  {row}");
        }
        return Ok(());
    }

    let session = Session::from_environment()?;
    let review = Review {
        opened: &opened,
        names: &names,
        secrets: &secrets,
    };
    let changed = review.run(&session, shown)?;
    if changed.is_empty() {
        println!("No value changed.");
        return Ok(());
    }
    let admin = if changed
        .iter()
        .any(|(opened, _)| derive::hashing(&secrets, opened.name).next().is_some())
    {
        Some(Admin::find(identity)?)
    } else {
        None
    };
    let mut lost = Vec::new();
    for (opened, value) in changed {
        match opened.save(root, &value, &secrets, admin.as_ref())? {
            Some(edited) => {
                println!("edited {}, version {}", opened.name, edited.version);
                for (name, version) in edited.derived {
                    println!("derived {name}, version {version}");
                }
            }
            None => lost.push(opened.name.clone()),
        }
    }
    if lost.is_empty() {
        Ok(())
    } else {
        Err(EditError::ChangedOnDisk(lost))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::{OsStr, OsString},
        os::unix::ffi::OsStrExt as _,
    };

    use super::{Editor, VIM_OPTIONS};

    #[test]
    fn vim_options_follow_the_command_word() {
        let command = |editor: &str| {
            Editor(OsString::from(editor))
                .command()
                .into_string()
                .unwrap()
        };
        assert_eq!(
            command("vim --"),
            "vim -n -i NONE -c 'set nobackup nowritebackup noundofile patchmode=' --"
        );
        assert!(command("/usr/bin/nvim").starts_with("/usr/bin/nvim -n -i NONE"));
        assert_eq!(command("vi"), "vi");
        assert_eq!(
            command("VIM=/opt/vim /usr/bin/vim"),
            "VIM=/opt/vim /usr/bin/vim"
        );
        assert_eq!(command("2>/tmp/vim nvim"), "2>/tmp/vim nvim");
        assert!(
            command("/home/andré/.local/bin/nvim").starts_with("/home/andré/.local/bin/nvim -n")
        );
        let latin = OsStr::from_bytes(b"/home/andr\xe9/vim");
        let mut expected = latin.to_owned();
        expected.push(VIM_OPTIONS);
        assert_eq!(Editor(latin.to_owned()).command(), expected);
        assert_eq!(command("/opt/vim\u{a0}x -p"), "/opt/vim\u{a0}x -p");
        assert_eq!(
            command("\"/opt/my editors/vim\" -p"),
            "\"/opt/my editors/vim\" -p"
        );
        assert_eq!(command("'nvim'"), "'nvim'");
        assert_eq!(command("nano -w"), "nano -w");
    }
}
