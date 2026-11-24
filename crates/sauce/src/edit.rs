//! `sauce edit`: the values of the matching secrets in one YAML buffer, in one run of `$EDITOR`.

use std::{
    env,
    ffi::{OsStr, OsString},
    fmt::Write as _,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write as _},
    os::{
        fd::AsRawFd as _,
        unix::{
            ffi::{OsStrExt as _, OsStringExt as _},
            fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _},
        },
    },
    path::{Path, PathBuf},
    process::{self, Command, ExitStatus, Stdio},
};

use sauce::format::{self, Date, Facts, Name, NameError, Value};
use zeroize::Zeroizing;

use crate::{
    buffer::{self, Entry, Found, Problem},
    certificate::{self, Certificate},
    gpg,
    identity::{Admin, IdentityError, OpenError},
    make::{Recipe, RecipeError},
    manifest::{FolderError, Machines, RuleError, Secret},
    publish::{self, PublishError, Update},
    rotate::matches,
    spinner::Step,
};

/// The arguments that keep vim and neovim from writing the buffer anywhere else.
///
/// `-n` keeps no swap file, `-i NONE` keeps no viminfo or shada file, which holds registers, and the options keep no backup and no undo file.
/// `patchmode` is cleared too, because a `patchmode` keeps a backup even with `nobackup nowritebackup`.
/// A vimrc that sets `backupdir`, `directory` or `undodir` points these files outside the runtime folder, where they would stay on disk.
const VIM_OPTIONS: &str = " -n -i NONE -c 'set nobackup nowritebackup noundofile patchmode='";

/// The permission bits of the group and of others.
const GROUP_AND_OTHER: u32 = 0o077;
/// The name of the buffer, which ends in `.yaml` so that the editor colours it.
const BUFFER_FILE: &str = "sauce-edit.yaml";

/// The last of the error lines at the top of a buffer that opens again, so that `sauce` finds where the buffer starts.
const PROBLEMS_END: &str = "# sauce: fix the errors above, or quit to cancel";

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
    #[error(
        "XDG_RUNTIME_DIR is not set, and sauce edit keeps the values only in that memory-backed folder"
    )]
    NoRuntimeDir,
    #[error("XDG_RUNTIME_DIR {} is not safe for the values: {reason}", path.display())]
    UnsafeRuntimeDir { path: PathBuf, reason: String },
    #[error(
        "{} can go to disk, and sauce edit keeps the values only on a ramfs or on a tmpfs mounted with noswap",
        .0.display()
    )]
    NotInMemory(PathBuf),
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
        listed(.0)
    )]
    ChangedOnDisk(Vec<Name>),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Open(#[from] OpenError),
}

/// The folder that holds the value while the editor runs, with the one file that `sauce` writes in it.
///
/// When it drops, it removes that file and then the folder, which `remove_dir` keeps when the editor left a file of its own there.
struct Folder {
    path: PathBuf,
    buffer: PathBuf,
}

impl Drop for Folder {
    fn drop(&mut self) {
        // The shell of the editor may have removed them already, and a drop cannot report an error.
        let _ = fs::remove_file(&self.buffer);
        let _ = fs::remove_dir(&self.path);
    }
}

/// `$EDITOR` and the memory-backed folder that holds the buffer.
struct Session {
    editor: OsString,
    runtime: PathBuf,
}

/// A secret that the buffer holds.
struct Opened<'a> {
    name: &'a Name,
    secret: &'a Secret<'a>,
    bound: usize,
    path: PathBuf,
    /// The file and what it holds, and `None` for a secret that you bring yourself and that has no file yet.
    stored: Option<Stored>,
}

impl Opened<'_> {
    /// The cells of the row above the entry, in front of its machines: how the value was made, the bound and the expiry date.
    fn cells(&self, today: Date) -> String {
        let definition = self.secret.definition;
        let mut cells = Vec::new();
        let mut recipe = false;
        if let Some(stored) = &self.stored {
            // The stored facts say how this value was made, as `sauce get` reads them.
            match stored.facts.generator {
                Some(digest) if Some(digest) == definition.digest() => {
                    recipe = true;
                    cells.push(if definition.generator.is_some() {
                        format!("generated {}", definition.made_by())
                    } else {
                        definition.made_by()
                    });
                }
                Some(_) => cells.push(String::from("generator changed")),
                None if definition.declaration().is_some() => cells.push(String::from("set")),
                None => {}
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

    /// Encrypts `value` and puts the file in place, and gives the new version, or `None` when the file changed on disk while the editor was open.
    fn save(&self, root: &Path, value: &str) -> Result<Option<u32>, EditError> {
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
                revoke: false,
                ..stored.facts.clone()
            },
            None => Facts {
                version: 1,
                set: Date::today(),
                issued: None,
                expires: certificate.and_then(Certificate::date),
                generator: None,
                formerly: Vec::new(),
                revoke: false,
            },
        };
        let _step = Step::show(format!("Encrypting {name}…"));
        let update = Update {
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
        };
        match publish::publish(root, &[update]) {
            Ok(()) => Ok(Some(facts.version)),
            Err(PublishError::Changed { .. }) => Ok(None),
            // The file that `sauce` read had none of these errors, so it changed.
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

/// The text of a file, with its value and its facts.
struct Stored {
    text: String,
    value: Zeroizing<String>,
    facts: Facts,
}

/// A secret that opens, before its file is decrypted.
struct Planned<'a> {
    name: &'a Name,
    secret: &'a Secret<'a>,
    bound: usize,
    path: PathBuf,
    text: Option<String>,
}

/// What `sauce edit` does with one chosen secret.
enum Plan<'a> {
    Open(Planned<'a>),
    /// The row for a secret that the buffer leaves out.
    LeaveOut(String),
}

/// Opens one exact name, or every secret that matches a pattern, in one buffer, and encrypts only the values that changed.
///
/// `*` alone would show every secret at once, so it is refused.
pub fn edit(
    machines: &Machines,
    root: &Path,
    pattern: &str,
    identity: Option<&Path>,
) -> Result<(), EditError> {
    let secrets = machines.secrets()?;
    let exact = !pattern.contains('*');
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
            .filter(|(name, _)| matches(pattern, name.as_str()))
            .collect()
    };
    if chosen.is_empty() {
        return Err(EditError::NoMatch(pattern.to_owned()));
    }

    let mut left_out = Vec::new();
    let mut planned = Vec::new();
    for (name, secret) in chosen {
        match plan(name, secret, root, exact)? {
            Plan::Open(open) => planned.push(open),
            Plan::LeaveOut(comment) => left_out.push(comment),
        }
    }
    let opened = open(planned, identity, &mut left_out)?;
    let today = Date::today();
    let entries: Vec<Entry<'_>> = opened
        .iter()
        .map(|opened| Entry {
            name: opened.name,
            note: opened.secret.definition.note.as_deref(),
            cells: opened.cells(today),
            machines: opened.secret.machines.join(","),
            value: opened.stored.as_ref().map(|stored| stored.value.as_str()),
        })
        .collect();
    let (shown, omitted) = buffer::render(pattern, &entries, &mut left_out);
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

    // The editor is needed only once a value opens, so a pattern that leaves out every match says why with no editor set.
    let session = environment()?;
    let changed = edit_buffer(&session, shown, &opened, &names)?;
    if changed.is_empty() {
        println!("No value changed.");
        return Ok(());
    }
    let mut lost = Vec::new();
    for (opened, value) in changed {
        match opened.save(root, &value)? {
            Some(version) => println!("edited {}, version {version}", opened.name),
            None => lost.push(opened.name.clone()),
        }
    }
    if lost.is_empty() {
        Ok(())
    } else {
        Err(EditError::ChangedOnDisk(lost))
    }
}

/// Which secrets open, and the row for each that the buffer leaves out.
fn plan<'a>(
    name: &'a Name,
    secret: &'a Secret<'a>,
    root: &Path,
    exact: bool,
) -> Result<Plan<'a>, EditError> {
    let recipe = Recipe::new(secret.definition).map_err(|source| EditError::Recipe {
        name: name.clone(),
        source,
    })?;
    if exact && matches!(recipe, Some(Recipe::Ed25519)) {
        return Err(EditError::KeyPair(name.clone()));
    }
    let bound = secret.definition.bound(recipe.as_ref());
    let path = secret.path(name, root)?;
    let text = match format::load(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return match (recipe, exact) {
                (None, _) => Ok(Plan::Open(Planned {
                    name,
                    secret,
                    bound,
                    path,
                    text: None,
                })),
                (Some(_), true) => Err(EditError::Missing(name.clone())),
                (Some(_), false) => Ok(Plan::LeaveOut(buffer::left_out(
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
    // An edit never changes who can read a value, and a pattern checks the files that it leaves out too.
    let declared = readers.iter().all(|reader| secret.readers.contains(reader))
        && secret.readers.iter().all(|reader| readers.contains(reader));
    if !declared {
        return Err(EditError::Readers(name.clone()));
    }
    if matches!(recipe, Some(Recipe::Ed25519)) {
        return Ok(Plan::LeaveOut(buffer::left_out(
            name,
            "key pair",
            &format!("sauce rotate {name}"),
        )));
    }
    Ok(Plan::Open(Planned {
        name,
        secret,
        bound,
        path,
        text: Some(text),
    }))
}

/// Opens each file with the key of an admin, and leaves out a value that is not UTF-8 text, which no YAML buffer holds.
fn open<'a>(
    planned: Vec<Planned<'a>>,
    identity: Option<&Path>,
    left_out: &mut Vec<String>,
) -> Result<Vec<Opened<'a>>, EditError> {
    let files = planned
        .iter()
        .filter(|planned| planned.text.is_some())
        .count();
    // A secret with no file yet needs no private key, as `sauce set` does not.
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
                    left_out.push(buffer::left_out(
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
        opened.push(Opened {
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

fn environment() -> Result<Session, EditError> {
    let editor = env::var_os("EDITOR")
        .filter(|editor| !editor.is_empty())
        .ok_or(EditError::NoEditor)?;
    let runtime = env::var_os("XDG_RUNTIME_DIR")
        .filter(|folder| !folder.is_empty())
        .ok_or(EditError::NoRuntimeDir)?;
    let runtime = PathBuf::from(runtime);
    if let Some(reason) = runtime_risk(&runtime) {
        return Err(EditError::UnsafeRuntimeDir {
            path: runtime,
            reason,
        });
    }
    if !File::open(&runtime).is_ok_and(|open| in_memory(&open)) {
        return Err(EditError::NotInMemory(runtime));
    }
    Ok(Session { editor, runtime })
}

/// Why another user could change `folder` or a folder above it, and `None` when no other user can.
///
/// The folder must be a canonical absolute path of the user with no group or other bits, and each folder above it must belong to root or the user and allow no write to group or others.
fn runtime_risk(folder: &Path) -> Option<String> {
    if !folder.is_absolute() || fs::canonicalize(folder).ok().as_deref() != Some(folder) {
        return Some(String::from(
            "it is not an absolute path with no symbolic link",
        ));
    }
    // SAFETY: geteuid takes no argument and cannot fail.
    let user = unsafe { libc::geteuid() };
    match fs::metadata(folder) {
        Ok(metadata)
            if metadata.is_dir()
                && metadata.uid() == user
                && metadata.mode() & GROUP_AND_OTHER == 0 => {}
        _ => {
            return Some(String::from(
                "it is not a folder of your own with mode 0700",
            ));
        }
    }
    for parent in folder.ancestors().skip(1) {
        match fs::metadata(parent) {
            Ok(metadata)
                if (metadata.uid() == 0 || metadata.uid() == user)
                    && metadata.mode() & 0o022 == 0 => {}
            _ => return Some(format!("another user can change {}", parent.display())),
        }
    }
    None
}

/// Opens the buffer until it has no problem, and gives the values that changed.
///
/// A buffer with problems opens again, with the problems as comment lines at the top in place of those of the round before.
fn edit_buffer<'a>(
    session: &Session,
    mut shown: Zeroizing<String>,
    opened: &'a [Opened<'a>],
    names: &[&Name],
) -> Result<Vec<(&'a Opened<'a>, Zeroizing<String>)>, EditError> {
    let mut body_before: Option<Zeroizing<String>> = None;
    let mut errors_before = 0;
    loop {
        let saved = in_editor(&session.editor, &session.runtime, shown.as_bytes())?;
        let text = std::str::from_utf8(&saved).map_err(EditError::NotText)?;
        let body = match &body_before {
            None => text,
            Some(before) if below_comments(text) == below_comments(before) => {
                return Err(EditError::Unresolved);
            }
            Some(_) => below_problems(text, errors_before),
        };
        let mut problems = match check(body, opened, names) {
            Ok(changed) => return Ok(changed),
            Err(problems) => problems,
        };
        errors_before = problems.len();
        let offset = errors_before + 1;
        let mut next = Zeroizing::new(String::new());
        for problem in &mut problems {
            problem.line += offset;
            let _ = writeln!(next, "# error: {problem}");
        }
        let _ = writeln!(next, "{PROBLEMS_END}");
        next.push_str(body);
        body_before = Some(Zeroizing::new(body.to_owned()));
        shown = next;
    }
}

/// The text below the comment and empty lines at the top, which `sauce` does not read.
fn below_comments(text: &str) -> &str {
    let mut rest = text;
    while let Some((line, after)) = rest.split_once('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if !(line.is_empty() || line.starts_with('#')) {
            break;
        }
        rest = after;
    }
    rest
}

/// The text below the marker line that `sauce` put right after `errors` error lines, or all of it when that line is not the marker.
///
/// Only that one line counts, so a note with the text of the marker is never taken for it.
fn below_problems(text: &str, errors: usize) -> &str {
    let mut rest = text;
    for _ in 0..errors {
        match rest.split_once('\n') {
            Some((_, after)) => rest = after,
            None => return text,
        }
    }
    match rest.split_once('\n') {
        Some((line, after)) if line.strip_suffix('\r').unwrap_or(line) == PROBLEMS_END => after,
        _ => text,
    }
}

/// The values of a saved buffer that differ from the stored ones, or every problem in it, those of the YAML and those of the values together.
fn check<'a>(
    text: &str,
    opened: &'a [Opened<'a>],
    names: &[&Name],
) -> Result<Vec<(&'a Opened<'a>, Zeroizing<String>)>, Vec<Problem>> {
    let (found, mut problems) = buffer::parse(text, names);
    let mut changed = Vec::new();
    for Found { name, value, line } in found {
        let opened = opened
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
        let prefix = opened.secret.definition.prefix();
        if !value.starts_with(prefix) {
            problems.push(Problem::at(
                line,
                format!("{name} must start with {prefix}"),
            ));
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

fn listed(names: &[Name]) -> String {
    names
        .iter()
        .map(Name::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Writes `text` to a buffer in a folder of its own in `runtime`, opens it in `editor`, and gives what the editor saved.
fn in_editor(editor: &OsStr, runtime: &Path, text: &[u8]) -> Result<Zeroizing<Vec<u8>>, EditError> {
    let path = runtime.join(format!("sauce-edit-{}", process::id()));
    let folder_error = |source| EditError::Buffer {
        path: path.clone(),
        source,
    };
    // `create` fails when the name exists, so the folder is a new one of mode 0700.
    DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(folder_error)?;
    let buffer = path.join(BUFFER_FILE);
    let folder = Folder { path, buffer };
    if !File::open(&folder.path).is_ok_and(|open| in_memory(&open)) {
        return Err(EditError::NotInMemory(runtime.to_owned()));
    }
    let shown = folder.buffer.clone();
    let buffer_error = |source| EditError::Buffer {
        path: shown.clone(),
        source,
    };
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&folder.buffer)
        .and_then(|mut file| file.write_all(text))
        .map_err(buffer_error)?;
    // When a signal stops sauce while the editor runs, the shell outlives it and removes the buffer and the folder after the editor.
    let mut script = OsString::from("trap : HUP INT TERM; ");
    script.push(editor_command(editor));
    // The parent in `/proc/$$/stat` changes at once when sauce ends, also while sauce waits to be reaped.
    script.push(
        r#" "$1"; status=$?; read -r _ _ _ parent _ < /proc/$$/stat; [ "$parent" = "$3" ] || { rm -f "$1"; rmdir "$2"; }; exit $status"#,
    );
    let mut editor = Command::new("sh");
    crate::identity::without_key(&mut editor);
    editor
        .arg("-c")
        .arg(script)
        .arg("sh")
        .arg(&folder.buffer)
        .arg(&folder.path)
        .arg(process::id().to_string());
    // A terminal editor draws the buffer on its screen, which must not go into a redirected stdout.
    match OpenOptions::new().read(true).write(true).open("/dev/tty") {
        Ok(tty) => {
            let (output, error) = (tty.try_clone(), tty.try_clone());
            editor
                .stdin(tty)
                .stdout(output.map_err(EditError::Start)?)
                .stderr(error.map_err(EditError::Start)?);
        }
        Err(_) => {
            editor.stdout(Stdio::null()).stderr(Stdio::null());
        }
    }
    let status = editor.status().map_err(EditError::Start)?;
    if !status.success() {
        return Err(EditError::Editor(status));
    }
    let saved = fs::read(&folder.buffer).map(Zeroizing::new);
    drop(folder);
    saved.map_err(buffer_error)
}

/// Whether the open folder keeps its files in memory that never goes to disk, from the mount that holds it.
fn in_memory(folder: &File) -> bool {
    // A mount path need not be UTF-8, so the table is read as bytes, and only its ASCII fields are compared.
    let (Ok(fdinfo), Ok(mountinfo)) = (
        fs::read_to_string(format!("/proc/self/fdinfo/{}", folder.as_raw_fd())),
        fs::read("/proc/self/mountinfo"),
    ) else {
        return false;
    };
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .is_some_and(|id| holds_in_memory(id.trim().as_bytes(), &mountinfo))
}

/// Whether the mount with the ID `id` in `mountinfo` is a ramfs, or a tmpfs with `noswap`.
///
/// Any other tmpfs can go to swap, and a swap that is in memory today, such as zram, can write back to disk or get a disk swap next to it.
fn holds_in_memory(id: &[u8], mountinfo: &[u8]) -> bool {
    let Some(line) = mountinfo
        .split(|&byte| byte == b'\n')
        .find(|line| line.split(|&byte| byte == b' ').next() == Some(id))
    else {
        return false;
    };
    let Some(start) = line.windows(3).position(|window| window == b" - ") else {
        return false;
    };
    let mut fields = line[start + 3..].split(|&byte| byte == b' ');
    match (fields.next(), fields.next(), fields.next()) {
        (Some(b"ramfs"), ..) => true,
        (Some(b"tmpfs"), _, Some(options)) => options
            .split(|&byte| byte == b',')
            .any(|option| option == b"noswap"),
        _ => false,
    }
}

/// The command of `editor`, with [`VIM_OPTIONS`] right after its first word when that word runs vim or neovim.
///
/// A command with a quote gets no options, because only `sh` knows where its first word ends, and the word ends at ASCII white space only, as `sh` splits it, so a path may hold any other bytes.
fn editor_command(editor: &OsStr) -> OsString {
    let bytes = editor.as_bytes();
    if bytes.iter().any(|byte| matches!(byte, b'\'' | b'"')) {
        return editor.to_owned();
    }
    let space = |byte: &u8| matches!(byte, b' ' | b'\t' | b'\n');
    let start = bytes
        .iter()
        .position(|byte| !space(byte))
        .unwrap_or(bytes.len());
    let text = &bytes[start..];
    let (command, rest) = text.split_at(text.iter().position(space).unwrap_or(text.len()));
    // A word with shell syntax, such as an assignment or a redirection, is not the command for certain.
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
        editor.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _};

    use super::{VIM_OPTIONS, editor_command, holds_in_memory};

    /// Mount 44 has a root that is not UTF-8, which must not hide the other lines.
    const MOUNTINFO: &[u8] = b"\
22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
40 22 0:40 / /run/user/1000 rw,nosuid,nodev,relatime shared:20 - tmpfs tmpfs rw,size=3240584k,mode=700
41 22 0:41 / /run/sauce rw,nosuid,nodev,noexec,relatime shared:21 - tmpfs none rw,size=16384k,noswap
42 22 0:42 / /run/ram rw,relatime shared:22 - ramfs ramfs rw
43 42 8:17 / /run/ram/edit\\040work rw,relatime shared:23 - ext4 /dev/sdb1 rw
44 22 259:2 /data/\xff /mnt rw,relatime shared:24 - ext4 /dev/nvme0n1p2 rw
";

    #[test]
    fn only_a_ramfs_or_a_tmpfs_with_noswap_holds_the_buffer() {
        let holds = |id: &str| holds_in_memory(id.as_bytes(), MOUNTINFO);
        assert!(holds("42"));
        assert!(holds("41"));
        assert!(!holds("40"));
        assert!(!holds("22"));
        assert!(!holds("43"));
        assert!(!holds("44"));
        assert!(!holds("99"));
    }

    #[test]
    fn vim_options_follow_the_command_word() {
        let command = |editor: &str| editor_command(OsStr::new(editor)).into_string().unwrap();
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
        assert_eq!(editor_command(latin), expected);
        assert_eq!(command("/opt/vim\u{a0}x -p"), "/opt/vim\u{a0}x -p");
        assert_eq!(
            command("\"/opt/my editors/vim\" -p"),
            "\"/opt/my editors/vim\" -p"
        );
        assert_eq!(command("'nvim'"), "'nvim'");
        assert_eq!(command("nano -w"), "nano -w");
    }
}
