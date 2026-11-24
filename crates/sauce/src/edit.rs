use std::{
    env,
    ffi::{OsStr, OsString},
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, BufRead as _, IsTerminal as _, Write as _},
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

use crate::{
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
    #[error("{0} is a key pair, and `sauce rotate {0}` makes a new one with its public key")]
    KeyPair(Name),
    #[error("secret {name}: {source}")]
    Recipe {
        name: Name,
        #[source]
        source: RecipeError,
    },
    #[error("{0} has no file yet, and `sauce set {0}` or `sauce generate` makes it")]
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
    #[error("EDITOR is not set, and sauce edit opens the value in it")]
    NoEditor,
    #[error(
        "XDG_RUNTIME_DIR is not set, and sauce edit keeps the value only in that memory-backed folder"
    )]
    NoRuntimeDir,
    #[error("XDG_RUNTIME_DIR {} is not safe for the value: {reason}", path.display())]
    UnsafeRuntimeDir { path: PathBuf, reason: String },
    #[error(
        "{} can go to disk, and sauce edit keeps the value only on a ramfs or on a tmpfs mounted with noswap",
        .0.display()
    )]
    NotInMemory(PathBuf),
    #[error(
        "pattern {0:?} needs a terminal to confirm each secret; name one secret to edit without a prompt"
    )]
    NotInteractive(String),
    #[error("cannot ask: {0}")]
    Prompt(#[source] io::Error),
    #[error("{0} is at the last version that a file can count")]
    Version(Name),
    #[error("cannot make the buffer {}: {source}", path.display())]
    Buffer {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot start the editor: {0}")]
    Start(#[source] io::Error),
    #[error("the editor exited with {0}, and the value stays as it was")]
    Editor(ExitStatus),
    #[error("the value is empty, and it stays as it was")]
    Empty,
    #[error(transparent)]
    Encrypt(#[from] format::WriteError),
    #[error(transparent)]
    Publish(#[from] PublishError),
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

struct Session<'a> {
    editor: OsString,
    runtime: PathBuf,
    admin: Admin,
    root: &'a Path,
}

enum Answer {
    Yes,
    No,
    Quit,
}

/// Exact names open one value; patterns need a separate confirmation for each value.
pub fn edit(
    machines: &Machines,
    root: &Path,
    pattern: &str,
    identity: Option<&Path>,
) -> Result<(), EditError> {
    if pattern.contains('*') {
        return edit_matching(machines, root, pattern, identity);
    }
    let name = pattern.parse::<Name>()?;
    let secrets = machines.secrets()?;
    let (name, secret) = secrets
        .get_key_value(&name)
        .ok_or_else(|| EditError::NotDeclared(name.clone()))?;
    let bound = bound(name, secret)?;
    let (editor, runtime) = environment()?;
    let (path, text) = load(name, secret, root)?;
    let admin = Admin::find(identity)?;
    let session = Session {
        editor,
        runtime,
        admin,
        root,
    };
    edit_one(name, secret, bound, &path, &text, &session)
}

fn edit_matching(
    machines: &Machines,
    root: &Path,
    pattern: &str,
    identity: Option<&Path>,
) -> Result<(), EditError> {
    let secrets = machines.secrets()?;
    if !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
        return Err(EditError::NotInteractive(pattern.to_owned()));
    }
    let matched: Vec<_> = secrets
        .iter()
        .filter(|(name, _)| matches(pattern, name.as_str()))
        .collect();
    if matched.is_empty() {
        return Err(EditError::NoMatch(pattern.to_owned()));
    }
    let (editor, runtime) = environment()?;
    let session = Session {
        editor,
        runtime,
        admin: Admin::find(identity)?,
        root,
    };

    let mut stderr = io::stderr();
    let mut eligible = Vec::new();
    for (name, secret) in matched {
        let skip = match bound(name, secret) {
            Ok(bound) => match load(name, secret, root) {
                Ok(_) => {
                    eligible.push((name, secret, bound));
                    continue;
                }
                Err(EditError::Missing(_)) => {
                    format!("it has no file, and `sauce set {name}` or `sauce generate` makes it")
                }
                Err(error) => return Err(error),
            },
            Err(EditError::KeyPair(_)) => format!(
                "it is a key pair, and `sauce rotate {name}` makes a new one with its public key"
            ),
            Err(error) => return Err(error),
        };
        writeln!(stderr, "skipped {name}, because {skip}").map_err(EditError::Prompt)?;
    }
    if eligible.is_empty() {
        writeln!(stderr, "no secret that matches {pattern} can be edited")
            .map_err(EditError::Prompt)?;
        return Ok(());
    }

    writeln!(
        stderr,
        "{} secrets match. The editor shows only the value you choose.",
        eligible.len()
    )
    .map_err(EditError::Prompt)?;
    for (name, ..) in &eligible {
        writeln!(stderr, "  {name}").map_err(EditError::Prompt)?;
    }
    for (index, &(name, secret, bound)) in eligible.iter().enumerate() {
        match ask(name).map_err(EditError::Prompt)? {
            Answer::Yes => {
                let (path, text) = load(name, secret, root)?;
                edit_one(name, secret, bound, &path, &text, &session)?;
            }
            Answer::No => {
                writeln!(stderr, "skipped {name}").map_err(EditError::Prompt)?;
            }
            Answer::Quit => {
                writeln!(stderr, "Stopped. These values were not opened:")
                    .map_err(EditError::Prompt)?;
                for (name, ..) in &eligible[index..] {
                    writeln!(stderr, "  {name}").map_err(EditError::Prompt)?;
                }
                return Ok(());
            }
        }
    }
    Ok(())
}

fn ask(name: &Name) -> io::Result<Answer> {
    let mut stderr = io::stderr();
    write!(stderr, "Open {name} in $EDITOR? [y/N/q] ")?;
    stderr.flush()?;
    let mut answer = String::new();
    if io::stdin().lock().read_line(&mut answer)? == 0 {
        // The terminal does not echo the end of input, so the next line would start after the prompt.
        writeln!(stderr)?;
        return Ok(Answer::Quit);
    }
    Ok(match answer.trim() {
        "y" => Answer::Yes,
        "q" => Answer::Quit,
        _ => Answer::No,
    })
}

/// The longest value that the declaration of the secret allows, unless the secret is a key pair, which `sauce rotate` makes.
fn bound(name: &Name, secret: &Secret<'_>) -> Result<usize, EditError> {
    match Recipe::new(secret.definition) {
        Ok(Some(Recipe::Ed25519)) => Err(EditError::KeyPair(name.clone())),
        Ok(recipe) => Ok(secret.definition.bound(recipe.as_ref())),
        Err(source) => Err(EditError::Recipe {
            name: name.clone(),
            source,
        }),
    }
}

fn environment() -> Result<(OsString, PathBuf), EditError> {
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
    Ok((editor, runtime))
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

/// Reads the file of a secret, and refuses it when its readers are not the declared ones, so that an edit never changes who can read the value.
fn load(name: &Name, secret: &Secret<'_>, root: &Path) -> Result<(PathBuf, String), EditError> {
    let path = secret.path(name, root)?;
    let text = format::load(&path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            EditError::Missing(name.clone())
        } else {
            EditError::Read {
                path: path.clone(),
                source,
            }
        }
    })?;
    let (_, readers) = format::look(&text).map_err(|source| EditError::Parse {
        path: path.clone(),
        source,
    })?;
    let declared = readers.iter().all(|reader| secret.readers.contains(reader))
        && secret.readers.iter().all(|reader| readers.contains(reader));
    if !declared {
        return Err(EditError::Readers(name.clone()));
    }
    Ok((path, text))
}

fn edit_one(
    name: &Name,
    secret: &Secret<'_>,
    bound: usize,
    path: &Path,
    text: &str,
    session: &Session<'_>,
) -> Result<(), EditError> {
    let (old, facts) = {
        let _step = Step::show(format!("Opening {name}…"));
        session.admin.open(text, name)?
    };

    let mut new = in_editor(&session.editor, &session.runtime, name, &old)?;
    // Editors end the last line with a newline, which is not part of a value that had none.
    if !old.expose().ends_with(b"\n") && new.ends_with(b"\n") {
        new.pop();
    }
    let new = Value::from(new);
    if new.expose() == old.expose() {
        println!("{name} did not change");
        return Ok(());
    }
    if new.expose().is_empty() {
        return Err(EditError::Empty);
    }

    let facts = Facts {
        version: facts
            .version
            .checked_add(1)
            .ok_or_else(|| EditError::Version(name.clone()))?,
        set: Date::today(),
        expires: certificate::expires(new.expose(), bound).map_or(facts.expires, Certificate::date),
        generator: None,
        revoke: false,
        ..facts
    };
    let step = Step::show(format!("Encrypting {name}…"));
    let update = Update {
        path,
        read: Some(text),
        text: format::write(name, &new, &facts, bound, &secret.readers, gpg::wrap)?,
        public: None,
    };
    publish::publish(session.root, &[update])?;
    drop(step);
    println!("edited {name}, version {}", facts.version);
    Ok(())
}

/// Writes the value to a buffer in a folder of its own in `runtime`, opens it in `editor`, and gives what the editor saved.
fn in_editor(
    editor: &OsStr,
    runtime: &Path,
    name: &Name,
    old: &Value,
) -> Result<Vec<u8>, EditError> {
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
    let buffer = path.join(name.as_str().replace('/', "-"));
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
        .and_then(|mut file| file.write_all(old.expose()))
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
    // A terminal editor draws the value on its screen, which must not go into a redirected stdout.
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
    let new = fs::read(&folder.buffer);
    drop(folder);
    new.map_err(buffer_error)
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
