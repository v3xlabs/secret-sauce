use std::{
    env,
    io::{self, Write as _},
    process::{Command, ExitStatus, Stdio},
    thread,
    time::Duration,
};

use sauce::format::Value;

pub const CLEAR_SECONDS: &str = "30";

const FAILURE_WINDOW: Duration = Duration::from_millis(500);

#[derive(Debug, thiserror::Error)]
pub enum CopyError {
    #[error("no clipboard is here, because WAYLAND_DISPLAY and DISPLAY are not set")]
    NoDisplay,
    #[error("XDG_RUNTIME_DIR is not set, and wl-copy keeps the value there, in memory")]
    NoRuntimeDir,
    #[error("{0} is not installed, and sauce copies with it on this display")]
    Missing(&'static str),
    #[error("{program} stopped with {status}, so the clipboard does not hold the value")]
    Failed {
        program: &'static str,
        status: ExitStatus,
    },
    #[error("cannot start {program}: {source}")]
    Start {
        program: &'static str,
        #[source]
        source: io::Error,
    },
}

pub fn copy(value: &Value) -> Result<(), CopyError> {
    let set = |name| env::var_os(name).filter(|value| !value.is_empty());
    let mut command = Command::new("timeout");
    sauce::identity::without_key(&mut command);
    let program = if set("WAYLAND_DISPLAY").is_some() {
        let runtime = set("XDG_RUNTIME_DIR").ok_or(CopyError::NoRuntimeDir)?;
        command
            // wl-copy spools stdin into TMPDIR, which must be in memory.
            .env("TMPDIR", runtime)
            .args([CLEAR_SECONDS, "wl-copy", "--foreground"]);
        "wl-copy"
    } else if set("DISPLAY").is_some() {
        command.args([CLEAR_SECONDS, "xclip", "-selection", "clipboard", "-quiet"]);
        "xclip"
    } else {
        return Err(CopyError::NoDisplay);
    };
    let installed = env::var_os("PATH")
        .is_some_and(|path| env::split_paths(&path).any(|folder| folder.join(program).is_file()));
    if !installed {
        return Err(CopyError::Missing(program));
    }
    let start = |source| CopyError::Start { program, source };
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(start)?;
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(value.expose())
        .map_err(start)?;
    thread::sleep(FAILURE_WINDOW);
    match child.try_wait().map_err(start)? {
        Some(status) => Err(CopyError::Failed { program, status }),
        None => Ok(()),
    }
}
