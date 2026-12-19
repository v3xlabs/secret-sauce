#[cfg(target_os = "linux")]
use std::env;
use std::{
    io::{self, Write as _},
    process::{Command, ExitStatus, Stdio},
};

use sauce::format::Value;

#[derive(Debug, thiserror::Error)]
pub enum CopyError {
    #[cfg(target_os = "linux")]
    #[error("no clipboard is here, because WAYLAND_DISPLAY and DISPLAY are not set")]
    NoDisplay,
    #[cfg(target_os = "linux")]
    #[error("XDG_RUNTIME_DIR is not set, and wl-copy keeps the value there, in memory")]
    NoRuntimeDir,
    #[cfg(target_os = "linux")]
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
    #[error("cannot write the value to {program}: {source}")]
    Write {
        program: &'static str,
        #[source]
        source: io::Error,
    },
}

#[cfg(target_os = "linux")]
pub fn copy(value: &Value) -> Result<(), CopyError> {
    let set = |name| env::var_os(name).filter(|value| !value.is_empty());
    let (program, mut command) = if set("WAYLAND_DISPLAY").is_some() {
        let runtime = set("XDG_RUNTIME_DIR").ok_or(CopyError::NoRuntimeDir)?;
        let mut command = Command::new("wl-copy");
        // wl-copy spools stdin into TMPDIR, which must be in memory.
        command.env("TMPDIR", runtime);
        ("wl-copy", command)
    } else if set("DISPLAY").is_some() {
        let mut command = Command::new("xclip");
        command.args(["-selection", "clipboard"]);
        ("xclip", command)
    } else {
        return Err(CopyError::NoDisplay);
    };
    let installed = env::var_os("PATH")
        .is_some_and(|path| env::split_paths(&path).any(|folder| folder.join(program).is_file()));
    if !installed {
        return Err(CopyError::Missing(program));
    }
    run(program, &mut command, value)
}

#[cfg(target_os = "macos")]
pub fn copy(value: &Value) -> Result<(), CopyError> {
    run("pbcopy", &mut Command::new("pbcopy"), value)
}

fn run(program: &'static str, command: &mut Command, value: &Value) -> Result<(), CopyError> {
    let start = |source| CopyError::Start { program, source };
    sauce::identity::without_key(command);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(start)?;
    let written = child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(value.expose());
    let status = child.wait().map_err(start)?;
    if !status.success() {
        return Err(CopyError::Failed { program, status });
    }
    written.map_err(|source| CopyError::Write { program, source })
}

#[cfg(test)]
mod tests {
    use std::{io, process::Command};

    use sauce::format::Value;

    use super::{CopyError, run};

    const MORE_THAN_A_PIPE_HOLDS: usize = 1 << 20;

    fn value() -> Value {
        Value::from(vec![b'x'; MORE_THAN_A_PIPE_HOLDS])
    }

    #[test]
    fn a_tool_that_fails_before_it_reads_reports_its_exit_status() {
        let mut command = Command::new("sh");
        command.args(["-c", "exit 3"]);

        let error = run("sh", &mut command, &value()).unwrap_err();

        assert!(
            matches!(&error, CopyError::Failed { status, .. } if status.code() == Some(3)),
            "{error}"
        );
    }

    #[test]
    fn a_tool_that_succeeds_before_it_reads_reports_the_failed_write() {
        let mut command = Command::new("sh");
        command.args(["-c", "exit 0"]);

        let error = run("sh", &mut command, &value()).unwrap_err();

        assert!(
            matches!(&error, CopyError::Write { source, .. } if source.kind() == io::ErrorKind::BrokenPipe),
            "{error}"
        );
    }
}
