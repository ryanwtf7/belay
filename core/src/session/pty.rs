//! PTY backend.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;

use belay_proto::{ErrorCode, ToolError};
use portable_pty::{native_pty_system, CommandBuilder, PtySize};

/// A spawned PTY process and its handles.
pub struct PtyLaunch {
    /// Process id.
    pub pid: Option<u32>,
    /// Writer to the child.
    pub writer: Box<dyn Write + Send>,
    /// Reader from the child.
    pub reader: Box<dyn Read + Send>,
    /// Child handle, for waiting.
    pub child: Box<dyn portable_pty::Child + Send>,
}

/// Spawn a command inside a new PTY.
pub fn spawn(
    command: &[String],
    cwd: &Path,
    env: &HashMap<String, String>,
) -> Result<PtyLaunch, ToolError> {
    let Some(program) = command.first() else {
        return Err(ToolError::new(
            ErrorCode::InvalidRequest,
            "agent command is empty",
        ));
    };
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: 40,
            cols: 120,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|error| ToolError::new(ErrorCode::Internal, format!("openpty failed: {error}")))?;

    let mut builder = CommandBuilder::new(program);
    builder.args(&command[1..]);
    builder.cwd(cwd);
    builder.env("TERM", "xterm-256color");
    for (key, value) in env {
        builder.env(key, value);
    }
    let child = pair
        .slave
        .spawn_command(builder)
        .map_err(|error| ToolError::new(ErrorCode::Internal, format!("spawn failed: {error}")))?;
    drop(pair.slave);

    let reader = pair.master.try_clone_reader().map_err(|error| {
        ToolError::new(ErrorCode::Internal, format!("pty reader failed: {error}"))
    })?;
    let writer = pair.master.take_writer().map_err(|error| {
        ToolError::new(ErrorCode::Internal, format!("pty writer failed: {error}"))
    })?;
    let pid = child.process_id();
    Ok(PtyLaunch {
        pid,
        writer,
        reader,
        child,
    })
}
