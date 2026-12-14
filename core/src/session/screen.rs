//! Terminal rendering and output reading helpers.

use std::io::Read;
use std::path::Path;

use belay_proto::{ErrorCode, ToolError};

/// Strip ANSI CSI, OSC, and single-character escape sequences.
pub fn strip_ansi(bytes: &[u8]) -> String {
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte != 0x1b {
            output.push(byte);
            index += 1;
            continue;
        }
        index += 1;
        if index >= bytes.len() {
            break;
        }
        match bytes[index] {
            b'[' => {
                index += 1;
                while index < bytes.len() {
                    let value = bytes[index];
                    index += 1;
                    if (0x40..=0x7e).contains(&value) {
                        break;
                    }
                }
            }
            b']' => {
                index += 1;
                while index < bytes.len() {
                    if bytes[index] == 0x07 {
                        index += 1;
                        break;
                    }
                    if bytes[index] == 0x1b && index + 1 < bytes.len() && bytes[index + 1] == b'\\'
                    {
                        index += 2;
                        break;
                    }
                    index += 1;
                }
            }
            _ => {
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

/// Render the visible screen from a stream of terminal bytes.
pub fn render_screen(bytes: &[u8]) -> String {
    let rows = std::num::NonZeroU16::new(40).unwrap_or(std::num::NonZeroU16::MIN);
    let cols = std::num::NonZeroU16::new(120).unwrap_or(std::num::NonZeroU16::MIN);
    let mut parser = vt100::Parser::new(rows, cols, 200);
    parser.process(bytes);
    parser.screen().contents()
}

/// Read at most `max_bytes` from the tail of a file.
pub fn read_tail(path: &Path, max_bytes: u64) -> Result<Vec<u8>, ToolError> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(ToolError::new(ErrorCode::Internal, error.to_string())),
    };
    let len = file
        .metadata()
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?
        .len();
    let start = len.saturating_sub(max_bytes);
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(start))
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer)
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_colors_and_cursor_moves() {
        let raw = b"\x1b[31mred\x1b[0m plain \x1b[2K\x1b[1;1Hdone";
        assert_eq!(strip_ansi(raw), "red plain done");
    }

    #[test]
    fn screen_contains_recent_lines() {
        let text = render_screen(b"line one\r\nline two\r\n");
        assert!(text.contains("line one"));
        assert!(text.contains("line two"));
    }
}
