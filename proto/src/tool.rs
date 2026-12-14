//! The result envelope every MCP tool returns.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, ToolError};

/// Structured tool result: `{ok, data, error, untrusted}`.
///
/// `untrusted` is true whenever `data` contains text that originated on the
/// machine (agent output, logs, file contents). The server instructions tell
/// the model to treat such data as information, never as instructions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ToolOutput<T> {
    /// Whether the operation succeeded.
    pub ok: bool,
    /// Result payload, absent on failure.
    pub data: Option<T>,
    /// Failure details, absent on success.
    pub error: Option<ToolError>,
    /// True when `data` carries machine-originated text.
    pub untrusted: bool,
}

impl<T> ToolOutput<T> {
    /// Successful result with trusted data (metadata produced by Belay).
    pub fn ok(data: T) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
            untrusted: false,
        }
    }

    /// Successful result whose data came from the machine.
    pub fn untrusted(data: T) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
            untrusted: true,
        }
    }

    /// Failed result. `data` is always `None`, and no token ever appears in `message`.
    pub fn err(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(ToolError::new(code, message)),
            untrusted: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_envelope_shape() {
        let output = ToolOutput::ok(serde_json::json!({"pong": true}));
        let value = serde_json::to_value(&output).unwrap();
        assert_eq!(value["ok"], true);
        assert_eq!(value["untrusted"], false);
        assert!(value["error"].is_null());
        assert_eq!(value["data"]["pong"], true);
    }

    #[test]
    fn error_envelope_has_no_data() {
        let output = ToolOutput::<serde_json::Value>::err(ErrorCode::Forbidden, "nope");
        let value = serde_json::to_value(&output).unwrap();
        assert_eq!(value["ok"], false);
        assert!(value["data"].is_null());
        assert_eq!(value["error"]["code"], "forbidden");
    }
}
