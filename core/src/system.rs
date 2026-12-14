//! Host, systemd, and Docker status.

use std::process::Command;

use belay_proto::{ErrorCode, ToolError};
use serde_json::json;

/// Host metrics.
pub fn host_status() -> Result<serde_json::Value, ToolError> {
    let load = read_first_line("/proc/loadavg")?;
    let loads: Vec<&str> = load.split_whitespace().take(3).collect();
    let uptime = read_first_line("/proc/uptime")?
        .split_whitespace()
        .next()
        .and_then(|value| value.parse::<f64>().ok())
        .unwrap_or(0.0);
    let cpu_count = std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1);
    let (mem_total, mem_available) = meminfo()?;
    let disk = disk_usage("/")?;
    let (rx, tx) = net_bytes()?;
    Ok(json!({
        "cpu_count": cpu_count,
        "load": {
            "one": loads.first().and_then(|value| value.parse::<f64>().ok()),
            "five": loads.get(1).and_then(|value| value.parse::<f64>().ok()),
            "fifteen": loads.get(2).and_then(|value| value.parse::<f64>().ok()),
        },
        "memory": {
            "total": mem_total,
            "available": mem_available,
            "used": mem_total.saturating_sub(mem_available),
        },
        "disk": disk,
        "network": { "rx_bytes": rx, "tx_bytes": tx },
        "uptime_s": uptime as u64,
    }))
}

/// `systemctl show` for a unit.
pub fn service_status(unit: &str) -> Result<serde_json::Value, ToolError> {
    validate_name(unit)?;
    let output = Command::new("systemctl")
        .args([
            "show",
            unit,
            "--no-pager",
            "--property=ActiveState,SubState,MainPID,ExecMainStatus,UnitFileState",
        ])
        .output()
        .map_err(command_error)?;
    if !output.status.success() {
        return Err(ToolError::new(
            ErrorCode::NotFound,
            format!("unit {unit} is unavailable"),
        ));
    }
    Ok(
        json!({ "unit": unit, "properties": parse_properties(&String::from_utf8_lossy(&output.stdout)) }),
    )
}

/// Recent journal lines for a unit.
pub fn service_logs(unit: &str, lines: u64) -> Result<serde_json::Value, ToolError> {
    validate_name(unit)?;
    let lines = lines.clamp(1, 2000).to_string();
    let output = Command::new("journalctl")
        .args(["-u", unit, "-n", &lines, "--no-pager", "--output=short-iso"])
        .output()
        .map_err(command_error)?;
    if !output.status.success() {
        return Err(ToolError::new(
            ErrorCode::NotFound,
            format!("journal unavailable for {unit}"),
        ));
    }
    Ok(json!({ "unit": unit, "lines": String::from_utf8_lossy(&output.stdout) }))
}

/// Restart a unit.
pub fn service_restart(unit: &str) -> Result<serde_json::Value, ToolError> {
    validate_name(unit)?;
    let output = Command::new("systemctl")
        .args(["restart", unit])
        .output()
        .map_err(command_error)?;
    if !output.status.success() {
        return Err(ToolError::new(
            ErrorCode::Internal,
            format!(
                "restart failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    Ok(json!({ "unit": unit, "restarted": true }))
}

/// Running containers.
pub fn docker_ps() -> Result<serde_json::Value, ToolError> {
    let output = Command::new("docker")
        .args([
            "ps",
            "--format",
            "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}",
        ])
        .output()
        .map_err(command_error)?;
    if !output.status.success() {
        return Err(ToolError::new(
            ErrorCode::Internal,
            "docker is unavailable or the daemon is not running",
        ));
    }
    let containers: Vec<serde_json::Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut parts = line.split('\t');
            Some(json!({
                "id": parts.next()?,
                "name": parts.next().unwrap_or_default(),
                "image": parts.next().unwrap_or_default(),
                "status": parts.next().unwrap_or_default(),
            }))
        })
        .collect();
    Ok(json!({ "containers": containers }))
}

/// Container logs.
pub fn docker_logs(container: &str, lines: u64) -> Result<serde_json::Value, ToolError> {
    validate_name(container)?;
    let lines = lines.clamp(1, 2000).to_string();
    let output = Command::new("docker")
        .args(["logs", "--tail", &lines, container])
        .output()
        .map_err(command_error)?;
    if !output.status.success() {
        return Err(ToolError::new(
            ErrorCode::NotFound,
            format!("container {container} is unavailable"),
        ));
    }
    Ok(json!({
        "container": container,
        "stdout": String::from_utf8_lossy(&output.stdout),
        "stderr": String::from_utf8_lossy(&output.stderr),
    }))
}

fn validate_name(value: &str) -> Result<(), ToolError> {
    if value.is_empty()
        || value.starts_with('-')
        || value.len() > 128
        || !value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '@' | ':'))
    {
        return Err(ToolError::new(
            ErrorCode::InvalidRequest,
            "invalid unit or container name",
        ));
    }
    Ok(())
}

fn read_first_line(path: &str) -> Result<String, ToolError> {
    std::fs::read_to_string(path)
        .map(|text| text.lines().next().unwrap_or_default().to_owned())
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))
}

fn meminfo() -> Result<(u64, u64), ToolError> {
    let text = std::fs::read_to_string("/proc/meminfo")
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    let mut total = 0;
    let mut available = 0;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("MemTotal:") => {
                total = parts
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0)
                    * 1024
            }
            Some("MemAvailable:") => {
                available = parts
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0)
                    * 1024
            }
            _ => {}
        }
    }
    Ok((total, available))
}

fn disk_usage(path: &str) -> Result<serde_json::Value, ToolError> {
    let output = Command::new("df")
        .args(["-P", "-B1", path])
        .output()
        .map_err(command_error)?;
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().nth(1).unwrap_or_default();
    let fields: Vec<&str> = line.split_whitespace().collect();
    Ok(json!({
        "path": path,
        "total": fields.get(1).and_then(|v| v.parse::<u64>().ok()),
        "used": fields.get(2).and_then(|v| v.parse::<u64>().ok()),
        "available": fields.get(3).and_then(|v| v.parse::<u64>().ok()),
        "percent": fields.get(4).and_then(|v| v.trim_end_matches('%').parse::<u64>().ok()),
    }))
}

fn net_bytes() -> Result<(u64, u64), ToolError> {
    let text = std::fs::read_to_string("/proc/net/dev")
        .map_err(|error| ToolError::new(ErrorCode::Internal, error.to_string()))?;
    let mut rx = 0;
    let mut tx = 0;
    for line in text.lines().skip(2) {
        let Some((_, rest)) = line.split_once(':') else {
            continue;
        };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() > 8 {
            rx += fields[0].parse::<u64>().unwrap_or(0);
            tx += fields[8].parse::<u64>().unwrap_or(0);
        }
    }
    Ok((rx, tx))
}

fn parse_properties(text: &str) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=') {
            map.insert(key.to_owned(), serde_json::Value::String(value.to_owned()));
        }
    }
    serde_json::Value::Object(map)
}

fn command_error(error: std::io::Error) -> ToolError {
    ToolError::new(ErrorCode::Internal, error.to_string())
}
