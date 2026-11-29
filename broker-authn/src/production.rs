//! Secrets read from files the deployment mounts.
use crate::runtime::Failure;
use std::io::Read;

pub fn secret(path: &str) -> Result<String, Failure> {
    let mut value = String::new();
    std::fs::File::open(path)
        .map_err(|_| Failure(503, "secret_unavailable"))?
        .take(8193)
        .read_to_string(&mut value)
        .map_err(|_| Failure(503, "secret_unavailable"))?;
    let value = value.trim();
    if value.is_empty() || value.len() > 8192 || value.chars().any(char::is_control) {
        return Err(Failure(503, "secret_unavailable"));
    }
    Ok(value.into())
}
