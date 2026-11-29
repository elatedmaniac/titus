//! What a refused request is answered with, and the text check shared by the verifiers.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

#[derive(Debug)]
pub struct Failure(pub u16, pub &'static str);
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (
            StatusCode::from_u16(self.0).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
            Json(json!({"error":self.1})),
        )
            .into_response()
    }
}

pub fn text(value: &Value, limit: usize, empty: bool) -> Result<&str, Failure> {
    let value = value.as_str().ok_or(Failure(422, "invalid_text"))?;
    if value.len() > limit || (!empty && value.is_empty()) || value.chars().any(|c| (c as u32) < 32)
    {
        return Err(Failure(422, "invalid_text"));
    }
    Ok(value)
}
