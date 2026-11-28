//! Durable completion delivery. Receiver acceptance transfers retry ownership to its inbox.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::Outcome;

#[derive(Clone)]
pub struct Notifier {
    url: String,
    token: String,
    client: reqwest::Client,
}

/// `CONTROL_OPERATION_NOTIFY_URL` and `CONTROL_OPERATION_NOTIFY_TOKEN` (or `_TOKEN_FILE`);
/// None when either is absent, which disables notification entirely.
pub fn from_environment() -> Option<Arc<Notifier>> {
    let url = std::env::var("CONTROL_OPERATION_NOTIFY_URL").ok()?;
    let token = std::env::var("CONTROL_OPERATION_NOTIFY_TOKEN")
        .ok()
        .or_else(|| {
            std::fs::read_to_string(std::env::var("CONTROL_OPERATION_NOTIFY_TOKEN_FILE").ok()?).ok()
        })
        .map(|t| t.trim().to_string())
        .filter(|t| t.len() >= 32)?;
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return None;
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .ok()?;
    Some(Arc::new(Notifier { url, token, client }))
}

pub fn outcome_name(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Succeeded => "succeeded",
        Outcome::Failed => "failed",
        Outcome::Cancelled => "cancelled",
        Outcome::Unknown => "unknown",
    }
}

/// What the bot gets: identifiers and the verdict, never the operation's result
/// body (which may hold query output the thread is not entitled to see).
pub fn payload(
    operation_id: &str,
    resource_id: &str,
    kind: &str,
    action: &str,
    principal_id: &str,
    outcome: Outcome,
    result: Option<&Value>,
) -> Value {
    let error = result
        .and_then(|r| r.get("error"))
        .and_then(Value::as_str)
        .map(|message| message.chars().take(256).collect::<String>());
    json!({
        "operation_id": operation_id,
        "resource_id": resource_id,
        "kind": kind,
        "action": action,
        "principal_id": principal_id,
        "outcome": outcome_name(outcome),
        "error": error,
    })
}

impl Notifier {
    /// A durable caller owns retries and marks delivery only after receiver acceptance.
    pub async fn deliver(&self, body: &Value) -> bool {
        matches!(self.client.post(&self.url).bearer_auth(&self.token).json(body).send().await,
            Ok(response) if response.status().is_success())
    }
}

impl crate::Store {
    pub fn pending_notifications(&self) -> crate::Result<Vec<(String, Value)>> {
        let mut stmt = self.db.prepare("SELECT operation,body FROM operation_notifications WHERE delivered=0 ORDER BY rowid LIMIT 32")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        rows.map(|r| {
            let (id, body) = r?;
            Ok((
                id,
                serde_json::from_str(&body).map_err(|_| crate::Error::Unavailable)?,
            ))
        })
        .collect()
    }

    pub fn notification_delivered(&self, id: &str) -> crate::Result<()> {
        self.db.execute(
            "UPDATE operation_notifications SET delivered=1 WHERE operation=?",
            [id],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_carries_verdict_and_error_but_not_results() {
        let result = json!({"error": "query_validation_failed", "rows": [[1, 2, 3]]});
        let p = payload(
            "op",
            "res",
            "graph",
            "provision",
            "p1",
            Outcome::Failed,
            Some(&result),
        );
        assert_eq!(p["outcome"], "failed");
        assert_eq!(p["error"], "query_validation_failed");
        assert!(p.get("rows").is_none() && p.get("result").is_none());
        let ok = payload(
            "op",
            "res",
            "graph",
            "provision",
            "p1",
            Outcome::Succeeded,
            None,
        );
        assert_eq!(ok["outcome"], "succeeded");
        assert!(ok["error"].is_null());
        let bounded = payload(
            "op",
            "res",
            "graph",
            "write",
            "p1",
            Outcome::Failed,
            Some(&json!({"error":"x".repeat(10000)})),
        );
        assert_eq!(bounded["error"].as_str().unwrap().len(), 256);
    }
}
