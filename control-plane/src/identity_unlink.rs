//! `/unlink` on the link host: a signed-in person removes their own account link.
//!
//! The onboarding page links here but cannot do this itself: its cookie proves possession of
//! an invitation link and nothing more. Here Cloudflare Access has verified the Google
//! account, and that account's own binding is the only one this can remove. `GET` shows both
//! accounts and a confirmation form; `POST` does what `/logout` does in Discord
//! (`identity_api::unlink`): credentials revoked, the Cloudflare session queued for logout,
//! the binding deleted. The invitation stays used, so linking again starts from `/login`.
use crate::{
    Error, Result,
    identity_writes::{IdentityWrites, address, audit, constant_equal, escape, page, secured},
};
use axum::{
    http::{HeaderMap, Method, StatusCode, Uri},
    response::Response,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;

pub(crate) const PATH: &str = "/unlink";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    csrf: String,
}

pub fn matches(method: &Method, uri: &Uri) -> bool {
    (method == Method::GET && uri.path() == "/unlink")
        || (method == Method::POST && uri.path() == "/unlink")
}

/// The Discord account bound to `email`, with the name its invitation page showed if any.
fn bound(db: &Connection, email: &str) -> Result<Option<(String, String)>> {
    Ok(db
        .query_row(
            "SELECT b.discord_id,COALESCE((SELECT page_tag FROM invitation i WHERE i.discord_id=b.discord_id),b.discord_id) FROM binding b WHERE b.google_email=?",
            [email],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

/// What the page says once there is no link (just removed, or never there).
fn unlinked(writes: &IdentityWrites, db: &Connection, discord: Option<&str>) -> Result<Response> {
    let back = match discord {
        Some(discord) => writes.back_to_page(db, discord)?,
        None => String::new(),
    };
    Ok(page(
        "Not linked",
        &format!(
            "<p>This Google account is not linked to a Discord account. To link again, run <strong>/login</strong> in the Discord server.</p>{back}"
        ),
    ))
}

impl IdentityWrites {
    pub async fn unlink_page(
        self: Arc<Self>,
        method: Method,
        headers: HeaderMap,
        body: Vec<u8>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Response {
        let Ok(claims) = self.verified(&headers).await else {
            let mut response = page(
                "Sign-in required",
                "<p>Sign in through Cloudflare Access and open this page again.</p>",
            );
            *response.status_mut() = StatusCode::UNAUTHORIZED;
            return secured(response);
        };
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            self.unlink(&method, &headers, &body, &claims)
        })
        .await;
        secured(match result {
            Ok(Ok(response)) => response,
            result => {
                let (status, heading, text) = match result {
                    Ok(Err(Error::Denied | Error::Invalid)) => (
                        StatusCode::FORBIDDEN,
                        "Unlink refused",
                        "<p>This request did not come from the confirmation page. Open the unlink page again and confirm there.</p>",
                    ),
                    _ => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Unlink unavailable",
                        "<p>The identity service is temporarily unavailable. Nothing was changed; try again in a few minutes.</p>",
                    ),
                };
                let mut response = page(heading, text);
                *response.status_mut() = status;
                response
            }
        })
    }

    fn unlink(
        &self,
        method: &Method,
        headers: &HeaderMap,
        body: &[u8],
        claims: &Value,
    ) -> Result<Response> {
        let email = claims["email"].as_str().ok_or(Error::Denied)?;
        let mut db = self.database.lock()?;
        let Some((discord, tag)) = bound(&db, email)? else {
            return unlinked(self, &db, None);
        };
        // Bound to this binding: the form stops working once the link is gone.
        let csrf = self.csrf(&format!("unlink:{discord}"), email);
        if method == Method::GET {
            return Ok(page(
                "Unlink your accounts",
                &format!(
                    "<dl><dt>Google account</dt><dd>{}</dd><dt>Discord account</dt><dd>{}</dd></dl><p>Unlinking signs this Google account out of Titus and stops Titus answering that Discord account. Your invitation is already used: to link again, run <strong>/login</strong> in the Discord server.</p><form method=\"post\" action=\"{PATH}\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><button type=\"submit\">Unlink accounts</button></form>",
                    address(email),
                    escape(&tag),
                ),
            ));
        }
        let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
        if header("content-type").and_then(|v| v.split(';').next())
            != Some("application/x-www-form-urlencoded")
            || header("origin") != Some(self.public_url.as_str())
        {
            return Err(Error::Denied);
        }
        let form: Confirm = serde_urlencoded::from_bytes(body).map_err(|_| Error::Invalid)?;
        if !constant_equal(form.csrf.as_bytes(), csrf.as_bytes()) {
            return Err(Error::Denied);
        }
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        crate::identity_api::unlink(&tx, &discord)?;
        audit(
            &tx,
            &discord,
            Some(email),
            "unlink_self",
            Some("from the unlink page"),
            "",
        )?;
        tx.commit()?;
        let response = unlinked(self, &db, Some(&discord))?;
        drop(db);
        crate::identity_projection::publish(&self.database)?;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_get_and_post_on_the_one_path_match() {
        let route = |method: Method, path: &str| matches(&method, &path.parse().unwrap());
        assert!(route(Method::GET, "/unlink"));
        assert!(route(Method::POST, "/unlink"));
        assert!(!route(Method::DELETE, "/unlink"));
        assert!(!route(Method::GET, "/unlink/"));
        assert!(!route(Method::GET, "/link"));
    }

    #[test]
    fn the_binding_is_found_by_its_google_address_only() {
        let dir = std::env::temp_dir().join(format!("unlink-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut db = crate::identity_startup::open(&dir.join("bindings.sqlite")).unwrap();
        crate::identity_startup::migrate(&mut db).unwrap();
        db.execute(
            "INSERT INTO binding(discord_id,google_email,linked_at,reattest_by) VALUES ('123456789012345678','sam@example.com',1,2)",
            [],
        )
        .unwrap();
        // Without an invitation page the Discord id stands in for the name.
        assert_eq!(
            bound(&db, "sam@example.com").unwrap(),
            Some(("123456789012345678".into(), "123456789012345678".into()))
        );
        assert_eq!(bound(&db, "other@example.com").unwrap(), None);
        // Removing the link is `identity_api::unlink`, the function `/logout` reaches.
        let tx = db.transaction().unwrap();
        assert_eq!(
            crate::identity_api::unlink(&tx, "123456789012345678").unwrap()["unlinked"],
            true
        );
        tx.commit().unwrap();
        assert_eq!(bound(&db, "sam@example.com").unwrap(), None);
    }
}
