//! The onboarding page's server side (docs/access-and-onboarding.md, "Onboarding page").
//!
//! An invitation names a Discord account. The bot asks for a page link for it
//! (`POST /invite-pages`), which carries a single secret; only its hash is stored, on the
//! invitation row, so the link dies with the invitation. Opening the link
//! (`GET /invite-page/enter`) moves the secret from the address into an HttpOnly cookie and
//! redirects to the page. nginx serves the page only to a browser whose cookie
//! `GET /invite-page/session` accepts, and the page starts the Google link ceremony with
//! `POST /invite-page/link`, which mints the same single-use link `/login` does.
//!
//! The page is public (an invitee has no Cloudflare Access identity yet). The cookie proves
//! possession of the invitation link and nothing more: binding a Google account still
//! happens only on the Access-protected `/link`, under the rules in `identity_writes`.
use crate::{
    Error, Result,
    identity_writes::{IdentityWrites, audit, hash, random, secured},
};
use axum::{
    Json,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

/// `__Host-`: the browser sends it only to this exact host, over TLS, for every path.
pub(crate) const COOKIE: &str = "__Host-titus_invite";
/// The header the page sets on its requests; a cross-site form cannot.
const REQUESTED_WITH: &str = "titus-onboarding";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PageRequest {
    discord_id: String,
    discord_tag: String,
}
#[derive(Deserialize)]
struct Enter {
    #[serde(default)]
    t: String,
}

/// A live invitation, found by its page secret.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Invited {
    pub(crate) discord: String,
    pub(crate) tier: String,
    pub(crate) email: Option<String>,
    pub(crate) tag: Option<String>,
    pub(crate) expires: u64,
    /// The invitation was used to link an account.
    pub(crate) linked: bool,
    /// That link still stands (it ends with `/logout`, the unlink page or an admin).
    pub(crate) bound: bool,
}

pub fn matches(method: &Method, uri: &Uri) -> bool {
    (method == Method::POST && uri.path() == "/invite-pages")
        || (method == Method::GET && uri.path() == "/invite-page/enter")
        || (method == Method::GET && uri.path() == "/invite-page/session")
        || (method == Method::POST && uri.path() == "/invite-page/link")
}

/// Give `discord`'s live, unused invitation a new page secret (the earlier one stops
/// working) and return it with the invitation's expiry. `Missing` when there is none.
pub(crate) fn issue(db: &Connection, discord: &str, tag: &str, now: u64) -> Result<(String, u64)> {
    let token = random()?;
    let changed = db.execute(
        "UPDATE invitation SET page_token_sha256=?,page_tag=? WHERE discord_id=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>?",
        params![hash(&token), tag, discord, now],
    )?;
    if changed != 1 {
        return Err(Error::Missing);
    }
    let expires = db.query_row(
        "SELECT expires_at FROM invitation WHERE discord_id=?",
        [discord],
        |r| r.get(0),
    )?;
    audit(db, discord, None, "page_issued", None, "")?;
    Ok((token, expires))
}

/// The invitation `token` opens: not revoked and not expired. A used invitation still
/// answers until it expires, so the page can show that setup is complete.
pub(crate) fn invited(db: &Connection, token: &str, now: u64) -> Result<Option<Invited>> {
    if !(16..=128).contains(&token.len()) {
        return Ok(None);
    }
    Ok(db
        .query_row(
            "SELECT discord_id,tier,email,page_tag,expires_at,consumed_at,EXISTS(SELECT 1 FROM binding b WHERE b.discord_id=invitation.discord_id) FROM invitation WHERE page_token_sha256=? AND revoked_at IS NULL AND expires_at>?",
            params![hash(token), now],
            |r| {
                Ok(Invited {
                    discord: r.get(0)?,
                    tier: r.get(1)?,
                    email: r.get(2)?,
                    tag: r.get(3)?,
                    expires: r.get(4)?,
                    linked: r.get::<_, Option<u64>>(5)?.is_some(),
                    bound: r.get(6)?,
                })
            },
        )
        .optional()?)
}

/// Where a linked person goes next, each absent when this deployment has no such place.
#[derive(Default)]
pub(crate) struct Places<'a> {
    pub(crate) google_data: Option<&'a str>,
    pub(crate) unlink: Option<&'a str>,
    pub(crate) tickets: Option<&'a str>,
}

/// What the page shows for an invitation. `unlinked` is a used invitation whose link has
/// since been removed. The places are sent only while the account is linked: they all sit
/// behind Cloudflare Access, which admits a linked person and nobody else from this page.
pub(crate) fn session(invited: &Invited, places: &Places) -> Value {
    let state = match (invited.linked, invited.bound) {
        (false, _) => "invited",
        (true, true) => "linked",
        (true, false) => "unlinked",
    };
    let is_linked = state == "linked";
    let linked = |place: Option<&str>| if is_linked { json!(place) } else { Value::Null };
    json!({
        "state": state,
        "tier": invited.tier,
        "discord_tag": invited.tag,
        "email": invited.email,
        "expires_at": invited.expires,
        "google_data_url": linked(places.google_data),
        "unlink_url": linked(places.unlink),
        "tickets_url": linked(places.tickets),
    })
}

/// The tickets page's address (`LINK_TICKETS_URL`), when it is an https one.
fn tickets_url() -> Option<String> {
    std::env::var("LINK_TICKETS_URL").ok().filter(|value| {
        value
            .parse::<Uri>()
            .is_ok_and(|uri| uri.scheme_str() == Some("https"))
    })
}

/// The page secret in a request's `Cookie` header.
pub(crate) fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all("cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

/// `Set-Cookie` holding `token` for `seconds`; zero seconds removes the cookie.
pub(crate) fn set_cookie(token: &str, seconds: u64) -> String {
    format!("{COOKIE}={token}; Path=/; Max-Age={seconds}; Secure; HttpOnly; SameSite=Lax")
}

fn refusal(status: StatusCode, detail: &str) -> Response {
    (status, Json(json!({"detail": detail}))).into_response()
}

impl IdentityWrites {
    /// Where the "connect Google data" consent starts, when that feature is configured.
    fn google_data_url(&self) -> Option<String> {
        crate::identity_google::offered().then(|| format!("{}/broker-google", self.public_url))
    }

    pub async fn invite_page(
        self: Arc<Self>,
        headers: HeaderMap,
        uri: Uri,
        body: Vec<u8>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Response {
        let Some(base) = self.onboarding_url.clone() else {
            return secured(refusal(
                StatusCode::NOT_FOUND,
                "The onboarding page is not configured.",
            ));
        };
        if uri.path() == "/invite-pages" && !self.workload(&headers) {
            return secured(refusal(
                StatusCode::UNAUTHORIZED,
                "Internal API requires a bearer token.",
            ));
        }
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            match uri.path() {
                "/invite-pages" => self.page_link(&base, &body),
                "/invite-page/enter" => self.enter(&base, &uri),
                "/invite-page/session" => self.page_session(&headers),
                _ => self.page_link_ceremony(&base, &headers),
            }
        })
        .await;
        secured(match result {
            Ok(Ok(response)) => response,
            Ok(Err(Error::Denied)) => refusal(
                StatusCode::UNAUTHORIZED,
                "This page needs a valid invitation.",
            ),
            Ok(Err(Error::Missing)) => refusal(StatusCode::GONE, "This invitation has ended."),
            Ok(Err(Error::Invalid)) => {
                refusal(StatusCode::UNPROCESSABLE_ENTITY, "Request refused.")
            }
            Ok(Err(Error::Conflict)) => refusal(
                StatusCode::CONFLICT,
                "Too many setup links were requested, or another change to this account is pending. Wait a few minutes.",
            ),
            _ => refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "The identity service is temporarily unavailable.",
            ),
        })
    }

    /// `POST /invite-pages` (the bot): a page link for one invited Discord account.
    fn page_link(&self, base: &str, body: &[u8]) -> Result<Response> {
        let request: PageRequest = serde_json::from_slice(body).map_err(|_| Error::Invalid)?;
        crate::identity_api::discord(&request.discord_id)?;
        if request.discord_tag.is_empty() || request.discord_tag.chars().count() > 128 {
            return Err(Error::Invalid);
        }
        let now = jsonwebtoken::get_current_timestamp();
        let mut db = self.database.lock()?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let (token, expires) = issue(&tx, &request.discord_id, &request.discord_tag, now)?;
        tx.commit()?;
        Ok(
            Json(json!({"url": format!("{base}/i/{token}"), "expires_at": expires}))
                .into_response(),
        )
    }

    /// `GET /invite-page/enter?t=`.
    fn enter(&self, base: &str, uri: &Uri) -> Result<Response> {
        let form: Enter =
            serde_urlencoded::from_str(uri.query().unwrap_or("")).map_err(|_| Error::Invalid)?;
        entered(
            &*self.database.lock()?,
            base,
            &form.t,
            jsonwebtoken::get_current_timestamp(),
        )
    }

    /// `GET /invite-page/session`: the page's state, and nginx's gate for the page itself.
    fn page_session(&self, headers: &HeaderMap) -> Result<Response> {
        let invited = holder(
            &*self.database.lock()?,
            headers,
            jsonwebtoken::get_current_timestamp(),
        )?;
        let (google_data, tickets) = (self.google_data_url(), tickets_url());
        let unlink = format!("{}{}", self.public_url, crate::identity_unlink::PATH);
        let places = Places {
            google_data: google_data.as_deref(),
            unlink: Some(&unlink),
            tickets: tickets.as_deref(),
        };
        Ok(Json(session(&invited, &places)).into_response())
    }

    /// `POST /invite-page/link`: the single-use Google link for the invited account.
    fn page_link_ceremony(&self, base: &str, headers: &HeaderMap) -> Result<Response> {
        from_the_page(base, headers)?;
        let invited = holder(
            &*self.database.lock()?,
            headers,
            jsonwebtoken::get_current_timestamp(),
        )?;
        if invited.linked {
            return Err(Error::Missing);
        }
        let tag = invited.tag.as_deref().unwrap_or("Discord account");
        Ok(Json(self.mint_for(&invited.discord, tag)?).into_response())
    }
}

/// Trade a link's secret for the cookie and go to the page. A dead link goes there too,
/// with the cookie removed, and the page's gate refuses it.
fn entered(db: &Connection, base: &str, token: &str, now: u64) -> Result<Response> {
    let cookie = match invited(db, token, now)? {
        Some(invited) => set_cookie(token, invited.expires.saturating_sub(now)),
        None => set_cookie("", 0),
    };
    let mut response = (StatusCode::SEE_OTHER, [("location", format!("{base}/"))]).into_response();
    response.headers_mut().insert(
        "set-cookie",
        HeaderValue::from_str(&cookie).map_err(|_| Error::Invalid)?,
    );
    Ok(response)
}

/// The invitation a request's cookie opens; `Denied` without a live one.
fn holder(db: &Connection, headers: &HeaderMap, now: u64) -> Result<Invited> {
    invited(db, cookie(headers).ok_or(Error::Denied)?, now)?.ok_or(Error::Denied)
}

/// A write must come from the page's own script: the header a form cannot set, and the
/// page's origin.
fn from_the_page(base: &str, headers: &HeaderMap) -> Result<()> {
    let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    if header("x-requested-with") != Some(REQUESTED_WITH) || header("origin") != Some(base) {
        return Err(Error::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DISCORD: &str = "123456789012345678";

    fn database() -> Connection {
        let dir = std::env::temp_dir().join(format!("invite-page-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut db = crate::identity_startup::open(&dir.join("bindings.sqlite")).unwrap();
        crate::identity_startup::migrate(&mut db).unwrap();
        db
    }
    fn invite(db: &Connection, expires: u64, email: Option<&str>) {
        db.execute(
            "INSERT INTO invitation(discord_id,tier,invited_by,created_at,expires_at,invitation_id,email) VALUES (?,?,?,?,?,?,?)",
            params![DISCORD, "reader", "owner@example.com", 100, expires, "inv-1", email],
        )
        .unwrap();
    }

    #[test]
    fn a_page_link_opens_only_its_own_live_invitation() {
        let db = database();
        assert!(matches!(
            issue(&db, DISCORD, "Sam (@sam)", 200),
            Err(Error::Missing)
        ));
        invite(&db, 1000, Some("sam@example.com"));
        let (token, expires) = issue(&db, DISCORD, "Sam (@sam)", 200).unwrap();
        assert_eq!(expires, 1000);
        // Only the hash is stored.
        let stored: String = db
            .query_row("SELECT page_token_sha256 FROM invitation", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, hash(&token));
        assert_ne!(stored, token);

        let found = invited(&db, &token, 200).unwrap().unwrap();
        assert_eq!(
            found,
            Invited {
                discord: DISCORD.into(),
                tier: "reader".into(),
                email: Some("sam@example.com".into()),
                tag: Some("Sam (@sam)".into()),
                expires: 1000,
                linked: false,
                bound: false,
            }
        );
        for wrong in ["", "short", &"x".repeat(43), &"y".repeat(200)] {
            assert_eq!(invited(&db, wrong, 200).unwrap(), None, "{wrong}");
        }
        // Expired, then revoked.
        assert_eq!(invited(&db, &token, 1000).unwrap(), None);
        db.execute("UPDATE invitation SET revoked_at=300", [])
            .unwrap();
        assert_eq!(invited(&db, &token, 200).unwrap(), None);
    }

    #[test]
    fn a_new_page_link_replaces_the_earlier_one() {
        let db = database();
        invite(&db, 1000, None);
        let (first, _) = issue(&db, DISCORD, "Sam", 200).unwrap();
        let (second, _) = issue(&db, DISCORD, "Sam", 201).unwrap();
        assert_eq!(invited(&db, &first, 202).unwrap(), None);
        assert!(invited(&db, &second, 202).unwrap().is_some());
    }

    #[test]
    fn a_used_invitation_shows_as_linked_and_takes_no_new_page_link() {
        let db = database();
        invite(&db, 1000, None);
        let (token, _) = issue(&db, DISCORD, "Sam", 200).unwrap();
        db.execute("UPDATE invitation SET consumed_at=300", [])
            .unwrap();
        let found = invited(&db, &token, 400).unwrap().unwrap();
        assert!(found.linked);
        // Used, and the link it made is gone (or was never recorded here): not "linked".
        assert!(!found.bound);
        assert_eq!(session(&found, &Places::default())["state"], "unlinked");
        db.execute(
            "INSERT INTO binding(discord_id,google_email,linked_at,reattest_by) VALUES (?,'sam@example.com',300,900)",
            [DISCORD],
        )
        .unwrap();
        let found = invited(&db, &token, 400).unwrap().unwrap();
        assert!(found.bound);
        assert_eq!(session(&found, &Places::default())["state"], "linked");
        assert!(matches!(
            issue(&db, DISCORD, "Sam", 400),
            Err(Error::Missing)
        ));
    }

    #[test]
    fn the_session_carries_what_the_page_shows() {
        let invited = Invited {
            discord: DISCORD.into(),
            tier: "operator".into(),
            email: None,
            tag: Some("Sam".into()),
            expires: 1000,
            linked: false,
            bound: false,
        };
        let places = Places {
            google_data: Some("https://link.example.com/broker-google"),
            unlink: Some("https://link.example.com/unlink"),
            tickets: Some("https://agent.example.com/tickets/"),
        };
        // Before linking, and after the link is removed, no place behind Access is offered.
        let none = json!({"tier":"operator","discord_tag":"Sam","email":null,"expires_at":1000,"google_data_url":null,"unlink_url":null,"tickets_url":null});
        for (linked, bound, state) in [(false, false, "invited"), (true, false, "unlinked")] {
            let mut expected = none.clone();
            expected["state"] = state.into();
            let invited = Invited {
                linked,
                bound,
                ..invited.clone()
            };
            assert_eq!(session(&invited, &places), expected);
        }
        let linked = Invited {
            linked: true,
            bound: true,
            ..invited.clone()
        };
        assert_eq!(
            session(&linked, &places),
            json!({"state":"linked","tier":"operator","discord_tag":"Sam","email":null,"expires_at":1000,"google_data_url":"https://link.example.com/broker-google","unlink_url":"https://link.example.com/unlink","tickets_url":"https://agent.example.com/tickets/"})
        );
        // A deployment without a place sends none, linked or not.
        assert_eq!(
            session(&linked, &Places::default())["tickets_url"],
            Value::Null
        );
        // The Discord id is not sent to the browser.
        assert!(!session(&invited, &places).to_string().contains(DISCORD));
    }

    #[test]
    fn the_cookie_is_host_bound_and_read_back_among_others() {
        let value = set_cookie("secret-token-value", 60);
        assert_eq!(
            value,
            "__Host-titus_invite=secret-token-value; Path=/; Max-Age=60; Secure; HttpOnly; SameSite=Lax"
        );
        let mut headers = HeaderMap::new();
        assert_eq!(cookie(&headers), None);
        headers.insert(
            "cookie",
            "theme=dark; __Host-titus_invite=secret-token-value; other=1"
                .parse()
                .unwrap(),
        );
        assert_eq!(cookie(&headers), Some("secret-token-value"));
        // A cookie whose name merely starts the same is not it.
        headers.insert("cookie", "__Host-titus_invite2=nope".parse().unwrap());
        assert_eq!(cookie(&headers), None);
    }

    #[test]
    fn opening_a_link_sets_the_cookie_the_session_then_accepts() {
        let db = database();
        invite(&db, 1000, None);
        let (token, _) = issue(&db, DISCORD, "Sam", 200).unwrap();
        let base = "https://onboarding.example.com";

        let response = entered(&db, base, &token, 400).unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        // The redirect target carries no secret.
        assert_eq!(response.headers()["location"], format!("{base}/"));
        let set = response.headers()["set-cookie"].to_str().unwrap();
        // The cookie lasts as long as the invitation does.
        assert!(set.contains("Max-Age=600;"), "{set}");
        // What a browser sends back: the name=value pair.
        let mut headers = HeaderMap::new();
        headers.insert("cookie", set.split(';').next().unwrap().parse().unwrap());
        assert_eq!(holder(&db, &headers, 401).unwrap().discord, DISCORD);
        // The same cookie stops working when the invitation is revoked.
        db.execute("UPDATE invitation SET revoked_at=402", [])
            .unwrap();
        assert!(matches!(holder(&db, &headers, 403), Err(Error::Denied)));
        assert!(matches!(
            holder(&db, &HeaderMap::new(), 403),
            Err(Error::Denied)
        ));

        // A dead link still redirects, and removes any cookie.
        let response = entered(&db, base, &token, 404).unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers()["set-cookie"],
            "__Host-titus_invite=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
        );
    }

    #[test]
    fn a_link_request_must_come_from_the_page() {
        let base = "https://onboarding.example.com";
        let request = |pairs: &[(&'static str, &'static str)]| {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.insert(*name, value.parse().unwrap());
            }
            from_the_page(base, &headers)
        };
        assert!(request(&[("x-requested-with", "titus-onboarding"), ("origin", base)]).is_ok());
        for refused in [
            &[("origin", base)][..],
            &[("x-requested-with", "titus-onboarding")][..],
            &[
                ("x-requested-with", "titus-onboarding"),
                ("origin", "https://evil.example.com"),
            ][..],
            &[("x-requested-with", "XMLHttpRequest"), ("origin", base)][..],
        ] {
            assert!(
                matches!(request(refused), Err(Error::Invalid)),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn only_the_four_routes_match() {
        let route = |method: Method, path: &str| matches(&method, &path.parse().unwrap());
        assert!(route(Method::POST, "/invite-pages"));
        assert!(route(Method::GET, "/invite-page/enter?t=x"));
        assert!(route(Method::GET, "/invite-page/session"));
        assert!(route(Method::POST, "/invite-page/link"));
        assert!(!route(Method::GET, "/invite-pages"));
        assert!(!route(Method::POST, "/invite-page/session"));
        assert!(!route(Method::GET, "/invite-page/link"));
        assert!(!route(Method::GET, "/invite-page/"));
    }
}
