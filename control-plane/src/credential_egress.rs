//! What may leave under a person's key (docs/byok.md, "Key substitution").
//!
//! The bot never receives a stored key. It builds the request it wants sent with a
//! placeholder where the key belongs and posts that description to
//! `/internal/credentials/send`; this module decides whether the request may go and puts the
//! key in. Everything here is a pure function of the description, the key and the hosts the
//! key is bound to, so each rule has a unit test below; the network half is
//! `identity_credentials::Credentials::send`.
use crate::{Error, Result};
use reqwest::{
    Method, Url,
    header::{HeaderName, HeaderValue},
};
use serde_json::Value;
use std::{net::IpAddr, time::Duration};

/// The longest request body carried (the identity listener reads 64 KiB in all).
pub(crate) const BODY_MAX: usize = 32 * 1024;
/// The longest upstream response carried back; a longer one is refused, never truncated.
pub(crate) const RESPONSE_MAX: usize = 25 * 1024 * 1024;
/// What a key echoed in an upstream response is replaced with.
pub(crate) const REPLACED: &[u8] = b"[credential]";
const HEADERS_MAX: usize = 24;
/// Headers the caller may not set: the transport's own, and anything that would carry a
/// second identity or stop the response being read as sent.
const REFUSED_HEADERS: &[&str] = &[
    "accept-encoding",
    "connection",
    "content-length",
    "cookie",
    "expect",
    "host",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "transfer-encoding",
    "upgrade",
];

#[derive(Debug)]
pub(crate) struct Outbound {
    pub(crate) method: Method,
    pub(crate) url: Url,
    pub(crate) host: String,
    pub(crate) headers: Vec<(HeaderName, HeaderValue)>,
    pub(crate) body: Option<String>,
    pub(crate) timeout: Duration,
    pub(crate) max_bytes: usize,
}

fn text<'a>(req: &'a Value, key: &str, max: usize) -> Result<&'a str> {
    req[key]
        .as_str()
        .filter(|v| !v.is_empty() && v.len() <= max)
        .ok_or(Error::Invalid)
}

fn number(req: &Value, key: &str, low: u64, high: u64, default: u64) -> Result<u64> {
    match &req[key] {
        Value::Null => Ok(default),
        value => value
            .as_u64()
            .filter(|n| (low..=high).contains(n))
            .ok_or(Error::Invalid),
    }
}

/// A host name a key may be bound to: lower-case DNS labels with a dot, never an address.
pub(crate) fn host_name(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.parse::<IpAddr>().is_err()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && host
            .rsplit('.')
            .next()
            .is_some_and(|top| top.bytes().any(|b| b.is_ascii_lowercase()))
}

/// The request to send, with `key` in place of the placeholder.
///
/// Refused (`Invalid`) unless the URL is https on the default port with no user part or
/// fragment, and the placeholder stands for a whole query value or a whole header value
/// (optionally after one scheme word, as in `Bearer <key>`) at least once and nowhere else.
/// `Denied` when the host is not one the key is bound to.
pub(crate) fn plan(req: &Value, key: &str, hosts: &[String]) -> Result<Outbound> {
    let placeholder = text(req, "placeholder", 64)?;
    if placeholder.len() < 16
        || !placeholder
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(Error::Invalid);
    }
    let method = match text(req, "method", 8)? {
        "GET" => Method::GET,
        "POST" => Method::POST,
        _ => return Err(Error::Invalid),
    };
    let mut url = Url::parse(text(req, "url", 8192)?).map_err(|_| Error::Invalid)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.fragment().is_some()
        || url.path().contains(placeholder)
    {
        return Err(Error::Invalid);
    }
    let host = url.host_str().ok_or(Error::Invalid)?.to_ascii_lowercase();
    if !host_name(&host) {
        return Err(Error::Invalid);
    }
    if !hosts.contains(&host) {
        return Err(Error::Denied);
    }

    let mut placed = 0usize;
    if url.query().is_some() {
        let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        if pairs
            .iter()
            .any(|(k, v)| k.contains(placeholder) || (v.contains(placeholder) && v != placeholder))
        {
            return Err(Error::Invalid);
        }
        let here = pairs.iter().filter(|(_, v)| v == placeholder).count();
        if here > 0 {
            placed += here;
            url.query_pairs_mut().clear().extend_pairs(
                pairs
                    .iter()
                    .map(|(k, v)| (k.as_str(), if v == placeholder { key } else { v.as_str() })),
            );
        }
    }

    let mut headers = vec![(
        reqwest::header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    )];
    match &req["headers"] {
        Value::Null => {}
        Value::Object(given) if given.len() <= HEADERS_MAX => {
            for (name, value) in given {
                let value = value
                    .as_str()
                    .filter(|v| v.len() <= 4096)
                    .ok_or(Error::Invalid)?;
                let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| Error::Invalid)?;
                if REFUSED_HEADERS.contains(&name.as_str()) {
                    return Err(Error::Invalid);
                }
                let sent = if value.contains(placeholder) {
                    let scheme = value.strip_suffix(placeholder).ok_or(Error::Invalid)?;
                    let word = scheme.strip_suffix(' ').unwrap_or(scheme);
                    if !(scheme.is_empty()
                        || (scheme.ends_with(' ')
                            && (1..=16).contains(&word.len())
                            && word.bytes().all(|b| b.is_ascii_alphabetic())))
                    {
                        return Err(Error::Invalid);
                    }
                    placed += 1;
                    let mut sent = HeaderValue::from_str(&format!("{scheme}{key}"))
                        .map_err(|_| Error::Invalid)?;
                    sent.set_sensitive(true);
                    sent
                } else {
                    HeaderValue::from_str(value).map_err(|_| Error::Invalid)?
                };
                headers.push((name, sent));
            }
        }
        _ => return Err(Error::Invalid),
    }

    let body = match &req["body"] {
        Value::Null => None,
        Value::String(body)
            if method == Method::POST && body.len() <= BODY_MAX && !body.contains(placeholder) =>
        {
            Some(body.clone())
        }
        _ => return Err(Error::Invalid),
    };
    if placed == 0 {
        return Err(Error::Invalid);
    }
    Ok(Outbound {
        method,
        url,
        host,
        headers,
        body,
        timeout: Duration::from_secs(number(req, "timeout", 1, 120, 30)?),
        max_bytes: usize::try_from(number(
            req,
            "max_bytes",
            1,
            RESPONSE_MAX as u64,
            RESPONSE_MAX as u64,
        )?)
        .map_err(|_| Error::Invalid)?,
    })
}

/// An address on the public internet. This service sits on internal networks the bot is not
/// on, so a name that resolves anywhere else is never connected to.
pub(crate) fn public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_documentation()
                || v4.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (b == 18 || b == 19)))
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => public(IpAddr::V4(v4)),
            // Global unicast (2000::/3) only, less the documentation prefix.
            None => {
                let first = v6.segments()[0];
                (first & 0xe000) == 0x2000 && !(first == 0x2001 && v6.segments()[1] == 0x0db8)
            }
        },
    }
}

/// `body` with every copy of `key` replaced, so an upstream that echoes the request does
/// not hand the key back.
pub(crate) fn scrub(body: Vec<u8>, key: &[u8]) -> Vec<u8> {
    if key.is_empty() || body.len() < key.len() || !body.windows(key.len()).any(|w| w == key) {
        return body;
    }
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body.as_slice();
    while let Some(at) = rest.windows(key.len()).position(|w| w == key) {
        let (before, after) = rest.split_at(at);
        out.extend_from_slice(before);
        out.extend_from_slice(REPLACED);
        rest = after.get(key.len()..).unwrap_or_default();
    }
    out.extend_from_slice(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const P: &str = "tkp_0123456789abcdef0123";
    const KEY: &str = "real-key-ABCDEFGH";

    fn hosts() -> Vec<String> {
        vec!["api.example.com".to_owned()]
    }

    fn request(url: &str, headers: Value) -> Value {
        json!({"placeholder": P, "method": "GET", "url": url, "headers": headers})
    }

    #[test]
    fn the_key_replaces_a_whole_query_value() {
        let out = plan(
            &request(
                &format!("https://api.example.com/v1/series?id=GDP&api_key={P}"),
                json!({}),
            ),
            KEY,
            &hosts(),
        )
        .unwrap();
        assert_eq!(
            out.url.as_str(),
            format!("https://api.example.com/v1/series?id=GDP&api_key={KEY}")
        );
        assert_eq!(out.host, "api.example.com");
        assert_eq!(out.timeout, Duration::from_secs(30));
        assert_eq!(out.max_bytes, RESPONSE_MAX);
    }

    #[test]
    fn the_key_replaces_a_header_value_alone_or_after_a_scheme_word() {
        for (given, sent) in [
            (P.to_owned(), KEY.to_owned()),
            (format!("Bearer {P}"), format!("Bearer {KEY}")),
            (format!("Token {P}"), format!("Token {KEY}")),
        ] {
            let out = plan(
                &request("https://api.example.com/x", json!({"X-Api-Key": given})),
                KEY,
                &hosts(),
            )
            .unwrap();
            let (_, value) = out
                .headers
                .iter()
                .find(|(n, _)| n.as_str() == "x-api-key")
                .unwrap();
            assert_eq!(value.as_bytes(), sent.as_bytes());
            assert!(value.is_sensitive());
        }
    }

    #[test]
    fn the_response_is_asked_for_unencoded() {
        let out = plan(
            &request("https://api.example.com/x", json!({"x-api-key": P})),
            KEY,
            &hosts(),
        )
        .unwrap();
        assert!(
            out.headers
                .iter()
                .any(|(n, v)| n.as_str() == "accept-encoding" && v.as_bytes() == b"identity")
        );
    }

    #[test]
    fn a_host_the_key_is_not_bound_to_is_denied() {
        for url in [
            format!("https://evil.example.net/?k={P}"),
            format!("https://api.example.com.evil.net/?k={P}"),
            format!("https://sub.api.example.com/?k={P}"),
        ] {
            assert!(
                matches!(
                    plan(&request(&url, json!({})), KEY, &hosts()),
                    Err(Error::Denied)
                ),
                "{url}"
            );
        }
    }

    #[test]
    fn a_request_that_could_carry_the_key_elsewhere_is_invalid() {
        let header = json!({"authorization": format!("Bearer {P}")});
        let cases = [
            // Not https, a port, a user part, a fragment, an address.
            request(&format!("http://api.example.com/?k={P}"), json!({})),
            request(&format!("https://api.example.com:8443/?k={P}"), json!({})),
            request(&format!("https://u:p@api.example.com/?k={P}"), json!({})),
            request(&format!("https://api.example.com/?k={P}#f"), json!({})),
            request(&format!("https://127.0.0.1/?k={P}"), json!({})),
            request(&format!("https://[::1]/?k={P}"), json!({})),
            // The placeholder in the path, inside a longer value, as a parameter name.
            request(&format!("https://api.example.com/{P}?k={P}"), json!({})),
            request(&format!("https://api.example.com/?q=a+{P}"), json!({})),
            request(&format!("https://api.example.com/?{P}=1&k={P}"), json!({})),
            // Inside a longer header value, or after more than one word.
            request(
                "https://api.example.com/",
                json!({"x": format!("{P}; other")}),
            ),
            request("https://api.example.com/", json!({"x": format!("a b {P}")})),
            // No placeholder at all: nothing to send under the key.
            request("https://api.example.com/?k=v", json!({"x": "y"})),
            // Headers the caller may not set.
            request(
                "https://api.example.com/",
                json!({"authorization": format!("Bearer {P}"), "Host": "other"}),
            ),
            request(
                "https://api.example.com/",
                json!({"authorization": format!("Bearer {P}"), "cookie": "a=b"}),
            ),
            // A body on a GET, the placeholder in a body, an unknown method.
            json!({"placeholder": P, "method": "GET", "url": "https://api.example.com/",
                   "headers": header, "body": "{}"}),
            json!({"placeholder": P, "method": "POST", "url": "https://api.example.com/",
                   "headers": header, "body": format!("{{\"api_key\":\"{P}\"}}")}),
            json!({"placeholder": P, "method": "DELETE", "url": "https://api.example.com/",
                   "headers": header}),
            // A placeholder too short to be one, limits out of range.
            json!({"placeholder": "short", "method": "GET",
                   "url": "https://api.example.com/?k=short"}),
            json!({"placeholder": P, "method": "GET", "url": "https://api.example.com/",
                   "headers": header, "timeout": 0}),
            json!({"placeholder": P, "method": "GET", "url": "https://api.example.com/",
                   "headers": header, "max_bytes": RESPONSE_MAX + 1}),
        ];
        for case in cases {
            assert!(
                matches!(plan(&case, KEY, &hosts()), Err(Error::Invalid)),
                "{case}"
            );
        }
    }

    #[test]
    fn a_post_carries_its_body_unchanged() {
        let out = plan(
            &json!({"placeholder": P, "method": "POST", "url": "https://api.example.com/search",
                    "headers": {"authorization": format!("Bearer {P}"),
                                "content-type": "application/json"},
                    "body": "{\"query\":\"x\"}", "timeout": 60, "max_bytes": 1024}),
            KEY,
            &hosts(),
        )
        .unwrap();
        assert_eq!(out.method, Method::POST);
        assert_eq!(out.body.as_deref(), Some("{\"query\":\"x\"}"));
        assert_eq!(out.timeout, Duration::from_secs(60));
        assert_eq!(out.max_bytes, 1024);
    }

    #[test]
    fn only_public_addresses_are_connected_to() {
        for address in ["8.8.8.8", "104.16.1.1", "2606:4700::1111"] {
            assert!(public(address.parse().unwrap()), "{address}");
        }
        for address in [
            "127.0.0.1",
            "10.1.2.3",
            "172.20.0.23",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
            "2001:db8::1",
        ] {
            assert!(!public(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn a_bound_host_is_a_dns_name() {
        for host in ["api.example.com", "lda.gov", "a-b.example.org"] {
            assert!(host_name(host), "{host}");
        }
        for host in [
            "localhost",
            "data-broker",
            "10.0.0.1",
            "API.example.com",
            "-a.example.com",
            "a..example.com",
            "example.com.",
            "a_b.example.com",
            "",
        ] {
            assert!(!host_name(host), "{host}");
        }
    }

    #[test]
    fn an_echoed_key_is_replaced_everywhere() {
        let key = KEY.as_bytes();
        let body = format!("{{\"a\":\"{KEY}\",\"b\":\"x{KEY}{KEY}y\"}}").into_bytes();
        assert_eq!(
            scrub(body, key),
            b"{\"a\":\"[credential]\",\"b\":\"x[credential][credential]y\"}"
        );
        assert_eq!(scrub(b"nothing here".to_vec(), key), b"nothing here");
        assert_eq!(scrub(b"abc".to_vec(), key), b"abc");
    }
}
