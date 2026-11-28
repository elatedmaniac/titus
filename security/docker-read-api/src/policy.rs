//! Closed request vocabulary and response projection for the Docker boundary.
use hyper::{HeaderMap, Method, Uri};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Containers,
    Networks,
    Inspect,
    Stream,
}

/// Only this constructor can authorize a path; no caller headers enter upstream requests.
#[derive(Debug)]
pub struct Approved {
    pub target: String,
    pub kind: Kind,
}

fn unversioned(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix("/v")
        && let Some((version, tail)) = rest.split_once('/')
        && let Some((major, minor)) = version.split_once('.')
        && !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().all(|b| b.is_ascii_digit())
    {
        return path.get(path.len() - tail.len() - 1..).unwrap_or(path);
    }
    path
}

pub fn authorize(method: &Method, uri: &Uri, headers: &HeaderMap) -> Result<Approved, ()> {
    if !matches!(*method, Method::GET | Method::HEAD)
        || uri.scheme().is_some()
        || uri.authority().is_some()
        || uri.path().contains(['%', '#', '\\'])
        || headers.contains_key("upgrade")
        || headers.contains_key("transfer-encoding")
        || headers.contains_key("expect")
    {
        return Err(());
    }
    let lengths: Vec<_> = headers.get_all("content-length").iter().collect();
    if lengths.len() > 1 || lengths.first().is_some_and(|value| *value != "0") {
        return Err(());
    }
    let path = unversioned(uri.path());
    let (kind, allowed): (Kind, &[&str]) = match path {
        "/_ping" | "/version" => (Kind::Stream, &[]),
        "/containers/json" => (Kind::Containers, &["all", "filters", "limit"]),
        "/networks" => (Kind::Networks, &["filters"]),
        _ => {
            let Some((id, operation)) = path
                .strip_prefix("/containers/")
                .and_then(|s| s.split_once('/'))
            else {
                return Err(());
            };
            if id.len() != 64
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(());
            }
            match operation {
                "json" => (Kind::Inspect, &[]),
                "logs" => (
                    Kind::Stream,
                    &[
                        "stdout",
                        "stderr",
                        "since",
                        "until",
                        "timestamps",
                        "follow",
                        "tail",
                    ],
                ),
                "stats" => (Kind::Stream, &["stream", "one-shot"]),
                _ => return Err(()),
            }
        }
    };
    let query = uri.query().unwrap_or_default();
    if query.len() > 8192 || query.contains('#') {
        return Err(());
    }
    // Reject malformed form input instead of accepting a lossy parser interpretation.
    let bytes = query.as_bytes();
    for (i, byte) in bytes.iter().enumerate() {
        if *byte == b'%'
            && (i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit())
        {
            return Err(());
        }
    }
    if !query.is_empty() && query.split('&').any(|pair| !pair.contains('=')) {
        return Err(());
    }
    let mut params = BTreeMap::new();
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        if !allowed.contains(&key.as_ref())
            || params
                .insert(key.into_owned(), value.into_owned())
                .is_some()
        {
            return Err(());
        }
    }
    if path.ends_with("/stats") {
        params.insert("stream".into(), "false".into());
        params.insert("one-shot".into(), "true".into());
    }
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    Ok(Approved {
        target: if query.is_empty() {
            path.to_owned()
        } else {
            format!("{path}?{query}")
        },
        kind,
    })
}

#[derive(Deserialize, Serialize, Default)]
#[serde(rename_all = "PascalCase")]
struct Config {
    #[serde(default)]
    tty: bool,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct State {
    #[serde(default)]
    running: bool,
    #[serde(default = "zero_time")]
    finished_at: String,
}
fn zero_time() -> String {
    "0001-01-01T00:00:00Z".into()
}
impl Default for State {
    fn default() -> Self {
        Self {
            running: false,
            finished_at: zero_time(),
        }
    }
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct Inspection {
    id: Option<String>,
    #[serde(default)]
    config: Config,
    #[serde(default)]
    state: State,
}

pub fn project(kind: Kind, data: &[u8]) -> Result<Vec<u8>, serde_json::Error> {
    if kind == Kind::Inspect {
        let inspection: Inspection = serde_json::from_slice(data)?;
        return serde_json::to_vec(&inspection);
    }
    let mut rows: Vec<BTreeMap<String, Value>> = serde_json::from_slice(data)?;
    let allowed: &[&str] = match kind {
        Kind::Containers => &[
            "Id",
            "Names",
            "Image",
            "Labels",
            "State",
            "Status",
            "Ports",
            "NetworkSettings",
        ],
        Kind::Networks => &["Id", "Name", "Driver", "Scope", "Internal"],
        _ => &[],
    };
    for row in &mut rows {
        row.retain(|key, _| allowed.contains(&key.as_str()));
    }
    serde_json::to_vec(&rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stats_are_always_one_shot() {
        let uri = format!("/v1.47/containers/{}/stats?stream=true", "a".repeat(64))
            .parse()
            .unwrap();
        assert!(
            authorize(&Method::GET, &uri, &HeaderMap::new())
                .unwrap()
                .target
                .ends_with("?one-shot=true&stream=false")
        );
    }
    #[test]
    fn inspection_cannot_serialize_credentials() {
        let value = project(
            Kind::Inspect,
            br#"{"Id":"a","Config":{"Tty":false,"Env":["CANARY"]},"Mounts":["CANARY"]}"#,
        )
        .unwrap();
        assert!(!String::from_utf8(value).unwrap().contains("CANARY"));
    }
    #[test]
    fn malformed_inspection_is_not_forwarded() {
        assert!(project(Kind::Inspect, br#"{"Config":{"Tty":"CANARY"}}"#).is_err());
    }
}
