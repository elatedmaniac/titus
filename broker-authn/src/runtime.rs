//! In-process HTTP broker, authorization pipeline and adapter dispatch.

use crate::{
    adapters::{Adapter, ArtifactAdapter, Command, GraphAdapter},
    delegation::{self, Grant},
    production,
    refresh::KeyCache,
    strict,
};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, PolicySet, Schema, ValidationMode, Validator,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::Read,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const SEARCH: &str = "MATCH (n:PocEntity {workspace: $workspace}) WHERE n.name CONTAINS $text RETURN n.id AS id, n.name AS name ORDER BY id LIMIT $limit";
const WRITE: &str = "MERGE (n:PocEntity {workspace: $workspace, id: $id}) SET n.name = $name RETURN n.id AS id, n.name AS name";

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

fn exact(value: &Value, fields: &[&str]) -> Result<(), Failure> {
    let object = value.as_object().ok_or(Failure(422, "invalid_shape"))?;
    if object.len() != fields.len() || !fields.iter().all(|k| object.contains_key(*k)) {
        return Err(Failure(422, "invalid_shape"));
    }
    Ok(())
}

fn file_json(path: &str) -> Result<Value, Failure> {
    let file = std::fs::File::open(path).map_err(|_| Failure(503, "configuration_unavailable"))?;
    let mut bytes = Vec::new();
    file.take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure(503, "configuration_unavailable"))?;
    if bytes.len() > 65536 {
        return Err(Failure(503, "configuration_unavailable"));
    }
    strict::parse(&bytes).map_err(|_| Failure(503, "configuration_unavailable"))
}

struct Proposal {
    binding: Value,
    digest: String,
    expires: u64,
    used: bool,
}
struct Authorized {
    grant: Grant,
    target: Value,
}

pub struct Broker {
    config: Value,
    authority: Option<production::Authority>,
    requests: Arc<Semaphore>,
    proof_replay: Mutex<HashMap<String, u64>>,
    queries: Value,
    policy: PolicySet,
    schema: Schema,
    keys: KeyCache,
    graph: Arc<dyn Adapter>,
    artifact: Arc<dyn Adapter>,
    proposals: Mutex<HashMap<String, Proposal>>,
    users: Mutex<HashMap<String, Arc<Semaphore>>>,
    graph_budget: Arc<Semaphore>,
    artifact_budget: Arc<Semaphore>,
}

impl Broker {
    fn load(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let mut config = file_json(path).map_err(|_| "configuration unavailable")?;
        let authority = if config["production"] == true {
            let oauth: crate::Config = serde_json::from_value(
                file_json(
                    config["oauth_config"]
                        .as_str()
                        .ok_or("oauth config missing")?,
                )
                .map_err(|_| "oauth config unavailable")?,
            )?;
            production::validate(&config, &oauth)?;
            let password = production::secret(
                config["neo4j_password_file"]
                    .as_str()
                    .ok_or("password file missing")?,
            )
            .map_err(|_| "database secret unavailable")?;
            config["neo4j_password"] = json!(password);
            Some(production::Authority::new(&config)?)
        } else {
            None
        };
        let policy: PolicySet = std::fs::read_to_string(
            config["policy_file"]
                .as_str()
                .unwrap_or("/poc/policy.cedar"),
        )?
        .parse()?;
        let (schema, _) = Schema::from_cedarschema_str(&std::fs::read_to_string(
            config["schema_file"]
                .as_str()
                .unwrap_or("/poc/policy.cedarschema"),
        )?)?;
        if !Validator::new(schema.clone())
            .validate(&policy, ValidationMode::Strict)
            .validation_passed()
        {
            return Err("invalid policy".into());
        }
        let queries = file_json(
            config["query_registry"]
                .as_str()
                .ok_or("query registry missing")?,
        )
        .map_err(|_| "query registry unavailable")?;
        if authority.is_some()
            && queries.as_object().is_none_or(|registry| {
                registry.is_empty()
                    || registry.len() > 64
                    || registry.iter().any(|(name, query)| {
                        name.is_empty()
                            || name.len() > 64
                            || query.as_array().is_none_or(|v| v.len() != 2)
                            || query[0].as_str().is_none_or(str::is_empty)
                            || !query[1].is_object()
                    })
            })
        {
            return Err("invalid approved query registry".into());
        }
        let graph = GraphAdapter::new(
            config["neo4j_http_url"]
                .as_str()
                .ok_or("database binding missing")?
                .to_owned(),
            config["neo4j_password"]
                .as_str()
                .ok_or("database credential missing")?
                .to_owned(),
        )?;
        let keys = KeyCache::with_ca(production::certificate(&config)?)?;
        Ok(Self {
            config,
            authority,
            requests: Arc::new(Semaphore::new(32)),
            proof_replay: Mutex::new(HashMap::new()),
            queries,
            policy,
            schema,
            keys,
            graph: Arc::new(graph),
            artifact: Arc::new(ArtifactAdapter),
            proposals: Mutex::new(HashMap::new()),
            users: Mutex::new(HashMap::new()),
            graph_budget: Arc::new(Semaphore::new(8)),
            artifact_budget: Arc::new(Semaphore::new(8)),
        })
    }

    fn authorize(
        &self,
        token: &str,
        actor: &str,
        operation: &str,
        resource: &str,
    ) -> Result<Authorized, Failure> {
        let state = file_json(
            self.config["authority_file"]
                .as_str()
                .ok_or(Failure(503, "authority_unavailable"))?,
        )?;
        self.authorize_state(&state, token, actor, operation, resource, None)
    }

    fn authorize_state(
        &self,
        state: &Value,
        token: &str,
        actor: &str,
        operation: &str,
        resource: &str,
        google: Option<(&str, u64)>,
    ) -> Result<Authorized, Failure> {
        let now = jsonwebtoken::get_current_timestamp();
        if state["valid_until"]
            .as_f64()
            .is_none_or(|until| until <= now as f64)
        {
            return Err(Failure(503, "authority_unavailable"));
        }
        let grant = delegation::grant(
            token,
            if self.authority.is_some() {
                &state["grant_jwks"]
            } else {
                &self.config["grant_jwks"]
            },
            self.config["grant_issuer"]
                .as_str()
                .unwrap_or("poc-identity"),
            actor,
            operation,
            resource,
        )?;
        let entry = &state["principals"][&grant.principal];
        if entry["enabled"] != true
            || entry["revoked_before_ns"]
                .as_u64()
                .is_none_or(|revoked| grant.issued_ns <= revoked)
        {
            return Err(Failure(401, "revoked"));
        }
        if let Some((subject, issued)) = google
            && (entry["google_subject"].as_str() != Some(subject)
                || entry["revoked_before_ns"]
                    .as_u64()
                    .is_none_or(|cutoff| issued.saturating_mul(1_000_000_000) <= cutoff))
        {
            return Err(Failure(401, "google_principal_mismatch"));
        }
        let target = if self.authority.is_some() {
            &state["resources"][resource]
        } else {
            &self.config["resources"][resource]
        };
        let kind = if operation == "artifact.read" {
            "artifact"
        } else {
            "graph"
        };
        if target["kind"] != kind {
            return Err(Failure(403, "resource_denied"));
        }
        let entities = Entities::from_json_value(json!([
            {"uid":{"type":"Broker::User","id":grant.principal},"attrs":{"tier":entry["tier"]},"parents":[]},
            {"uid":{"type":"Broker::Resource","id":resource},"attrs":{"owner":{"__entity":{"type":"Broker::User","id":target["owner"]}}},"parents":[]}
        ]), Some(&self.schema)).map_err(|_| Failure(503, "policy_unavailable"))?;
        let uid = |kind: &str, id: &str| {
            format!("Broker::{kind}::{}", json!(id))
                .parse()
                .map_err(|_| Failure(503, "policy_unavailable"))
        };
        let request = cedar_policy::Request::new(
            uid("User", &grant.principal)?,
            uid("Action", operation)?,
            uid("Resource", resource)?,
            Context::empty(),
            Some(&self.schema),
        )
        .map_err(|_| Failure(503, "policy_unavailable"))?;
        if Authorizer::new()
            .is_authorized(&request, &self.policy, &entities)
            .decision()
            != Decision::Allow
        {
            return Err(Failure(403, "policy_denied"));
        }
        Ok(Authorized {
            grant,
            target: target.clone(),
        })
    }

    fn admission(
        &self,
        principal: &str,
        artifact: bool,
    ) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), Failure> {
        let total = if artifact {
            &self.artifact_budget
        } else {
            &self.graph_budget
        }
        .clone()
        .try_acquire_owned()
        .map_err(|_| Failure(429, "busy"))?;
        let mut users = self
            .users
            .lock()
            .map_err(|_| Failure(503, "admission_unavailable"))?;
        let key = format!("{artifact}:{principal}");
        if users.len() >= 1024 && !users.contains_key(&key) {
            return Err(Failure(429, "busy"));
        }
        let user = users
            .entry(key)
            .or_insert_with(|| Arc::new(Semaphore::new(4)))
            .clone()
            .try_acquire_owned()
            .map_err(|_| Failure(429, "busy"))?;
        Ok((total, user))
    }

    async fn execute(
        &self,
        body: Value,
        token: &str,
        identity: &crate::ServiceIdentity,
    ) -> Result<Value, Failure> {
        let actor = identity.actor();
        exact(&body, &["operation", "resource", "arguments"])?;
        let operation = text(&body["operation"], 64, false)?;
        let resource = text(&body["resource"], 128, false)?;
        let args = &body["arguments"];
        if self.authority.is_some() && !matches!(operation, "graph.search" | "graph.fincen") {
            return Err(Failure(403, "operation_disabled"));
        }
        match operation {
            "graph.search" => {
                exact(args, &["text", "limit"])?;
                text(&args["text"], 512, true)?;
                if !args["limit"]
                    .as_u64()
                    .is_some_and(|n| (1..=100).contains(&n))
                {
                    return Err(Failure(422, "invalid_limit"));
                }
            }
            "graph.fincen" => {
                exact(args, &["case"])?;
                let name = text(&args["case"], 64, false)?;
                if self.queries.get(name).is_none() {
                    return Err(Failure(422, "unknown_query_case"));
                }
            }
            "graph.prepare_write" => {
                exact(args, &["id", "name"])?;
                text(&args["id"], 64, false)?;
                text(&args["name"], 512, false)?;
            }
            "graph.commit_write" => {
                exact(args, &["proposal_id", "approval"])?;
                text(&args["proposal_id"], 64, false)?;
                text(&args["approval"], 4096, false)?;
            }
            "artifact.read" => exact(args, &[])?,
            _ => return Err(Failure(422, "unknown_operation")),
        }
        let auth = if let Some(authority) = &self.authority {
            let state = authority.snapshot().await?;
            self.authorize_state(
                &state,
                token,
                actor,
                operation,
                resource,
                identity.google_identity(),
            )?
        } else {
            self.authorize(token, actor, operation, resource)?
        };
        let _permits = self.admission(&auth.grant.principal, operation == "artifact.read")?;
        let result = match operation {
            "graph.search" => {
                self.graph
                    .execute(Command::Read(
                        SEARCH.into(),
                        json!({"workspace":resource,"text":args["text"],"limit":args["limit"]}),
                    ))
                    .await?
            }
            "graph.fincen" => {
                if resource != "graph:fincen" || auth.target["dataset"] != "fincen" {
                    return Err(Failure(403, "dataset_denied"));
                }
                let query =
                    &self.queries[args["case"].as_str().ok_or(Failure(422, "invalid_case"))?];
                self.graph
                    .execute(Command::Read(
                        query[0]
                            .as_str()
                            .ok_or(Failure(503, "registry_unavailable"))?
                            .into(),
                        query[1].clone(),
                    ))
                    .await?
            }
            "graph.prepare_write" => {
                let params = json!({"workspace":resource,"id":args["id"],"name":args["name"]});
                self.graph
                    .execute(Command::Explain(WRITE.into(), params.clone()))
                    .await?;
                let binding = json!({"principal":auth.grant.principal,"task_id":auth.grant.task,"resource":resource,"operation":"graph.commit_write","query":WRITE,"parameters":params});
                let digest = format!(
                    "{:x}",
                    Sha256::digest(
                        serde_json::to_vec(&binding)
                            .map_err(|_| Failure(503, "proposal_unavailable"))?
                    )
                );
                let now = jsonwebtoken::get_current_timestamp();
                let mut proposals = self
                    .proposals
                    .lock()
                    .map_err(|_| Failure(503, "proposal_unavailable"))?;
                proposals.retain(|_, p| p.expires > now);
                if proposals.len() >= 256 {
                    return Err(Failure(429, "proposal_capacity"));
                }
                let id = uuid::Uuid::new_v4().simple().to_string();
                proposals.insert(
                    id.clone(),
                    Proposal {
                        binding: binding.clone(),
                        digest: digest.clone(),
                        expires: (now + 120).min(auth.grant.expires),
                        used: false,
                    },
                );
                json!({"proposal_id":id,"digest":digest,"preview":binding})
            }
            "graph.commit_write" => {
                let params = self.consume_proposal(&body, &auth, token)?;
                let mut result = self
                    .graph
                    .execute(Command::Write(WRITE.into(), params))
                    .await
                    .map_err(|_| Failure(503, "commit_outcome_unknown"))?;
                result["proposal_id"] = args["proposal_id"].clone();
                result
            }
            "artifact.read" => {
                self.artifact
                    .execute(Command::Artifact(
                        auth.target["path"]
                            .as_str()
                            .ok_or(Failure(503, "artifact_unavailable"))?
                            .into(),
                    ))
                    .await?
            }
            _ => return Err(Failure(422, "unknown_operation")),
        };
        if serde_json::to_vec(&result)
            .map_err(|_| Failure(503, "serialization"))?
            .len()
            > 65536
        {
            return Err(Failure(502, "output_limit"));
        }
        Ok(result)
    }

    fn consume_proposal(
        &self,
        body: &Value,
        auth: &Authorized,
        token: &str,
    ) -> Result<Value, Failure> {
        let args = &body["arguments"];
        let mut proposals = self
            .proposals
            .lock()
            .map_err(|_| Failure(503, "proposal_unavailable"))?;
        let proposal = proposals
            .get_mut(
                args["proposal_id"]
                    .as_str()
                    .ok_or(Failure(422, "invalid_proposal"))?,
            )
            .ok_or(Failure(409, "proposal_unavailable"))?;
        if proposal.used || proposal.expires <= jsonwebtoken::get_current_timestamp() {
            return Err(Failure(409, "proposal_unavailable"));
        }
        if proposal.binding["principal"] != auth.grant.principal
            || proposal.binding["task_id"] != auth.grant.task
            || proposal.binding["resource"] != body["resource"]
        {
            return Err(Failure(403, "proposal_binding"));
        }
        let approval = delegation::signed(
            args["approval"]
                .as_str()
                .ok_or(Failure(403, "approval_denied"))?,
            &self.config["approval_jwks"],
            "poc-approval+jwt",
            "poc-human",
        )
        .map_err(|_| Failure(403, "approval_denied"))?;
        let expected = json!({"sub":auth.grant.principal,"task_id":auth.grant.task,"resource":body["resource"],"operation":"graph.commit_write","proposal_id":args["proposal_id"],"digest":proposal.digest});
        if expected
            .as_object()
            .ok_or(Failure(403, "approval_denied"))?
            .iter()
            .any(|(k, v)| approval.get(k) != Some(v))
        {
            return Err(Failure(403, "approval_denied"));
        }
        let issued = approval["iat"]
            .as_u64()
            .ok_or(Failure(403, "approval_denied"))?;
        let expires = approval["exp"]
            .as_u64()
            .ok_or(Failure(403, "approval_denied"))?;
        if expires > proposal.expires || expires <= issued || expires - issued > 120 {
            return Err(Failure(403, "approval_denied"));
        }
        self.authorize(
            token,
            &auth.grant.actor,
            "graph.commit_write",
            body["resource"]
                .as_str()
                .ok_or(Failure(403, "proposal_binding"))?,
        )?;
        proposal.used = true;
        Ok(proposal.binding["parameters"].clone())
    }
}

async fn invoke(State(broker): State<Arc<Broker>>, request: Request) -> Response {
    let started = Instant::now();
    let headers = request.headers().clone();
    let result = async {
        let _request_permit = broker
            .requests
            .clone()
            .try_acquire_owned()
            .map_err(|_| Failure(429, "busy"))?;
        let bytes =
            tokio::time::timeout(Duration::from_secs(2), to_bytes(request.into_body(), 16384))
                .await
                .map_err(|_| Failure(408, "body_timeout"))?
                .map_err(|_| Failure(413, "body_limit"))?;
        let header = |name: &str| -> Result<&str, Failure> {
            if headers.get_all(name).iter().count() != 1 {
                return Err(Failure(401, "invalid_headers"));
            }
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .ok_or(Failure(401, "invalid_headers"))
        };
        let access = header("authorization")?
            .strip_prefix("Bearer ")
            .ok_or(Failure(401, "invalid_access_token"))?;
        let token = header("x-task-grant")?;
        if headers.contains_key("x-service-token")
            || access.len() > 8192
            || token.len() > 8192
            || token.is_empty()
        {
            return Err(Failure(401, "invalid_headers"));
        }
        if header("content-type")? != "application/json" {
            return Err(Failure(415, "content_type"));
        }
        let config = file_json(
            broker.config["oauth_config"]
                .as_str()
                .ok_or(Failure(503, "oauth_unavailable"))?,
        )?;
        let config =
            serde_json::from_value(config).map_err(|_| Failure(503, "oauth_unavailable"))?;
        if broker.authority.is_some() {
            let mut original = broker.config.clone();
            if let Some(map) = original.as_object_mut() {
                map.remove("neo4j_password");
            }
            production::validate(&original, &config)
                .map_err(|_| Failure(503, "oauth_unavailable"))?;
        }
        let identity = broker
            .keys
            .authenticate(config, access)
            .await
            .map_err(|e| match e {
                crate::Rejected::InvalidToken => Failure(401, "invalid_access_token"),
                crate::Rejected::Unavailable => Failure(503, "oauth_unavailable"),
            })?;
        if identity.google_identity().is_some() {
            if broker.authority.is_none() {
                return Err(Failure(503, "authority_unavailable"));
            }
            let proof = header("x-agent-proof")?;
            let keys = file_json(
                broker.config["agent_jwks_file"]
                    .as_str()
                    .ok_or(Failure(503, "agent_keys_unavailable"))?,
            )?;
            crate::agent_proof::verify(proof, &keys, &bytes, access, token, &broker.proof_replay)?;
        }
        let body = strict::parse(&bytes).map_err(|_| Failure(422, "invalid_json"))?;
        broker.execute(body, token, &identity).await
    }
    .await;
    let mut response = match result {
        Ok(result) => Json(result).into_response(),
        Err(error) => error.into_response(),
    };
    response.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    println!(
        "{}",
        json!({"event":"request","status":response.status().as_u16(),"ms":started.elapsed().as_secs_f64()*1000.0})
    );
    response
}

async fn ready(State(broker): State<Arc<Broker>>) -> Result<Json<Value>, Failure> {
    let _permit = broker
        .requests
        .clone()
        .try_acquire_owned()
        .map_err(|_| Failure(429, "busy"))?;
    if let Some(authority) = &broker.authority {
        authority.snapshot().await?;
        broker
            .graph
            .execute(Command::Explain("RETURN 1".into(), json!({})))
            .await?;
    }
    let oauth: crate::Config = serde_json::from_value(file_json(
        broker.config["oauth_config"]
            .as_str()
            .ok_or(Failure(503, "oauth_unavailable"))?,
    )?)
    .map_err(|_| Failure(503, "oauth_unavailable"))?;
    if broker.authority.is_some() {
        let mut original = broker.config.clone();
        if let Some(map) = original.as_object_mut() {
            map.remove("neo4j_password");
        }
        production::validate(&original, &oauth).map_err(|_| Failure(503, "oauth_unavailable"))?;
    }
    if oauth.valid_until <= jsonwebtoken::get_current_timestamp() {
        return Err(Failure(503, "oauth_unavailable"));
    }
    Ok(Json(json!({"status":"ready"})))
}

pub async fn serve(config: &str, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    serve_at(config, (std::net::Ipv4Addr::LOCALHOST, port).into(), false).await
}

pub async fn serve_at(
    config: &str,
    address: std::net::SocketAddr,
    production: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let state = Arc::new(Broker::load(config)?);
    if production != state.authority.is_some() {
        return Err("production mode mismatch".into());
    }
    let app = Router::new()
        .route("/invoke", post(invoke))
        .route("/readyz", get(ready))
        .route("/healthz", get(|| async { Json(json!({"status":"ok"})) }))
        .with_state(state)
        .merge(crate::managed_graph::router()?);
    let listener = tokio::net::TcpListener::bind(address).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            // Without a SIGTERM handler the service still stops on ctrl-c.
            let terminate = async {
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(mut signal) => {
                        signal.recv().await;
                    }
                    Err(_) => std::future::pending::<()>().await,
                }
            };
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, () = terminate => {} }
        })
        .await?;
    Ok(())
}
