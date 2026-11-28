//! Fixed Neo4j Community runtime; every discovered object must match its registry ID.
use broker_authn::runtime::Failure;
use serde_json::{Value, json};
use std::time::Duration;
pub type Result<T> = std::result::Result<T, Failure>;
const IMAGE: &str = "neo4j:5.26.30-community@sha256:037cf5756f0135cbfd66b739b6df7c7c4bb100f9ce11602f6f9538e17e02c74d";
pub struct Runtime {
    client: reqwest::Client,
    network: String,
}
fn labels(id: &str) -> Value {
    json!({"managed-by":"vulkan.rag-provisioner","graph-id":id})
}
fn present(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}
impl Runtime {
    pub fn new(network: String) -> Result<Self> {
        if network.is_empty()
            || network.len() > 128
            || !network
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err(Failure(503, "invalid_graph_network"));
        }
        let client = reqwest::Client::builder()
            .unix_socket("/var/run/docker.sock")
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|_| Failure(503, "docker_unavailable"))?;
        Ok(Self { client, network })
    }
    pub async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Option<Value>> {
        let mut request = self
            .client
            .request(method, format!("http://docker/v1.47{path}"));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut response = request
            .send()
            .await
            .map_err(|_| Failure(503, "docker_unavailable"))?;
        if response.status().as_u16() == 404 {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(Failure(503, "graph_runtime_operation_failed"));
        }
        let mut data = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Failure(503, "docker_response"))?
        {
            if data.len() + chunk.len() > 1024 * 1024 {
                return Err(Failure(503, "docker_response_limit"));
            }
            data.extend(chunk);
        }
        if data.is_empty() {
            Ok(Some(Value::Null))
        } else {
            broker_authn::strict::parse(&data)
                .map(Some)
                .map_err(|_| Failure(503, "docker_response"))
        }
    }
    pub async fn volume(&self, id: &str, create: bool) -> Result<Option<Value>> {
        let name = format!("managed-graph-{id}");
        let mut found = self
            .call(reqwest::Method::GET, &format!("/volumes/{name}"), None)
            .await?;
        if found.is_none() && create {
            found = self
                .call(
                    reqwest::Method::POST,
                    "/volumes/create",
                    Some(json!({"Name":name,"Driver":"local","Labels":labels(id)})),
                )
                .await?;
        }
        if let Some(v) = &found
            && (v["Labels"] != labels(id) || v["Driver"] != "local" || present(&v["Options"]))
        {
            return Err(Failure(409, "graph_volume_mismatch"));
        }
        Ok(found)
    }
    pub fn specification(&self, id: &str, password: &str) -> Value {
        json!({"Image":IMAGE,"User":"7474:7474","Labels":labels(id),"Env":[
            format!("NEO4J_AUTH=neo4j/{password}"),"NEO4J_server_memory_heap_initial__size=256M","NEO4J_server_memory_heap_max__size=512M","NEO4J_server_memory_pagecache_size=128M","NEO4J_dbms_usage__report_enabled=false","NEO4J_db_transaction_timeout=10s","NEO4J_db_memory_transaction_total_max=128MiB","NEO4J_db_memory_transaction_max=32MiB"],
            "Healthcheck":{"Test":["CMD-SHELL","NEO4J_PASSWORD=\"${NEO4J_AUTH#neo4j/}\" cypher-shell -a bolt://localhost:7687 -u neo4j \"RETURN 1\" >/dev/null 2>&1"],"Interval":15000000000u64,"Timeout":10000000000u64,"Retries":5,"StartPeriod":30000000000u64},
            "HostConfig":{"NetworkMode":self.network,"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges"],"Memory":1073741824,"MemorySwap":1073741824,"NanoCpus":1000000000,"PidsLimit":256,"RestartPolicy":{"Name":"unless-stopped"},"Mounts":[{"Type":"volume","Source":format!("managed-graph-{id}"),"Target":"/data"}],"Tmpfs":{"/logs":"uid=7474,gid=7474,mode=0700,size=64m"}},"NetworkingConfig":{"EndpointsConfig":{&self.network:{}}}})
    }
    pub async fn inspect(&self, id: &str) -> Result<Option<Value>> {
        let found = self
            .call(
                reqwest::Method::GET,
                &format!("/containers/managed-graph-{id}/json"),
                None,
            )
            .await?;
        if let Some(v) = &found {
            let c = &v["Config"];
            let h = &v["HostConfig"];
            let networks = v["NetworkSettings"]["Networks"]
                .as_object()
                .ok_or(Failure(409, "graph_network_mismatch"))?;
            let mounts = v["Mounts"]
                .as_array()
                .ok_or(Failure(409, "graph_mount_mismatch"))?;
            let name = format!("managed-graph-{id}");
            if c["Labels"] != labels(id)
                || c["Image"] != IMAGE
                || c["User"] != "7474:7474"
                || [
                    "Privileged",
                    "Binds",
                    "CapAdd",
                    "Devices",
                    "PortBindings",
                    "PublishAllPorts",
                ]
                .iter()
                .any(|k| present(&h[*k]))
                || h["IpcMode"] == "host"
                || h["PidMode"] == "host"
                || h["NetworkMode"] != self.network
                || networks.len() != 1
                || !networks.contains_key(&self.network)
                || h["CapDrop"] != json!(["ALL"])
                || h["SecurityOpt"]
                    .as_array()
                    .is_none_or(|a| !a.contains(&json!("no-new-privileges")))
                || h["Memory"] != 1073741824
                || h["MemorySwap"] != 1073741824
                || h["NanoCpus"] != 1000000000
                || h["PidsLimit"] != 256
                || mounts.iter().any(|m| {
                    if m["Destination"] == "/logs" {
                        m["Type"] != "tmpfs"
                    } else {
                        m["Type"] != "volume" || m["Name"] != name || m["Destination"] != "/data"
                    }
                })
                || !mounts
                    .iter()
                    .any(|m| m["Name"] == name && m["Destination"] == "/data")
            {
                return Err(Failure(409, "graph_runtime_mismatch"));
            }
        }
        Ok(found)
    }
    pub async fn ensure(&self, id: &str, password: &str, create: bool) -> Result<&'static str> {
        let network = self
            .call(
                reqwest::Method::GET,
                &format!("/networks/{}", self.network),
                None,
            )
            .await?
            .ok_or(Failure(503, "graph_network_missing"))?;
        if network["Internal"] != true {
            return Err(Failure(503, "graph_network_not_internal"));
        }
        let mut found = self.inspect(id).await?;
        if found.is_none() {
            if !create {
                return Err(Failure(410, "graph_runtime_requires_recovery"));
            }
            self.call(
                reqwest::Method::POST,
                &format!("/containers/create?name=managed-graph-{id}"),
                Some(self.specification(id, password)),
            )
            .await?
            .ok_or(Failure(503, "graph_create_failed"))?;
            found = self.inspect(id).await?;
        }
        let mut found = found.ok_or(Failure(503, "graph_runtime_missing"))?;
        if found["State"]["Running"] != true {
            self.call(
                reqwest::Method::POST,
                &format!("/containers/managed-graph-{id}/start"),
                None,
            )
            .await?
            .ok_or(Failure(503, "graph_start_failed"))?;
            found = self
                .inspect(id)
                .await?
                .ok_or(Failure(503, "graph_runtime_missing"))?;
        }
        Ok(if found["State"]["Health"]["Status"] == "healthy" {
            "ready"
        } else {
            "starting"
        })
    }
}
