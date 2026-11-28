use crate::runtime::Failure;
use serde_json::{Value, json};
use std::{future::Future, io::Read, os::unix::fs::OpenOptionsExt, pin::Pin, time::Duration};

pub enum Command {
    Read(String, Value),
    Explain(String, Value),
    Write(String, Value),
    Artifact(String),
}

pub trait Adapter: Send + Sync {
    fn execute(
        &self,
        command: Command,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Failure>> + Send + '_>>;
}

pub struct GraphAdapter {
    client: reqwest::Client,
    base: String,
    password: String,
}
impl GraphAdapter {
    pub fn new(base: String, password: String) -> Result<Self, reqwest::Error> {
        Ok(Self {
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(2))
                .build()?,
            base,
            password,
        })
    }
    async fn post(&self, path: &str, query: Option<(String, Value)>) -> Result<Value, Failure> {
        let statements = query
            .map(|(query, parameters)| vec![json!({"statement":query,"parameters":parameters})])
            .unwrap_or_default();
        let mut response = self
            .client
            .post(format!("{}{}", self.base, path))
            .basic_auth("neo4j", Some(&self.password))
            .header("max-execution-time", "2000")
            .json(&json!({"statements":statements}))
            .send()
            .await
            .map_err(|_| Failure(503, "database_unavailable"))?;
        if !response.status().is_success() {
            return Err(Failure(503, "database_unavailable"));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Failure(503, "database_unavailable"))?
        {
            if body.len() + chunk.len() > 131072 {
                return Err(Failure(502, "output_limit"));
            }
            body.extend(chunk);
        }
        let result: Value =
            serde_json::from_slice(&body).map_err(|_| Failure(503, "database_unavailable"))?;
        if !result["errors"].as_array().is_some_and(|e| e.is_empty()) {
            return Err(Failure(503, "database_error"));
        }
        Ok(result)
    }
    pub async fn check_plan(
        &self,
        query: &str,
        params: &Value,
        write: bool,
    ) -> Result<(), Failure> {
        let result = self
            .post(
                "/tx/commit",
                Some((format!("EXPLAIN {query}"), params.clone())),
            )
            .await?;
        permitted_plan(&result["results"][0]["plan"]["root"], write, 0)
    }

    pub async fn managed_execute(&self, query: String, params: Value) -> Result<Value, Failure> {
        // Explicit transaction: validate bounded output before committing writes.
        let result = self.post("/tx", Some((query, params))).await?;
        let commit = result["commit"]
            .as_str()
            .ok_or(Failure(503, "commit_outcome_unknown"))?;
        let id = commit
            .rsplit('/')
            .nth(1)
            .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
            .ok_or(Failure(503, "commit_outcome_unknown"))?;
        let rows = Self::rows(&result).and_then(|rows| {
            if rows["rows"].as_array().is_none_or(|r| r.len() > 100) {
                Err(Failure(422, "row_limit_use_limit_100"))
            } else {
                Ok(rows)
            }
        });
        if rows.is_err() {
            let _ = self
                .client
                .delete(format!("{}/tx/{id}", self.base))
                .basic_auth("neo4j", Some(&self.password))
                .send()
                .await;
            return rows;
        }
        self.post(&format!("/tx/{id}/commit"), None)
            .await
            .map_err(|_| Failure(503, "commit_outcome_unknown_do_not_retry"))?;
        rows
    }

    fn rows(result: &Value) -> Result<Value, Failure> {
        let columns = result["results"][0]["columns"]
            .as_array()
            .ok_or(Failure(503, "database_response"))?;
        let data = result["results"][0]["data"]
            .as_array()
            .ok_or(Failure(503, "database_response"))?;
        let mut rows = Vec::new();
        let mut size = 0;
        for entry in data {
            let values = entry["row"]
                .as_array()
                .ok_or(Failure(503, "database_response"))?;
            if columns.len() != values.len() {
                return Err(Failure(503, "database_response"));
            }
            let mut row = serde_json::Map::new();
            for (column, value) in columns.iter().zip(values) {
                row.insert(
                    column
                        .as_str()
                        .ok_or(Failure(503, "database_response"))?
                        .to_owned(),
                    value.clone(),
                );
            }
            size += serde_json::to_vec(&row)
                .map_err(|_| Failure(503, "database_response"))?
                .len();
            if size > 60000 {
                return Err(Failure(502, "output_limit"));
            }
            rows.push(Value::Object(row));
        }
        Ok(json!({"rows":rows}))
    }
}

impl Adapter for GraphAdapter {
    fn execute(
        &self,
        command: Command,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Failure>> + Send + '_>> {
        Box::pin(async move {
            match command {
                Command::Read(query, params) => {
                    Self::rows(&self.post("/tx/commit", Some((query, params))).await?)
                }
                Command::Explain(query, params) => {
                    self.post("/tx/commit", Some((format!("EXPLAIN {query}"), params)))
                        .await?;
                    Ok(json!({}))
                }
                Command::Write(query, params) => {
                    let result = self.post("/tx", Some((query, params))).await?;
                    let commit = result["commit"]
                        .as_str()
                        .ok_or(Failure(503, "commit_outcome_unknown"))?;
                    let parsed = reqwest::Url::parse(commit)
                        .map_err(|_| Failure(503, "commit_outcome_unknown"))?;
                    let id = parsed
                        .path()
                        .rsplit('/')
                        .nth(1)
                        .filter(|s| s.chars().all(|c| c.is_ascii_digit()) && !s.is_empty())
                        .ok_or(Failure(503, "commit_outcome_unknown"))?;
                    let rows = Self::rows(&result);
                    if rows
                        .as_ref()
                        .ok()
                        .and_then(|r| r["rows"].as_array())
                        .is_none_or(|r| r.len() != 1)
                    {
                        let _ = self
                            .client
                            .delete(format!("{}/tx/{id}", self.base))
                            .basic_auth("neo4j", Some(&self.password))
                            .send()
                            .await;
                        return Err(Failure(409, "write_impact"));
                    }
                    self.post(&format!("/tx/{id}/commit"), None).await?;
                    rows
                }
                Command::Artifact(_) => Err(Failure(403, "adapter_mismatch")),
            }
        })
    }
}

pub struct ArtifactAdapter;
impl Adapter for ArtifactAdapter {
    fn execute(
        &self,
        command: Command,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Failure>> + Send + '_>> {
        Box::pin(async move {
            let Command::Artifact(path) = command else {
                return Err(Failure(403, "adapter_mismatch"));
            };
            tokio::task::spawn_blocking(move || {
                let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path).map_err(|_| Failure(503, "artifact_unavailable"))?;
                let mut bytes = Vec::new();
                file.take(8193).read_to_end(&mut bytes).map_err(|_| Failure(503, "artifact_unavailable"))?;
                if bytes.len() > 8192 { return Err(Failure(502, "output_limit")); }
                Ok(json!({"text":String::from_utf8(bytes).map_err(|_| Failure(503, "artifact_unavailable"))?}))
            }).await.map_err(|_| Failure(503, "artifact_unavailable"))?
        })
    }
}

fn permitted_plan(plan: &Value, write: bool, depth: usize) -> Result<(), Failure> {
    if depth > 128 {
        return Err(Failure(422, "plan_depth"));
    }
    let operator = plan["operatorType"]
        .as_str()
        .ok_or(Failure(422, "plan_required"))?
        .split('@')
        .next()
        .unwrap_or_default();
    let read = matches!(
        operator,
        "ProduceResults"
            | "Projection"
            | "Filter"
            | "Argument"
            | "AllNodesScan"
            | "NodeByLabelScan"
            | "NodeIndexSeek"
            | "NodeUniqueIndexSeek"
            | "NodeIndexScan"
            | "NodeIndexSeekByRange"
            | "NodeByIdSeek"
            | "NodeByElementIdSeek"
            | "DirectedAllRelationshipsScan"
            | "UndirectedAllRelationshipsScan"
            | "DirectedRelationshipTypeScan"
            | "UndirectedRelationshipTypeScan"
            | "Expand(All)"
            | "Expand(Into)"
            | "OptionalExpand(All)"
            | "OptionalExpand(Into)"
            | "VarLengthExpand(All)"
            | "VarLengthExpand(Into)"
            | "VarLengthExpand(Pruning)"
            | "BFSPruningVarLengthExpand"
            | "ShortestPath"
            | "Optional"
            | "Apply"
            | "SemiApply"
            | "AntiSemiApply"
            | "LetSemiApply"
            | "LetAntiSemiApply"
            | "SelectOrSemiApply"
            | "SelectOrAntiSemiApply"
            | "RollUpApply"
            | "ConditionalApply"
            | "AntiConditionalApply"
            | "CartesianProduct"
            | "NodeHashJoin"
            | "ValueHashJoin"
            | "NodeLeftOuterHashJoin"
            | "NodeRightOuterHashJoin"
            | "Union"
            | "OrderedUnion"
            | "Unwind"
            | "Limit"
            | "ExhaustiveLimit"
            | "Skip"
            | "Sort"
            | "PartialSort"
            | "Top"
            | "PartialTop"
            | "Distinct"
            | "OrderedDistinct"
            | "EagerAggregation"
            | "OrderedAggregation"
            | "Eager"
            | "CacheProperties"
            | "NodeCountFromCountStore"
            | "RelationshipCountFromCountStore"
            | "EmptyResult"
            | "NonFuseable"
            | "OptionalExpand"
    );
    let mutation = matches!(
        operator,
        "Create"
            | "Merge"
            | "LockingMerge"
            | "SetProperty"
            | "SetProperties"
            | "SetNodeProperty"
            | "SetNodeProperties"
            | "SetRelationshipProperty"
            | "SetRelationshipProperties"
            | "SetPropertiesFromMap"
            | "SetNodePropertiesFromMap"
            | "SetRelationshipPropertiesFromMap"
            | "SetLabels"
            | "RemoveLabels"
            | "Delete"
            | "DeleteNode"
            | "DetachDelete"
            | "DetachDeleteNode"
            | "DeleteRelationship"
            | "Foreach"
            | "ForeachApply"
    );
    if !(read || write && mutation) {
        return Err(Failure(403, "cypher_operator_not_permitted"));
    }
    if let Some(children) = plan.get("children") {
        for child in children.as_array().ok_or(Failure(422, "invalid_plan"))? {
            permitted_plan(child, write, depth + 1)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod managed_tests {
    use super::*;
    #[test]
    fn compilation_allowlist_is_recursive_and_closed() {
        for op in [
            "Create",
            "ProcedureCall",
            "LoadCSV",
            "AdministrationCommand",
            "Unknown",
            "TransactionForeach",
        ] {
            assert!(permitted_plan(&json!({"operatorType":"ProduceResults@neo4j", "children":[{"operatorType":op}]}), false, 0).is_err());
        }
        for op in [
            "ProcedureCall",
            "LoadCSV",
            "AdministrationCommand",
            "Unknown",
        ] {
            assert!(permitted_plan(&json!({"operatorType":op}), true, 0).is_err());
        }
        assert!(permitted_plan(&json!({"operatorType":"Create"}), true, 0).is_ok());
        assert!(permitted_plan(&json!({"operatorType":"NodeByLabelScan@neo4j"}), false, 0).is_ok());
    }
}
