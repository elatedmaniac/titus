//! Durable manual-run coordination. A lease is bookkeeping, never a tool grant.
use super::store::{WorkError, WorkResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Criterion {
    /// A milestone a person checks. `status` is bookkeeping the bot writes as it works
    /// (pending, active, done, blocked, skipped); completion is still a human decision.
    Human {
        description: String,
        #[serde(default = "pending")]
        status: String,
        #[serde(default)]
        note: String,
    },
    Observation {
        provider: String,
        predicate: String,
        subject: String,
        arguments: Vec<Value>,
        contract_sha256: String,
        max_age_seconds: u32,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub observation_id: String,
    pub provider: String,
    pub subject: String,
    pub contract_sha256: String,
    pub input_sha256: String,
    pub output_sha256: String,
    pub observed_at: i64,
    pub predicate: String,
    pub arguments: Vec<Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Lease {
    pub run_id: String,
    pub fence: u64,
    pub expires_at: i64,
    pub calls_left: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Wakeup {
    pub id: String,
    pub not_before: i64,
    pub acknowledged: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CallReceipt {
    pub call_id: String,
    pub run_id: String,
    pub fence: u64,
    pub tool: String,
    pub input_sha256: String,
    pub output_sha256: Option<String>,
    pub outcome: String,
    pub observation_count: u32,
    pub evidence: Vec<Evidence>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Goal {
    #[serde(default = "budgeted_default")]
    pub budgeted: bool,
    pub revision: u64,
    pub objective_revision: i64,
    pub objective_sha256: String,
    pub state: String,
    pub criteria: Vec<Criterion>,
    pub max_calls: u32,
    pub max_seconds: u32,
    pub reserved_calls: u32,
    pub reserved_seconds: u32,
    pub lease: Option<Lease>,
    pub evidence: Vec<Evidence>,
    pub wakeups: Vec<Wakeup>,
    pub review_required: bool,
    #[serde(default)]
    pub receipts: Vec<CallReceipt>,
    /// Open questions for the owner, written while the plan is drafted or revised.
    #[serde(default)]
    pub questions: Vec<String>,
    /// The owner allows the bot to start runs on its own, milestone by milestone, in the
    /// ticket's thread. Set by adoption, cleared by `unattended: false` (pause) or when
    /// every milestone is settled. Never a tool grant: each run still admits and gates.
    #[serde(default)]
    pub unattended: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    /// Draft a plan: the goal is created in state `planning`, unmetered, and cannot run
    /// until it is adopted. Replaces nothing; a goal that exists is revised with `replan`.
    Plan {
        ticket_revision: i64,
        criteria: Vec<Criterion>,
        #[serde(default)]
        questions: Vec<String>,
    },
    /// Revise the milestones and questions of a goal that is not running.
    Replan {
        revision: u64,
        criteria: Vec<Criterion>,
        #[serde(default)]
        questions: Vec<String>,
    },
    /// The owner accepts the plan: `planning` becomes `ready`, and unattended runs are on
    /// unless the owner said otherwise.
    Adopt {
        revision: u64,
        #[serde(default = "yes")]
        unattended: bool,
    },
    /// Pause or resume unattended runs on an adopted plan.
    Unattended {
        revision: u64,
        enabled: bool,
    },
    /// Progress bookkeeping on one milestone; never completes the goal.
    Milestone {
        revision: u64,
        index: usize,
        status: String,
        #[serde(default)]
        note: String,
    },
    RemoveBudget {
        revision: u64,
    },
    PrepareCall {
        revision: u64,
        run_id: String,
        fence: u64,
        call_id: String,
        tool: String,
        input_sha256: String,
    },
    RecordReceipt {
        revision: u64,
        receipt: CallReceipt,
    },
    Create {
        ticket_revision: i64,
        criteria: Vec<Criterion>,
        max_calls: u32,
        max_seconds: u32,
    },
    Acquire {
        revision: u64,
        run_id: String,
        calls: u32,
        seconds: u32,
    },
    Charge {
        revision: u64,
        run_id: String,
        fence: u64,
    },
    Observe {
        revision: u64,
        run_id: String,
        fence: u64,
        evidence: Evidence,
    },
    Release {
        revision: u64,
        run_id: String,
        fence: u64,
    },
    ProposeCompletion {
        revision: u64,
    },
    Cancel {
        revision: u64,
    },
    Wake {
        revision: u64,
        id: String,
        not_before: i64,
    },
    Acknowledge {
        revision: u64,
        run_id: String,
        fence: u64,
        id: String,
    },
}

fn invalid(message: &str) -> WorkError {
    WorkError::Invalid(message.into())
}

fn budgeted_default() -> bool {
    true
}

fn yes() -> bool {
    true
}

fn pending() -> String {
    "pending".into()
}

pub const MILESTONE_STATES: [&str; 5] = ["pending", "active", "done", "blocked", "skipped"];

fn questions_valid(questions: &[String]) -> bool {
    questions.len() <= 8 && questions.iter().all(|q| bounded(q, 300))
}

fn criteria_valid(criteria: &[Criterion]) -> WorkResult<()> {
    if !(1..=16).contains(&criteria.len()) {
        return Err(invalid("a plan has 1 to 16 milestones"));
    }
    for criterion in criteria {
        criterion.validate()?;
    }
    Ok(())
}

fn conflict(message: &str) -> WorkError {
    WorkError::Conflict {
        detail: message.into(),
        existing: None,
    }
}

fn bounded(value: &str, max: usize) -> bool {
    // Characters, as the store counts every other field (text::chars_of): a bound in bytes
    // refused notes with "…" or "—" in them that the bot had sized to 500 characters.
    !value.trim().is_empty()
        && super::text::chars_of(value) <= max
        && !value.chars().any(char::is_control)
}

fn hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn predicate(provider: &str, predicate: &str) -> bool {
    matches!(
        (provider, predicate),
        ("nvd", "published" | "cvss" | "severity")
            | ("first", "epss")
            // The bot's own release of a report for the ticket (report_publish): the
            // criterion's arguments are [ticket, "pdf"], matched field for field.
            | ("harness", "report_published")
            | ("cisa", "kev" | "ransomware_use")
            | (
                "gleif",
                "name" | "jurisdiction" | "created" | "entity_status" | "lei_status" | "lei_issued"
            )
    )
}

fn date(value: &Value) -> bool {
    let Some(s) = value.as_str() else {
        return false;
    };
    if s.len() != 10 || super::store::unix_from_iso(&format!("{s}T00:00:00Z")).is_none() {
        return false;
    }
    let year: u32 = crate::safe::part(s, 0..4).parse().unwrap_or(0);
    let month: usize = crate::safe::part(s, 5..7).parse().unwrap_or(0);
    let day: u32 = crate::safe::part(s, 8..10).parse().unwrap_or(0);
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = [
        0,
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    year > 0 && month < days.len() && day > 0 && day <= days[month]
}

fn arguments(subject: &str, pred: &str, args: &[Value]) -> bool {
    if args.len() != if pred == "kev" { 3 } else { 2 } || args[0].as_str() != Some(subject) {
        return false;
    }
    let value = &args[1];
    match pred {
        "cvss" | "epss" => value.as_f64().is_some_and(|n| {
            n.is_finite() && n >= 0.0 && n <= if pred == "cvss" { 10.0 } else { 1.0 }
        }),
        "published" | "created" | "lei_issued" => date(value),
        "kev" => date(value) && date(&args[2]),
        "severity" => value
            .as_str()
            .is_some_and(|v| ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"].contains(&v)),
        "ransomware_use" => value
            .as_str()
            .is_some_and(|v| ["Known", "Unknown"].contains(&v)),
        "entity_status" => value
            .as_str()
            .is_some_and(|v| ["ACTIVE", "INACTIVE"].contains(&v)),
        _ => value.as_str().is_some_and(|s| bounded(s, 256)),
    }
}

impl Criterion {
    fn validate(&self) -> WorkResult<()> {
        let valid = match self {
            Self::Human {
                description,
                status,
                note,
            } => {
                bounded(description, 500)
                    && MILESTONE_STATES.contains(&status.as_str())
                    && (note.is_empty() || bounded(note, 500))
            }
            Self::Observation {
                provider,
                predicate: pred,
                subject,
                arguments: args,
                contract_sha256,
                max_age_seconds,
            } => {
                predicate(provider, pred)
                    && bounded(subject, 128)
                    && arguments(subject, pred, args)
                    && hash(contract_sha256)
                    && (1..=604800).contains(max_age_seconds)
            }
        };
        if valid {
            Ok(())
        } else {
            Err(invalid("invalid goal criterion"))
        }
    }
}

impl Goal {
    /// The goal in one word, for a list or a badge: `cancelled`, `done` (its ticket is
    /// closed), `draft` (the plan waits for the owner's approval), `review` (proposed as
    /// complete, waiting on the owner), `working` (a run holds the lease, or the bot may
    /// start the next one on its own), `stuck` (a milestone or the ticket is blocked) or
    /// `stopped` (approved, and no run starts unless a turn is asked). `working` is what
    /// this record allows, not proof a run is scheduled: the bot knows that and corrects it.
    pub fn status(&self, ticket_status: &str) -> &'static str {
        let blocked = ticket_status == "blocked"
            || self
                .criteria
                .iter()
                .any(|c| matches!(c, Criterion::Human { status, .. } if status == "blocked"));
        match self.state.as_str() {
            "cancelled" => "cancelled",
            _ if !matches!(ticket_status, "open" | "blocked") => "done",
            "planning" => "draft",
            "completion_proposed" => "review",
            "running" => "working",
            _ if blocked => "stuck",
            _ if self.unattended => "working",
            _ => "stopped",
        }
    }

    fn matching_lease(&mut self, run_id: &str, fence: u64) -> WorkResult<&mut Lease> {
        let lease = self
            .lease
            .as_mut()
            .ok_or_else(|| conflict("no active run"))?;
        if self.state != "running" || lease.run_id != run_id || lease.fence != fence {
            return Err(conflict("expired or superseded run"));
        }
        Ok(lease)
    }

    fn active_lease(&mut self, run_id: &str, fence: u64, now: i64) -> WorkResult<&mut Lease> {
        let lease = self.matching_lease(run_id, fence)?;
        if lease.expires_at <= now {
            return Err(conflict("expired run"));
        }
        Ok(lease)
    }

    /// Candidates only: schema shape and a matching value are not independent proof.
    pub fn candidates(&self, now: i64) -> Vec<Vec<String>> {
        self.criteria
            .iter()
            .map(|c| match c {
                Criterion::Human { .. } => Vec::new(),
                Criterion::Observation {
                    provider,
                    predicate,
                    subject,
                    arguments,
                    contract_sha256,
                    max_age_seconds,
                } => self
                    .evidence
                    .iter()
                    .filter(|e| {
                        e.provider == *provider
                            && e.predicate == *predicate
                            && e.subject == *subject
                            && e.arguments == *arguments
                            && e.contract_sha256 == *contract_sha256
                            && e.observed_at <= now
                            && now.saturating_sub(e.observed_at) <= i64::from(*max_age_seconds)
                    })
                    .map(|e| e.observation_id.clone())
                    .collect(),
            })
            .collect()
    }
}

pub fn apply(
    current: Option<Goal>,
    command: Command,
    ticket_revision: i64,
    now: i64,
) -> WorkResult<Goal> {
    if let Command::Create {
        ticket_revision: expected,
        criteria,
        max_calls,
        max_seconds,
    } = command
    {
        if current.is_some() || expected != ticket_revision {
            return Err(conflict("goal exists or ticket revision changed"));
        }
        if !(1..=1000).contains(&max_calls) || !(1..=86400).contains(&max_seconds) {
            return Err(invalid("invalid goal limits"));
        }
        criteria_valid(&criteria)?;
        return Ok(Goal {
            budgeted: true,
            revision: 1,
            objective_revision: ticket_revision,
            objective_sha256: String::new(),
            state: "ready".into(),
            criteria,
            max_calls,
            max_seconds,
            reserved_calls: 0,
            reserved_seconds: 0,
            lease: None,
            evidence: vec![],
            wakeups: vec![],
            review_required: true,
            receipts: vec![],
            questions: vec![],
            unattended: false,
        });
    }
    if let Command::Plan {
        ticket_revision: expected,
        criteria,
        questions,
    } = command
    {
        if current.is_some() || expected != ticket_revision {
            return Err(conflict("goal exists or ticket revision changed"));
        }
        criteria_valid(&criteria)?;
        if !questions_valid(&questions) {
            return Err(invalid("at most 8 questions of up to 300 characters"));
        }
        return Ok(Goal {
            budgeted: false,
            revision: 1,
            objective_revision: ticket_revision,
            objective_sha256: String::new(),
            state: "planning".into(),
            criteria,
            max_calls: 1000,
            max_seconds: 86400,
            reserved_calls: 0,
            reserved_seconds: 0,
            lease: None,
            evidence: vec![],
            wakeups: vec![],
            review_required: true,
            receipts: vec![],
            questions,
            unattended: false,
        });
    }
    let mut goal = current.ok_or_else(|| conflict("goal not configured"))?;
    let revision = match &command {
        Command::Create { .. } | Command::Plan { .. } => unreachable!(),
        Command::Replan { revision, .. }
        | Command::Adopt { revision, .. }
        | Command::Unattended { revision, .. }
        | Command::Milestone { revision, .. }
        | Command::RemoveBudget { revision }
        | Command::Acquire { revision, .. }
        | Command::PrepareCall { revision, .. }
        | Command::RecordReceipt { revision, .. }
        | Command::Charge { revision, .. }
        | Command::Observe { revision, .. }
        | Command::Release { revision, .. }
        | Command::ProposeCompletion { revision }
        | Command::Cancel { revision }
        | Command::Wake { revision, .. }
        | Command::Acknowledge { revision, .. } => *revision,
    };
    if goal.revision != revision || goal.state == "cancelled" {
        return Err(conflict("stale goal revision or cancelled goal"));
    }
    match command {
        Command::Replan {
            criteria,
            questions,
            ..
        } => {
            if goal.lease.as_ref().is_some_and(|l| l.expires_at > now) {
                return Err(conflict("release the active run before revising the plan"));
            }
            if !["planning", "ready", "completion_proposed"].contains(&goal.state.as_str()) {
                return Err(conflict("plan can only be revised while not running"));
            }
            criteria_valid(&criteria)?;
            if !questions_valid(&questions) {
                return Err(invalid("at most 8 questions of up to 300 characters"));
            }
            goal.criteria = criteria;
            goal.questions = questions;
            goal.lease = None;
            // Changing the milestones of an adopted plan is a new plan: it returns to
            // `planning` with unattended runs off, and only the owner's adoption restarts
            // them. Nothing that can call replan (the model's goal_plan tool included)
            // can change what the owner approved without that approval.
            goal.state = "planning".into();
            goal.unattended = false;
        }
        Command::Adopt { unattended, .. } => {
            if goal.state != "planning" {
                return Err(conflict("only a plan still being drafted can be adopted"));
            }
            goal.state = "ready".into();
            goal.unattended = unattended;
        }
        Command::Unattended { enabled, .. } => {
            if !["ready", "running"].contains(&goal.state.as_str()) {
                return Err(conflict(
                    "unattended runs need an adopted, uncompleted plan",
                ));
            }
            goal.unattended = enabled;
        }
        Command::Milestone {
            index,
            status,
            note,
            ..
        } => {
            if !MILESTONE_STATES.contains(&status.as_str())
                || !(note.is_empty() || bounded(&note, 500))
            {
                return Err(invalid("invalid milestone status or note"));
            }
            match goal.criteria.get_mut(index) {
                Some(Criterion::Human {
                    status: current,
                    note: kept,
                    ..
                }) => {
                    *current = status;
                    *kept = note;
                }
                Some(Criterion::Observation { .. }) => {
                    return Err(conflict("observation criteria are settled by evidence"));
                }
                None => return Err(invalid("no such milestone")),
            }
        }
        Command::RemoveBudget { .. } => {
            if goal.lease.is_some()
                || goal
                    .receipts
                    .iter()
                    .any(|r| ["pending", "unknown"].contains(&r.outcome.as_str()))
            {
                return Err(conflict(
                    "release and reconcile the run before removing its budget",
                ));
            }
            goal.budgeted = false;
        }
        Command::PrepareCall {
            run_id,
            fence,
            call_id,
            tool,
            input_sha256,
            ..
        } => {
            if goal.receipts.iter().any(|r| r.outcome == "unknown") {
                return Err(conflict(
                    "ambiguous tool outcome requires human reconciliation",
                ));
            }
            if !bounded(&call_id, 128)
                || !bounded(&tool, 128)
                || !hash(&input_sha256)
                || goal.receipts.len() >= 128
            {
                return Err(invalid("invalid or over-limit call receipt"));
            }
            if goal.receipts.iter().any(|r| r.call_id == call_id) {
                return Err(conflict(
                    "call identity already prepared; reconcile instead of replaying",
                ));
            }
            let budgeted = goal.budgeted;
            let lease = goal.active_lease(&run_id, fence, now)?;
            if budgeted && lease.calls_left == 0 {
                return Err(conflict("run call budget exhausted"));
            }
            if budgeted {
                lease.calls_left -= 1;
            }
            goal.receipts.push(CallReceipt {
                call_id,
                run_id,
                fence,
                tool,
                input_sha256,
                output_sha256: None,
                outcome: "pending".into(),
                observation_count: 0,
                evidence: vec![],
            });
        }
        Command::RecordReceipt { receipt, .. } => {
            // Settlement records an existing side effect; it never renews execution.
            goal.matching_lease(&receipt.run_id, receipt.fence)?;
            let index = goal
                .receipts
                .iter()
                .position(|r| r.call_id == receipt.call_id)
                .ok_or_else(|| conflict("call not prepared"))?;
            let prepared = &goal.receipts[index];
            if prepared.outcome != "pending"
                || prepared.run_id != receipt.run_id
                || prepared.fence != receipt.fence
                || prepared.tool != receipt.tool
                || prepared.input_sha256 != receipt.input_sha256
            {
                return Err(conflict("receipt does not match prepared call"));
            }
            if !receipt.output_sha256.as_ref().is_some_and(|s| hash(s))
                || ![
                    "ok",
                    "empty",
                    "error",
                    "bad_args",
                    "denied",
                    "unavailable",
                    "cancelled",
                    "unknown",
                ]
                .contains(&receipt.outcome.as_str())
                || receipt.observation_count > 128
                || receipt.evidence.len() > 32
                || goal.evidence.len() + receipt.evidence.len() > 128
                || (!receipt.evidence.is_empty()
                    && (receipt.outcome != "ok" || receipt.observation_count == 0))
            {
                return Err(invalid("invalid call receipt"));
            }
            for e in &receipt.evidence {
                if !bounded(&e.observation_id, 128)
                    || !predicate(&e.provider, &e.predicate)
                    || !bounded(&e.subject, 128)
                    || !arguments(&e.subject, &e.predicate, &e.arguments)
                    || !hash(&e.contract_sha256)
                    || !hash(&e.input_sha256)
                    || !hash(&e.output_sha256)
                    || e.observed_at < 0
                    || e.observed_at > now
                {
                    return Err(invalid("invalid receipt evidence"));
                }
                if goal
                    .evidence
                    .iter()
                    .any(|old| old.observation_id == e.observation_id)
                {
                    return Err(conflict("duplicate observation identity"));
                }
                goal.evidence.push(e.clone());
            }
            goal.receipts[index] = receipt;
        }
        Command::Acquire {
            run_id,
            calls,
            seconds,
            ..
        } => {
            if !bounded(&run_id, 128)
                || (goal.budgeted && calls == 0)
                || seconds == 0
                || (!goal.budgeted && seconds > 86400)
            {
                return Err(invalid("invalid run reservation"));
            }
            if goal.state == "planning" {
                return Err(conflict("plan not adopted; adopt it before running"));
            }
            if goal.lease.as_ref().is_some_and(|l| l.expires_at > now) {
                return Err(conflict("run already leased"));
            }
            if goal
                .receipts
                .iter()
                .any(|r| ["pending", "unknown"].contains(&r.outcome.as_str()))
            {
                return Err(conflict(
                    "unfinished tool call requires human reconciliation",
                ));
            }
            if !goal.budgeted {
                // Settled prior runs remain in immutable goal_state events.
                goal.receipts.clear();
            }
            if goal.budgeted
                && (calls > goal.max_calls.saturating_sub(goal.reserved_calls)
                    || seconds > goal.max_seconds.saturating_sub(goal.reserved_seconds))
            {
                return Err(conflict("cumulative goal budget exhausted"));
            }
            if goal.budgeted {
                goal.reserved_calls += calls;
                goal.reserved_seconds += seconds;
            }
            goal.state = "running".into();
            goal.lease = Some(Lease {
                run_id,
                fence: revision + 1,
                expires_at: now
                    .checked_add(i64::from(seconds))
                    .ok_or_else(|| invalid("invalid clock"))?,
                calls_left: calls,
            });
        }
        Command::Charge { run_id, fence, .. } => {
            let budgeted = goal.budgeted;
            let lease = goal.active_lease(&run_id, fence, now)?;
            if budgeted && lease.calls_left == 0 {
                return Err(conflict("run call budget exhausted"));
            }
            if budgeted {
                lease.calls_left -= 1;
            }
        }
        Command::Observe {
            run_id,
            fence,
            evidence,
            ..
        } => {
            goal.active_lease(&run_id, fence, now)?;
            if goal.evidence.len() >= 128
                || !bounded(&evidence.observation_id, 128)
                || !predicate(&evidence.provider, &evidence.predicate)
                || !bounded(&evidence.subject, 128)
                || !arguments(&evidence.subject, &evidence.predicate, &evidence.arguments)
                || !hash(&evidence.contract_sha256)
                || !hash(&evidence.input_sha256)
                || !hash(&evidence.output_sha256)
                || evidence.observed_at < 0
                || evidence.observed_at > now
            {
                return Err(invalid("invalid or over-limit public observation"));
            }
            if goal
                .evidence
                .iter()
                .any(|e| e.observation_id == evidence.observation_id)
            {
                return Err(conflict("observation identity already recorded"));
            }
            goal.evidence.push(evidence);
        }
        Command::Release { run_id, fence, .. } => {
            goal.matching_lease(&run_id, fence)?;
            if goal.receipts.iter().any(|r| r.outcome == "pending") {
                return Err(conflict("settle prepared calls before releasing run"));
            }
            goal.lease = None;
            goal.state = "ready".into();
        }
        Command::ProposeCompletion { .. } => {
            if goal.lease.as_ref().is_some_and(|l| l.expires_at > now) {
                return Err(conflict("release active run before proposing completion"));
            }
            goal.lease = None;
            goal.state = "completion_proposed".into();
            goal.unattended = false;
        }
        Command::Cancel { .. } => {
            goal.lease = None;
            goal.state = "cancelled".into();
            goal.unattended = false;
        }
        Command::Wake { id, not_before, .. } => {
            if !bounded(&id, 128) || not_before < now || goal.wakeups.len() >= 32 {
                return Err(invalid("invalid or over-limit wakeup"));
            }
            if goal.wakeups.iter().any(|w| w.id == id) {
                return Err(conflict("wakeup identity already recorded"));
            }
            goal.wakeups.push(Wakeup {
                id,
                not_before,
                acknowledged: false,
            });
        }
        Command::Acknowledge {
            run_id, fence, id, ..
        } => {
            goal.active_lease(&run_id, fence, now)?;
            let wake = goal
                .wakeups
                .iter_mut()
                .find(|w| w.id == id)
                .ok_or_else(|| conflict("unknown wakeup"))?;
            if wake.acknowledged || wake.not_before > now {
                return Err(conflict("wakeup already acknowledged or not due"));
            }
            wake.acknowledged = true;
        }
        Command::Create { .. } | Command::Plan { .. } => unreachable!(),
    }
    goal.revision += 1;
    Ok(goal)
}
