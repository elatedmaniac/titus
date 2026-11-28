//! The context pack: what the agent sees about its ticket at the start of each turn.
//!
//! Sections in priority order (docs/work-items-api.md, "Phase 3 additions"):
//! 1. the last model-written handoff, never cut;
//! 2. open blockers;
//! 3. the newest log entries since the handoff, with automatic traces collapsed into
//!    one `tools ran:` line;
//! 4. the ticket header (ref, status, summary, done-when, constraints);
//! 5. a pointer to older history.
//!
//! When the pack exceeds the budget, whole lines are removed from the lowest-priority
//! section first, so the top of the pack is always intact.
use super::text;
use serde_json::Value;

pub const CONTEXT_LIMIT: usize = 2400;
/// Each blocker or log line is trimmed to this many characters before budgeting.
pub const ENTRY_LIMIT: usize = 300;

pub struct Pack<'a> {
    pub reference: &'a str,
    pub status: &'a str,
    pub summary: &'a str,
    pub exit_criteria: &'a str,
    pub constraints: &'a [String],
    /// `{at, actor, completed, current_state, next_step, open_questions}` or null.
    pub handoff: &'a Value,
    /// `[{at, text}]`, oldest first.
    pub blockers: &'a [Value],
    /// `[{kind, at, text}]`, oldest first.
    pub since: &'a [Value],
    /// `{at, text}` of the newest automatic trace since the handoff, or null.
    pub trace: &'a Value,
    /// The structured goal, when one exists: its plan is shown milestone by milestone.
    pub goal: Option<&'a super::goal::Goal>,
}

fn field(value: &Value, key: &str) -> String {
    match value.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

fn list(value: &Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(text::one_line)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn handoff_lines(handoff: &Value) -> Vec<String> {
    if !handoff.is_object() {
        return vec!["No handoff yet.".into()];
    }
    let mut lines = vec![format!(
        "Last handoff ({}, by {}):",
        field(handoff, "at"),
        field(handoff, "actor")
    )];
    lines.push(format!(
        "- Done: {}",
        text::one_line(&field(handoff, "completed"))
    ));
    lines.push(format!(
        "- State: {}",
        text::one_line(&field(handoff, "current_state"))
    ));
    lines.push(format!(
        "- Next: {}",
        text::one_line(&field(handoff, "next_step"))
    ));
    let questions = list(handoff, "open_questions");
    if !questions.is_empty() {
        lines.push(format!("- Open questions: {}", questions.join("; ")));
    }
    lines
}

fn blocker_lines(blockers: &[Value]) -> Vec<String> {
    if blockers.is_empty() {
        return Vec::new();
    }
    let mut lines = vec!["Open blockers:".to_string()];
    for b in blockers.iter().rev() {
        lines.push(format!(
            "- {}: {}",
            field(b, "at"),
            text::trim(&field(b, "text"), ENTRY_LIMIT)
        ));
    }
    lines
}

fn plan_lines(goal: Option<&super::goal::Goal>) -> Vec<String> {
    use super::goal::Criterion;
    let Some(goal) = goal else {
        return Vec::new();
    };
    let mut lines = vec![format!("Plan (goal {}):", goal.state)];
    for (i, c) in goal.criteria.iter().enumerate() {
        match c {
            Criterion::Human {
                description,
                status,
                note,
            } => {
                let mut line = format!(
                    "{}. [{}] {}",
                    i + 1,
                    status,
                    text::trim(&text::one_line(description), ENTRY_LIMIT)
                );
                if !note.trim().is_empty() {
                    line.push_str(&format!(" — {}", text::trim(&text::one_line(note), 160)));
                }
                lines.push(line);
            }
            Criterion::Observation {
                provider,
                predicate,
                subject,
                ..
            } => lines.push(format!(
                "{}. [evidence] {provider} {predicate} for {subject}",
                i + 1
            )),
        }
    }
    let questions: Vec<String> = goal
        .questions
        .iter()
        .map(|q| text::one_line(q))
        .filter(|q| !q.is_empty())
        .collect();
    if !questions.is_empty() {
        lines.push(format!(
            "Open questions for the owner: {}",
            questions.join("; ")
        ));
    }
    lines
}

fn since_lines(since: &[Value], trace: &Value) -> Vec<String> {
    let traced = trace.is_object() && !field(trace, "text").trim().is_empty();
    if since.is_empty() && !traced {
        return Vec::new();
    }
    let mut lines = vec!["Since the handoff:".to_string()];
    for entry in since.iter().rev().take(5) {
        lines.push(format!(
            "- {} {}: {}",
            field(entry, "kind"),
            field(entry, "at"),
            text::trim(&field(entry, "text"), ENTRY_LIMIT)
        ));
    }
    if traced {
        lines.push(format!(
            "- tools ran: {} ({})",
            text::trim(&field(trace, "text"), ENTRY_LIMIT),
            field(trace, "at")
        ));
    }
    lines
}

fn header_lines(pack: &Pack<'_>) -> Vec<String> {
    let mut lines = vec![format!(
        "Ticket {} [{}]: {}",
        pack.reference,
        pack.status,
        text::one_line(pack.summary)
    )];
    if !pack.exit_criteria.trim().is_empty() {
        lines.push(format!("Done when: {}", text::one_line(pack.exit_criteria)));
    }
    let constraints: Vec<String> = pack
        .constraints
        .iter()
        .map(|c| text::one_line(c))
        .filter(|c| !c.is_empty())
        .collect();
    if !constraints.is_empty() {
        lines.push(format!("Constraints: {}", constraints.join("; ")));
    }
    lines
}

fn render(sections: &[Vec<String>]) -> String {
    sections
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| s.join("\n"))
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Build the pack within `limit` characters, cutting whole lines from the bottom.
pub fn build(pack: &Pack<'_>, limit: usize) -> String {
    // Index 0 (the handoff) is protected; the rest are cut from the last section up.
    let mut sections = vec![
        handoff_lines(pack.handoff),
        plan_lines(pack.goal),
        blocker_lines(pack.blockers),
        since_lines(pack.since, pack.trace),
        header_lines(pack),
        vec!["Older history: call ticket_recall.".to_string()],
    ];
    // Titles of sections that are meaningless without at least one entry under them.
    let titled = [false, true, true, true, false, false];
    loop {
        let out = render(&sections);
        if text::chars_of(&out) <= limit {
            return out;
        }
        let Some(index) = (1..sections.len()).rev().find(|&i| !sections[i].is_empty()) else {
            return out; // only the handoff remains; it is never cut
        };
        sections[index].pop();
        if titled[index] && sections[index].len() == 1 {
            sections[index].clear();
        }
    }
}
