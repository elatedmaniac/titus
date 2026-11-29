//! Work-item text, ported exactly from docling's `app/tickets.py`.
//!
//! The event log is authoritative, but each item's projection keeps the same markdown
//! body docling wrote, and every read (current checkpoint, digest, notes, proposal) is
//! derived from that body by the same rules. Lengths are counted in characters, as
//! Python's `len()` does, never in bytes.
use regex::Regex;
use std::sync::LazyLock;

pub const AGENT_LOG: &str = "## Agent log";
pub const CHECKPOINT: &str = "### Checkpoint";
pub const AUTO_TRACE: &str = "### Auto trace";
pub const NOTE: &str = "### Note";
pub const CLOSED: &str = "### Closed";
pub const REOPENED: &str = "### Reopened";
pub const CLOSE_PROPOSED: &str = "### Close proposed";
pub const EMPTY_CHECKPOINT: &str = "_No checkpoint recorded._";
pub const CHECKPOINT_LIMIT: usize = 1400;
pub const DIGEST_LIMIT: usize = 1800;
pub const NOTE_LIMIT: usize = 2000;

static HEADING: LazyLock<Regex> =
    LazyLock::new(|| crate::safe::pattern(r"(?m)^(#{2,3}) +(.+?)\s*$"));
static STAMP: LazyLock<Regex> = LazyLock::new(|| crate::safe::pattern(r"^_[^\n]+_\n?"));
/// Before `### Auto trace` existed, the automatic fallback wrote ordinary checkpoints
/// whose Completed field began "(auto)" or, earlier, "Successful tools this turn:".
static LEGACY_AUTO: LazyLock<Regex> =
    LazyLock::new(|| crate::safe::pattern(r"^- Completed: (?:\(auto|Successful tools this turn:)"));
/// Before `### Closed` existed, a close was an unheaded line under the last section.
pub(crate) static LEGACY_CLOSE: LazyLock<Regex> =
    LazyLock::new(|| crate::safe::pattern(r"(?m)^- \S+ \S+: closed \(.*\)\s*$"));
static NOTE_HASH: LazyLock<Regex> = LazyLock::new(|| crate::safe::pattern(r"(?m)^(\s*)#"));

#[derive(Clone, Debug, PartialEq)]
pub struct Section {
    pub heading: String,
    pub stamp: String,
    pub text: String,
}

fn chars(text: &str) -> usize {
    text.chars().count()
}

fn take(text: &str, n: usize) -> String {
    text.chars().take(n).collect()
}

/// `" ".join(text.split())`
pub fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// docling `_trim`: collapse whitespace, then cut to `limit` characters with an ellipsis.
pub fn trim(text: &str, limit: usize) -> String {
    let text = one_line(text);
    if chars(&text) <= limit {
        return text;
    }
    let cut = take(&text, limit.saturating_sub(1).max(1));
    format!("{}…", cut.trim_end())
}

/// docling `_sections`: every `##`/`###` section, in order, with its stamp line split off.
pub fn sections(body: &str) -> Vec<Section> {
    let heads: Vec<_> = HEADING.captures_iter(body).collect();
    let mut found = Vec::with_capacity(heads.len());
    for (i, head) in heads.iter().enumerate() {
        let whole = head.get_match();
        let start = whole.end();
        let end = heads
            .get(i + 1)
            .map(|next| next.get_match().start())
            .unwrap_or(body.len());
        let mut content = crate::safe::part(body, start..end).trim_matches('\n');
        let mut stamp = String::new();
        if let Some(m) = STAMP.find(content) {
            stamp = m.as_str().trim().to_string();
            content = crate::safe::part(content, m.end()..);
        }
        let content = LEGACY_CLOSE.replace_all(content, "").trim().to_string();
        found.push(Section {
            heading: format!("{} {}", &head[1], &head[2]),
            stamp,
            text: content,
        });
    }
    found
}

pub fn is_legacy_auto(text: &str) -> bool {
    LEGACY_AUTO.is_match(text)
}

fn model_checkpoint_index(sections: &[Section]) -> Option<usize> {
    sections.iter().rposition(|s| {
        s.heading == CHECKPOINT
            && !s.text.is_empty()
            && s.text != EMPTY_CHECKPOINT
            && !is_legacy_auto(&s.text)
    })
}

/// The newest MODEL-written checkpoint; automatic traces never become current.
pub fn current_checkpoint(body: &str) -> String {
    let all = sections(body);
    model_checkpoint_index(&all)
        .map(|i| all[i].text.clone())
        .unwrap_or_default()
}

fn note_text(section: &Section) -> String {
    section
        .text
        .strip_prefix("- ")
        .unwrap_or(&section.text)
        .trim()
        .to_string()
}

/// Every note, oldest first, as `<stamp> <by>: text`.
pub fn notes(body: &str) -> Vec<String> {
    sections(body)
        .iter()
        .filter(|s| s.heading == NOTE && !s.text.is_empty())
        .map(note_text)
        .collect()
}

/// Newest first, at most five (docling's `recent_notes`).
pub fn recent_notes(body: &str) -> Vec<String> {
    notes(body).into_iter().rev().take(5).collect()
}

/// The pending proposal's text, or "" when none is pending.
pub fn close_proposal(body: &str, close_proposed_at: &str) -> String {
    if close_proposed_at.is_empty() {
        return String::new();
    }
    sections(body)
        .iter()
        .rev()
        .find(|s| s.heading == CLOSE_PROPOSED)
        .map(|s| format!("{}\n{}", s.stamp, s.text).trim().to_string())
        .unwrap_or_default()
}

fn trace_line(section: &Section) -> String {
    let mut completed: Option<String> = None;
    let mut state: Option<String> = None;
    for line in section.text.lines() {
        let line = line.strip_prefix("- ").unwrap_or(line);
        if let Some((key, value)) = line.split_once(": ") {
            match key {
                "Completed" => completed = Some(value.to_string()),
                "Current state" => state = Some(value.to_string()),
                _ => {}
            }
        }
    }
    let ran = completed.unwrap_or_else(|| section.text.clone());
    let ran = ran
        .strip_prefix("(auto)")
        .unwrap_or(&ran)
        .trim()
        .to_string();
    let state = state.unwrap_or_default();
    let stamp = section.stamp.trim_matches(|c| c == '_' || c == ' ');
    if state.is_empty() {
        format!("{ran} ({stamp})")
    } else {
        format!("{ran} — {state} ({stamp})")
    }
}

/// Fields of the item header that the digest shows.
pub struct Header<'a> {
    pub id: &'a str,
    pub status: &'a str,
    pub close_proposed_at: &'a str,
    pub summary: &'a str,
    pub exit_criteria: &'a str,
    pub constraints: &'a [String],
    pub success_definition: &'a str,
}

/// docling `Item.digest`: the model's checkpoint first and never cut, then a newer
/// automatic trace, the newest notes since that checkpoint, then the header; anything
/// that does not fit is cut from the bottom.
pub fn digest(header: &Header<'_>, body: &str, limit: usize) -> String {
    let all = sections(body);
    let at = model_checkpoint_index(&all);
    let later: &[Section] = match at {
        Some(i) => &all[i + 1..],
        None => &all,
    };
    let checkpoint = at.map(|i| all[i].text.clone()).unwrap_or_default();
    let proposed = if header.close_proposed_at.is_empty() {
        ""
    } else {
        " — close proposed, awaiting the owner or an admin"
    };
    let head = format!("{} [{}]{}", header.id, header.status, proposed);
    let checkpoint = if checkpoint.is_empty() {
        "no checkpoint yet".to_string()
    } else {
        format!("current checkpoint:\n{checkpoint}")
    };
    let mut out = format!("{head}\n{checkpoint}");

    let traces: Vec<&Section> = later
        .iter()
        .filter(|s| s.heading == AUTO_TRACE || is_legacy_auto(&s.text))
        .collect();
    let mut pieces: Vec<String> = Vec::new();
    if let Some(last) = traces.last() {
        pieces.push(trim(
            &format!(
                "since the last checkpoint, these tools ran: {}",
                trace_line(last)
            ),
            320,
        ));
    }
    let later_notes: Vec<String> = later
        .iter()
        .filter(|s| s.heading == NOTE && !s.text.is_empty())
        .map(note_text)
        .collect();
    let shown: Vec<&String> = later_notes.iter().rev().take(3).collect();
    if !shown.is_empty() {
        pieces.push(format!(
            "recent notes (newest first):\n{}",
            shown
                .iter()
                .map(|n| format!("- {}", trim(n, 300)))
                .collect::<Vec<_>>()
                .join("\n")
        ));
    }
    pieces.push(format!("summary: {}", header.summary));
    pieces.push(format!("done when: {}", header.exit_criteria));
    if !header.constraints.is_empty() {
        pieces.push(format!("constraints: {}", header.constraints.join("; ")));
    }
    if !header.success_definition.is_empty() {
        pieces.push(format!("success: {}", header.success_definition));
    }

    let mut older = notes(body).len() > shown.len();
    let pointer = "Older notes exist; ask the user or see the ticket.";
    let reserve = chars(pointer) + 1;
    for piece in pieces {
        let used = chars(&out) + 1 + reserve;
        if limit <= used {
            older = true;
            break;
        }
        let room = limit - used;
        if chars(&piece) <= room {
            out.push('\n');
            out.push_str(&piece);
            continue;
        }
        if room > 40 {
            out.push('\n');
            out.push_str(&trim(&piece, room));
        }
        older = true;
        break;
    }
    if older {
        out.push('\n');
        out.push_str(pointer);
    }
    out
}

/// A note's text as stored: `#` at a line start is escaped so it can never forge a heading.
pub fn escape_note(text: &str) -> String {
    NOTE_HASH.replace_all(text.trim(), "${1}\\#").into_owned()
}

/// docling `render_checkpoint`; `None` when a required field is empty.
pub fn render_checkpoint(
    completed: &str,
    current_state: &str,
    next_step: &str,
    evidence: &[String],
) -> Option<String> {
    render_handoff(completed, current_state, next_step, &[], evidence)
}

/// `render_checkpoint` plus an `Open questions:` line after the next step. With no open
/// questions the text is exactly docling's checkpoint.
pub fn render_handoff(
    completed: &str,
    current_state: &str,
    next_step: &str,
    open_questions: &[String],
    evidence: &[String],
) -> Option<String> {
    let (done, state, next) = (
        one_line(completed),
        one_line(current_state),
        one_line(next_step),
    );
    if done.is_empty() || state.is_empty() || next.is_empty() {
        return None;
    }
    let proof: Vec<String> = evidence
        .iter()
        .map(|v| one_line(v))
        .filter(|v| !v.is_empty())
        .collect();
    let mut lines = vec![
        format!("- Completed: {done}"),
        format!("- Current state: {state}"),
        format!("- Next step: {next}"),
    ];
    let questions: Vec<String> = open_questions
        .iter()
        .map(|v| one_line(v))
        .filter(|v| !v.is_empty())
        .collect();
    if !questions.is_empty() {
        lines.push(format!("- Open questions: {}", questions.join("; ")));
    }
    if !proof.is_empty() {
        lines.push(format!("- Evidence: {}", proof.join("; ")));
    }
    Some(lines.join("\n"))
}

/// docling `_append`: one block under `## Agent log`, never rewriting what is above.
pub fn append(body: &str, block: &str) -> String {
    let mut body = body.to_string();
    if !body.contains(AGENT_LOG) {
        body = format!("{}\n\n{}\n", body.trim_end(), AGENT_LOG);
    }
    format!("{}\n\n{}\n", body.trim_end(), block.trim_end())
}

/// An imported line that belonged to the section above it (legacy inline notes and
/// close lines): joined with a single newline so it stays inside that section.
pub fn append_inline(body: &str, line: &str) -> String {
    format!("{}\n{}\n", body.trim_end(), line.trim_end())
}

/// The body a newly opened item starts with.
pub fn initial_body() -> String {
    format!("{AGENT_LOG}\n\n{CHECKPOINT}\n{EMPTY_CHECKPOINT}\n")
}

pub fn chars_of(text: &str) -> usize {
    chars(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_static_pattern_compiles() {
        let _ = HEADING.as_str();
        let _ = STAMP.as_str();
        let _ = LEGACY_AUTO.as_str();
        let _ = LEGACY_CLOSE.as_str();
        let _ = NOTE_HASH.as_str();
    }

    #[test]
    fn trim_matches_python() {
        assert_eq!(trim("  a   b \n c ", 10), "a b c");
        assert_eq!(trim("abcdefghij", 5), "abcd…");
        assert_eq!(trim("ab cdefghij", 4), "ab…");
        assert_eq!(trim("é".repeat(10).as_str(), 4), "ééé…");
    }

    #[test]
    fn sections_split_stamps_and_strip_legacy_close() {
        let body = "## Agent log\n- 2026-01-01T00:00:00+00:00 a@example.com: did it\n- 2026-01-01T00:00:01+00:00 a@example.com: closed (abc)\n\n### Checkpoint\n_2026 a@example.com_\n- Completed: x\n";
        let s = sections(body);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].heading, "## Agent log");
        assert_eq!(
            s[0].text,
            "- 2026-01-01T00:00:00+00:00 a@example.com: did it"
        );
        assert_eq!(s[1].stamp, "_2026 a@example.com_");
        assert_eq!(s[1].text, "- Completed: x");
    }

    #[test]
    fn legacy_auto_checkpoints_are_never_current() {
        let body = "## Agent log\n\n### Checkpoint\n_t1 a_\n- Completed: real\n- Current state: s\n- Next step: n\n\n### Checkpoint\n_t2 a_\n- Completed: Successful tools this turn: run_python\n- Current state: noise\n- Next step: Resume\n";
        assert!(current_checkpoint(body).starts_with("- Completed: real"));
    }

    #[test]
    fn note_escaping_neutralises_headings() {
        assert_eq!(escape_note("# fake\n  ## x"), "\\# fake\n  \\## x");
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        /// Text made of the pieces this module's patterns look for, and anything else.
        fn markdown() -> impl Strategy<Value = String> {
            let piece = prop_oneof![
                Just("\n".to_string()),
                Just("## ".to_string()),
                Just("### Checkpoint".to_string()),
                Just("### Note".to_string()),
                Just("### Auto trace".to_string()),
                Just("### Close proposed".to_string()),
                Just("- Completed: (auto) ran".to_string()),
                Just("- Completed: done".to_string()),
                Just("- Current state: ".to_string()),
                Just("_2026-11-28 a_".to_string()),
                Just("- a b: closed (x)".to_string()),
                Just("#".to_string()),
                Just(" ".to_string()),
                Just("\r".to_string()),
                Just("\u{2028}".to_string()),
                Just("\u{b}".to_string()),
                "[a-z é漢🙂]{0,6}",
                any::<String>(),
            ];
            proptest::collection::vec(piece, 0..24).prop_map(|pieces| pieces.concat())
        }

        fn headings(body: &str) -> Vec<String> {
            sections(body).into_iter().map(|s| s.heading).collect()
        }

        proptest! {
            #[test]
            fn any_body_can_be_read(body in markdown(), limit in 0usize..4000) {
                let header = Header {
                    id: "TKT-0001",
                    status: "open",
                    close_proposed_at: "x",
                    summary: &body,
                    exit_criteria: &body,
                    constraints: std::slice::from_ref(&body),
                    success_definition: &body,
                };
                let _ = (sections(&body), current_checkpoint(&body), close_proposal(&body, "x"));
                prop_assert!(recent_notes(&body).len() <= 5);
                // The model's checkpoint is never cut; everything after it fits the limit.
                let fixed = format!(
                    "TKT-0001 [open] — close proposed, awaiting the owner or an admin\ncurrent checkpoint:\n{}",
                    current_checkpoint(&body)
                );
                let pointer = "\nOlder notes exist; ask the user or see the ticket.";
                prop_assert!(chars(&digest(&header, &body, limit)) <= limit.max(chars(&fixed) + chars(pointer)));
            }

            #[test]
            fn trimmed_text_fits_its_limit_on_one_line(text in markdown(), limit in 2usize..400) {
                let cut = trim(&text, limit);
                prop_assert!(chars(&cut) <= limit);
                prop_assert!(!cut.contains('\n'));
            }

            // A note is text from a person or a tool result. Stored, it stays one Note
            // section: it cannot start a section of its own or stand in for the checkpoint.
            #[test]
            fn a_note_cannot_forge_a_section(said in markdown()) {
                let block = format!("{NOTE}\n- 2026-11-28 someone: {}", escape_note(&said));
                let body = append(&initial_body(), &block);
                prop_assert_eq!(headings(&body), vec![AGENT_LOG, CHECKPOINT, NOTE]);
                prop_assert_eq!(current_checkpoint(&body), "");
            }

            #[test]
            fn recent_notes_are_the_newest_five(count in 0usize..12) {
                let body = (0..count).fold(initial_body(), |body, i| {
                    append(&body, &format!("{NOTE}\n- 2026-11-28 someone: note {i}"))
                });
                let expected: Vec<String> = (0..count)
                    .rev()
                    .take(5)
                    .map(|i| format!("2026-11-28 someone: note {i}"))
                    .collect();
                prop_assert_eq!(recent_notes(&body), expected);
            }

            // A checkpoint's fields are written on one line each, so no field can start a
            // section, and the stored checkpoint reads back as what was rendered.
            #[test]
            fn a_checkpoint_field_cannot_forge_a_section(
                done in markdown(), state in markdown(), next in markdown(),
                questions in proptest::collection::vec(markdown(), 0..3),
                evidence in proptest::collection::vec(markdown(), 0..3),
            ) {
                if let Some(rendered) = render_handoff(&done, &state, &next, &questions, &evidence) {
                    prop_assert!(rendered.lines().count() <= 5);
                    let block = format!("{CHECKPOINT}\n_2026-11-28 someone_\n{rendered}");
                    let body = append(&initial_body(), &block);
                    prop_assert_eq!(headings(&body), vec![AGENT_LOG, CHECKPOINT, CHECKPOINT]);
                    // Completed beginning "(auto" marks an older build's automatic trace.
                    if !is_legacy_auto(&rendered) {
                        prop_assert_eq!(current_checkpoint(&body), rendered);
                    }
                }
            }
        }
    }
}
