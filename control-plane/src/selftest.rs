//! The boot self-test report every listener publishes under `selftest` in `/healthz`, and
//! the rule for whether a report lets the listener serve.
use serde_json::{Value, json};

/// The report for a self-test that was switched off.
pub fn off(mode: &str) -> Value {
    json!({"status":"off","mode":mode,"passed":0,"failed":0,"suites":{}})
}

/// The report for checks that ran: each is a name and the problem found, `None` for none.
pub fn report<'a>(
    mode: &str,
    started: std::time::Instant,
    checks: impl IntoIterator<Item = (&'a str, Option<String>)>,
) -> Value {
    let mut suites = serde_json::Map::new();
    let (mut passed, mut failed) = (0u64, 0u64);
    for (name, problem) in checks {
        let ok = problem.is_none();
        if ok {
            passed += 1;
        } else {
            failed += 1;
        }
        let mut entry = json!({"ok":ok,"passed":u8::from(ok),"failed":u8::from(!ok),"seconds":0.0});
        if let Some(problem) = problem {
            entry["problem"] = problem.into();
        }
        suites.insert(name.to_owned(), entry);
    }
    json!({
        "status": if failed == 0 {"ok"} else {"fail"},
        "mode": mode,
        "passed": passed,
        "failed": failed,
        "seconds": (started.elapsed().as_secs_f64() * 10.0).round() / 10.0,
        "suites": suites,
    })
}

/// Whether a listener with this report serves: it passed, was switched off, or only warns.
pub fn healthy(status: &Value) -> bool {
    status["status"] == "ok" || status["status"] == "off" || status["mode"] == "warn"
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_report_counts_checks_and_names_each_problem() {
        let started = std::time::Instant::now();
        let ok = report("require", started, [("a", None), ("b", None)]);
        assert_eq!(
            (&ok["status"], &ok["passed"], &ok["failed"]),
            (&json!("ok"), &json!(2), &json!(0))
        );
        assert_eq!(
            ok["suites"]["a"],
            json!({"ok":true,"passed":1,"failed":0,"seconds":0.0})
        );
        assert!(healthy(&ok));

        let bad = report(
            "require",
            started,
            [("a", None), ("b", Some("no b".into()))],
        );
        assert_eq!(
            (&bad["status"], &bad["passed"], &bad["failed"]),
            (&json!("fail"), &json!(1), &json!(1))
        );
        assert_eq!(bad["suites"]["b"]["problem"], "no b");
        assert!(!healthy(&bad));
        assert!(healthy(&report(
            "warn",
            started,
            [("b", Some("no b".into()))]
        )));
        assert!(healthy(&off("off")));
        assert_eq!(off("off")["passed"], 0);
    }
}
