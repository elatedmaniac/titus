package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func s(v string) Arg                           { return Arg{S: &v} }
func f(v float64) Arg                          { return Arg{F: &v} }
func d(v string) Arg                           { return Arg{D: &v} }
func n(v int64) Arg                            { return Arg{N: &v} }
func fact(p string, src string, a ...Arg) Fact { return Fact{P: p, A: a, Src: src} }

func find(t *testing.T, out []Derived, p string, args ...string) *Derived {
	t.Helper()
	for i := range out {
		if out[i].P != p || len(out[i].A) != len(args) {
			continue
		}
		ok := true
		for j, want := range args {
			if argString(out[i].A[j]) != want {
				ok = false
			}
		}
		if ok {
			return &out[i]
		}
	}
	return nil
}

func TestRulesLoadAndAreNamed(t *testing.T) {
	p, err := LoadProgram(rulesText)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.rules) < 24 { // 27 rules on 2026-11-03, less a margin
		t.Fatalf("only %d rules", len(p.rules))
	}
	for _, r := range p.rules {
		if r.Name == "" || r.Head == "" || len(r.Body) == 0 {
			t.Errorf("incomplete rule %+v", r)
		}
	}
	if _, err := LoadProgram("Decl q(X).\np(X) :- q(X).\n"); err == nil || !strings.Contains(err.Error(), "name comment") {
		t.Errorf("an unnamed rule must be refused, got %v", err)
	}
}

func TestEvaluate(t *testing.T) {
	p, err := LoadProgram(rulesText)
	if err != nil {
		t.Fatal(err)
	}
	facts := []Fact{
		// ownership chain MT -> KING -> MSFT, with a cycle MSFT -> MT for the conflict rule
		fact("direct_parent", "S2", s("lei:MT"), s("lei:KING")),
		fact("direct_parent", "S3", s("lei:KING"), s("lei:MSFT")),
		fact("ultimate_parent", "S2", s("lei:MT"), s("lei:MSFT")),
		fact("ultimate_parent", "S9", s("lei:MT"), s("lei:OTHER")),
		fact("created", "S2", s("lei:MT"), d("2007-03-14")),
		fact("inactivated", "S2", s("lei:MT"), d("2001")),
		// a critical, exploited CVE; one that was in KEV before it was published
		fact("kev", "S6", s("CVE-1"), d("2023-10-18"), d("2023-11-08")),
		fact("published", "S6", s("CVE-1"), d("2023-10-10")),
		fact("cvss", "S6", s("CVE-1"), f(9.4)),
		fact("cvss", "S7", s("CVE-1"), f(5.3)),
		fact("severity", "S6", s("CVE-1"), s("CRITICAL")),
		fact("kev", "S8", s("CVE-2"), d("2022-01-01"), d("2022-02-01")),
		fact("published", "S8", s("CVE-2"), d("2022-03-01")),
		fact("flight_stops", "S10", s("LIS"), s("JFK"), s("TAP"), s("2026-11-01"), f(0)),
	}
	out, err := Evaluate(p, facts)
	if err != nil {
		t.Fatal(err)
	}
	// transitive ownership, with the rule named and its premises the chain
	ob := find(t, out, "owned_by", "s:lei:MT", "s:lei:MSFT")
	if ob == nil {
		t.Fatal("owned_by(MT, MSFT) not derived")
	}
	names := map[string]bool{}
	for _, dv := range out {
		if dv.P == "owned_by" && argString(dv.A[0]) == "s:lei:MT" && argString(dv.A[1]) == "s:lei:MSFT" {
			names[dv.Rule] = true
		}
	}
	if !names["an ultimate parent is an owner"] && !names["ownership is transitive through direct parents"] {
		t.Errorf("owned_by(MT, MSFT) named %v", names)
	}
	// the shortest derivation is kept: MT -> MSFT is the ultimate-parent fact, one premise
	if len(ob.Premises) != 1 || ob.Rule != "an ultimate parent is an owner" {
		t.Errorf("owned_by(MT, MSFT) should rest on one premise, got %s via %+v", ob.Rule, ob.Premises)
	}
	tr := find(t, out, "owned_by", "s:lei:KING", "s:lei:MSFT")
	if tr == nil || tr.Rule != "a direct parent is an owner" || len(tr.Premises) != 1 || tr.Premises[0].P != "direct_parent" {
		t.Errorf("owned_by(KING, MSFT) = %+v", tr)
	}
	// float comparison
	if find(t, out, "urgent", "s:CVE-1") == nil {
		t.Error("urgent(CVE-1) not derived")
	}
	// time comparison, with dates rendered back as they arrived
	c := find(t, out, "conflict", "s:inactivated before created", "s:lei:MT", "d:2007-03-14", "d:2001")
	if c == nil {
		t.Errorf("date conflict missing in %v", summary(out))
	}
	if find(t, out, "conflict", "s:in KEV before publication", "s:CVE-1", "d:2023-10-18", "d:2023-10-10") != nil {
		t.Error("CVE-1 was published before KEV; no conflict expected")
	}
	if find(t, out, "conflict", "s:in KEV before publication", "s:CVE-2", "d:2022-01-01", "d:2022-03-01") == nil {
		t.Error("CVE-2 KEV-before-publication conflict missing")
	}
	// two CVSS scores, ordered
	if find(t, out, "conflict", "s:two CVSS scores", "s:CVE-1", "f:5.3", "f:9.4") == nil {
		t.Error("two CVSS scores conflict missing")
	}
	// severity CRITICAL on 5.3
	if find(t, out, "conflict", "s:severity does not fit score", "s:CVE-1", "s:CRITICAL", "f:5.3") == nil {
		t.Error("severity conflict missing")
	}
	// symmetric string conflict appears once
	n := 0
	for _, dv := range out {
		if dv.P == "conflict" && argString(dv.A[0]) == "s:two ultimate parents" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("two ultimate parents conflict appears %d times", n)
	}
	// a float literal in a rule matches a float fact
	if find(t, out, "nonstop", "s:LIS", "s:JFK", "s:TAP", "s:2026-11-01") == nil {
		t.Error("nonstop not derived")
	}
	// every derived fact is explained
	for _, dv := range out {
		if dv.Rule == "" || len(dv.Premises) == 0 {
			t.Errorf("unexplained %+v", dv)
		}
	}
}

// A request may declare ground predicates the program does not (a data-source spec's
// facts) and append named rules over them; `check` loads without evaluating; a rule with
// no name, or a declaration the core already makes, is refused.
func TestRequestDeclsAndRules(t *testing.T) {
	req := `{"facts":[{"p":"nonprofit_revenue","a":[{"s":"ein:1"},{"d":"2023"},{"f":5.0}]},
	                  {"p":"nonprofit_revenue","a":[{"s":"ein:1"},{"d":"2023"},{"f":7.0}]}],
	         "decls":{"nonprofit_revenue":3},
	         "rules":"# two revenues for one period\nrevenue_conflict(E, P, A, B) :- nonprofit_revenue(E, P, A), nonprofit_revenue(E, P, B), :float:lt(A, B)."}`
	var out bytes.Buffer
	if err := run([]string{"check"}, strings.NewReader(req), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"name":"two revenues for one period"`) || !strings.Contains(out.String(), `"nonprofit_revenue":3`) {
		t.Errorf("check: %s", out.String())
	}
	out.Reset()
	if err := run(nil, strings.NewReader(req), &out); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Derived) != 1 || resp.Derived[0].P != "revenue_conflict" || resp.Derived[0].Rule != "two revenues for one period" || len(resp.Derived[0].Premises) != 2 {
		t.Errorf("got %s", out.String())
	}
	for _, bad := range []string{
		`{"facts":[],"rules":"revenue_conflict(E) :- nonprofit_revenue(E, P, A).","decls":{"nonprofit_revenue":3}}`, // unnamed
		`{"facts":[],"decls":{"kev":3}}`,                                       // core predicate
		`{"facts":[],"rules":"# loops\nexploited(C) :- !exploited(C)."}`,       // unbound, and not stratifiable
		`{"facts":[],"rules":"# loops\nloops(C) :- kev(C, A, D), !loops(C)."}`, // bound; not stratifiable (evaluation refuses)
	} {
		if err := run([]string{"check"}, strings.NewReader(bad), &out); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestRunJSON(t *testing.T) {
	in := strings.NewReader(`{"facts":[{"p":"kev","a":[{"s":"CVE-1"},{"d":"2023-10-18"},{"d":"2023-11-08"}],"src":"S6"}]}`)
	var out bytes.Buffer
	if err := run(nil, in, &out); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Derived) != 1 || resp.Derived[0].P != "exploited" || len(resp.Derived[0].Premises) != 1 || *resp.Derived[0].Premises[0].A[1].D != "2023-10-18" {
		t.Errorf("got %s", out.String())
	}
	out.Reset()
	if err := run([]string{"rules"}, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"head":"owned_by"`) {
		t.Errorf("rules: %s", out.String())
	}
	out.Reset()
	if err := run(nil, strings.NewReader(`{"facts":[]}`), &out); err != nil || strings.TrimSpace(out.String()) != `{"derived":[]}` {
		t.Errorf("empty: %v %s", err, out.String())
	}
}

func TestOperationalProgram(t *testing.T) {
	p, err := LoadProgram(mustRead("operational.mg"))
	if err != nil {
		t.Fatal(err)
	}
	n := func(v int64) Arg { return Arg{N: &v} }
	facts := []Fact{
		fact("admission", "cp", s("TKT-1"), s("req"), s("run"), n(3), s("granted")),
		fact("claim", "answer", n(0), s("TKT-1"), s("req"), s("run"), n(3), s("granted")),
		fact("claim", "answer", n(1), s("TKT-1"), s("req"), s("run"), n(3), s("refused")),
		fact("claim", "answer", n(2), s("TKT-1"), s("req"), s("run"), n(4), s("refused")),
		fact("tclaim", "answer", n(3), s("fred_series"), s("refused")),
		fact("tool_outcome", "ledger", s("fred_series"), s("granted")),
		fact("tool_only", "ledger", s("fred_series"), s("granted")),
	}
	out, err := Evaluate(p, facts)
	if err != nil {
		t.Fatal(err)
	}
	if find(t, out, "supported", "n:0") == nil || find(t, out, "contradicted", "n:1") == nil {
		t.Errorf("admission verdicts wrong: %v", summary(out))
	}
	if find(t, out, "supported", "n:2") != nil || find(t, out, "contradicted", "n:2") != nil {
		t.Errorf("a claim about another revision is neither supported nor contradicted: %v", summary(out))
	}
	c := find(t, out, "contradicted", "n:3")
	if c == nil || c.Rule != "the ledger has that tool only with the opposite class" {
		t.Errorf("tool claim: %+v", c)
	}
	var buf bytes.Buffer
	if err := run([]string{"operational", "rules"}, strings.NewReader(""), &buf); err != nil || !strings.Contains(buf.String(), `"head":"supported"`) {
		t.Errorf("operational rules: %v %s", err, buf.String())
	}
	if err := run([]string{"nonsense"}, strings.NewReader(""), &buf); err == nil {
		t.Error("an unknown program must be refused")
	}
}

func summary(out []Derived) []string {
	var r []string
	for _, dv := range out {
		r = append(r, key(dv))
	}
	return r
}

func TestLoopProgram(t *testing.T) {
	p, err := LoadProgram(mustRead("loop.mg"))
	if err != nil {
		t.Fatal(err)
	}
	base := func(over ...Fact) []Fact {
		facts := []Fact{
			fact("run", "w", n(2)), fact("max_runs", "w", n(24)), fact("reviewed", "w", n(1)),
			fact("failed", "w", n(2)), fact("failed_before", "w", n(3)),
			fact("unchanged_streak", "w", n(0)), fact("max_idle", "w", n(2)),
			fact("remaining_seconds", "w", n(3000)), fact("min_seconds", "w", n(60)),
			fact("open_milestones", "w", n(1)), fact("blocked_milestones", "w", n(0)),
		}
		seen := map[string]bool{}
		for _, f := range over {
			seen[f.P] = true
		}
		kept := over
		for _, f := range facts {
			if !seen[f.P] {
				kept = append(kept, f)
			}
		}
		return kept
	}
	stops := func(facts []Fact) []string {
		out, err := Evaluate(p, facts)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, d := range out {
			if d.P == "stop" {
				got = append(got, argString(d.A[0]))
			}
		}
		if find(t, out, "go_on", "n:2") != nil {
			got = append(got, "go_on")
		}
		return got
	}
	if got := stops(base()); len(got) != 1 || got[0] != "go_on" {
		t.Errorf("healthy loop: got %v, want go_on only", got)
	}
	if got := stops(base(fact("remaining_seconds", "w", n(30)))); len(got) != 1 || got[0] != "s:budget" {
		t.Errorf("budget: got %v", got)
	}
	if got := stops(base(fact("failed_before", "w", n(2)), fact("unchanged_streak", "w", n(1)))); len(got) != 1 || got[0] != "s:no_progress" {
		t.Errorf("no progress on claims: got %v", got)
	}
	if got := stops(base(fact("open_milestones", "w", n(0)), fact("failed", "w", n(0)))); len(got) != 1 || got[0] != "s:grounded" {
		t.Errorf("grounded: got %v", got)
	}
	if got := stops(base(fact("open_milestones", "w", n(0)), fact("reviewed", "w", n(0)), fact("failed", "w", n(0)))); len(got) != 1 || got[0] != "s:settled" {
		t.Errorf("settled without a check: got %v", got)
	}
	if got := stops(base(fact("run", "w", n(24)))); len(got) != 1 || got[0] != "s:run_cap" {
		t.Errorf("run cap: got %v", got)
	}
}

func TestVerdictsProgram(t *testing.T) {
	p, err := LoadProgram(mustRead("verdicts.mg"))
	if err != nil {
		t.Fatal(err)
	}
	d := func(v string) Arg { return Arg{D: &v} }
	facts := []Fact{
		fact("claim", "check", s("c0")), fact("claim_of", "check", s("c0"), s("cvss")),
		fact("meets", "check", s("c0"), s("h0")), fact("rival", "check", s("c0"), s("r0")),
		fact("claim", "check", s("c1")), fact("claim_of", "check", s("c1"), s("cvss")),
		fact("rival", "check", s("c1"), s("r0")),
		fact("claim", "check", s("c2")), fact("claim_of", "check", s("c2"), s("kev")),
		fact("names", "check", s("c2"), s("CVE-2")),
		fact("claim", "check", s("c3")), fact("claim_of", "check", s("c3"), s("not_in_kev")),
		fact("names", "check", s("c3"), s("CVE-1")),
		fact("claim", "check", s("c4")), fact("claim_of", "check", s("c4"), s("cvss")),
		fact("kev", "kev_lookup", s("CVE-1"), d("2023-10-18"), d("2023-11-08")),
		fact("not_in_kev", "kev_lookup", s("CVE-2")),
	}
	out, err := Evaluate(p, facts)
	if err != nil {
		t.Fatal(err)
	}
	verdict := func(c string) string {
		for _, v := range []string{"proved", "contradicted", "unsupported"} {
			if find(t, out, v, "s:"+c) != nil {
				return v
			}
		}
		return "none"
	}
	want := map[string]string{
		"c0": "proved", "c1": "contradicted", "c2": "contradicted", "c3": "contradicted",
		"c4": "unsupported",
	}
	for c, v := range want {
		if got := verdict(c); got != v {
			t.Errorf("%s: got %s, want %s (%v)", c, got, v, summary(out))
		}
	}
	// A meeting fact outranks a rival: c0 is proved and only proved.
	if find(t, out, "contradicted", "s:c0") != nil {
		t.Errorf("c0 is both proved and contradicted")
	}
	// The KEV contradiction rests on the tool's own record.
	c3 := find(t, out, "contradicted", "s:c3")
	if c3 == nil || len(c3.Premises) != 3 || c3.Premises[2].P != "kev" {
		t.Errorf("c3 premises: %+v", c3)
	}
	// Absence leaves: what was not found is part of the proof.
	u := find(t, out, "unsupported", "s:c4")
	// The derived-total verdicts (consistent_with_bound, not_comparable) are absent too.
	if u == nil || len(u.Absent) != 4 || u.Absent[0].P != "proved" || u.Absent[1].P != "contradicted" ||
		u.Absent[2].P != "consistent_with_bound" || u.Absent[3].P != "not_comparable" {
		t.Errorf("unsupported c4 absence leaves: %+v", u)
	}
	if c1 := find(t, out, "contradicted", "s:c1"); c1 == nil || len(c1.Absent) != 1 || c1.Absent[0].P != "proved" {
		t.Errorf("contradicted c1 absence leaf: %+v", c1)
	}
}

func TestVerdictsStale(t *testing.T) {
	p, err := LoadProgram(mustRead("verdicts.mg"))
	if err != nil {
		t.Fatal(err)
	}
	d := func(v string) Arg { return Arg{D: &v} }
	n := func(v int64) Arg { return Arg{N: &v} }
	claim := func(c, hit, src string, now bool) []Fact {
		fs := []Fact{
			fact("claim", "check", s(c)), fact("claim_of", "check", s(c), s("cvss")),
			fact("meets", "check", s(c), s(hit)), fact("source_of", "check", s(hit), s(src)),
		}
		if now {
			fs = append(fs, fact("about_now", "check", s(c)))
		}
		return fs
	}
	var facts []Fact
	facts = append(facts, claim("c0", "c0.h0", "S1", true)...)  // aged source, about now: stale
	facts = append(facts, claim("c1", "c1.h0", "S1", false)...) // aged, but dated: proved
	facts = append(facts, claim("c2", "c2.h0", "S2", true)...)  // no window: never stale
	facts = append(facts, claim("c3", "c3.h0", "S3", true)...)  // fresh source: proved
	facts = append(facts,
		fact("observed", "check", s("S1"), d("2026-10-20T06:00:00Z")), fact("window", "check", s("S1"), n(24)),
		fact("observed", "check", s("S2"), d("2026-10-20T06:00:00Z")),
		fact("observed", "check", s("S3"), d("2026-10-27T06:00:00Z")), fact("window", "check", s("S3"), n(24)),
		fact("eval_time", "check", d("2026-10-27T12:00:00Z")),
	)
	out, err := Evaluate(p, facts)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"c0", "c1", "c2", "c3"} {
		if find(t, out, "proved", "s:"+c) == nil {
			t.Errorf("%s should be proved: %v", c, summary(out))
		}
	}
	st := find(t, out, "stale", "s:c0")
	if st == nil {
		t.Fatalf("c0 not stale: %v", summary(out))
	}
	// The proof: about_now, proved (which rests on the hit), and the absence of a fresh hit.
	if len(st.Premises) != 2 || st.Premises[0].P != "about_now" || st.Premises[1].P != "proved" {
		t.Errorf("stale premises: %+v", st.Premises)
	}
	if len(st.Absent) != 1 || st.Absent[0].P != "freshly_met" {
		t.Errorf("stale absence leaf: %+v", st.Absent)
	}
	for _, c := range []string{"c1", "c2", "c3"} {
		if find(t, out, "stale", "s:"+c) != nil {
			t.Errorf("%s should not be stale: %v", c, summary(out))
		}
	}
	if find(t, out, "aged", "s:S1") == nil || find(t, out, "aged", "s:S3") != nil {
		t.Errorf("aged sources wrong: %v", summary(out))
	}
}

func TestVerdictsAbsenceAndRecords(t *testing.T) {
	p, err := LoadProgram(mustRead("verdicts.mg"))
	if err != nil {
		t.Fatal(err)
	}
	d := func(v string) Arg { return Arg{D: &v} }
	n := func(v int64) Arg { return Arg{N: &v} }
	absent := func(c string) []Fact {
		return []Fact{fact("claim", "check", s(c)), fact("claim_of", "check", s(c), s("absent")), fact("about_source", "check", s(c), s("offshore_leaks"))}
	}
	unrec := func(c string) []Fact {
		return []Fact{fact("claim", "check", s(c)), fact("claim_of", "check", s(c), s("unrecorded")), fact("attr_of", "check", s(c), s("rating"))}
	}
	var facts []Fact
	// a0: the source holds a record: contradicted, whatever else was searched
	facts = append(facts, absent("a0")...)
	facts = append(facts, fact("held", "check", s("a0"), s("a0.held0")), fact("no_match_for", "check", s("a0"), s("a0.q0")))
	// a1: a search for the subject found nothing: proved
	facts = append(facts, absent("a1")...)
	facts = append(facts, fact("no_match_for", "check", s("a1"), s("a1.q0")), fact("source_of", "check", s("a1.q0"), s("S1")))
	// a2: the search used a name the question never did: unsupported
	facts = append(facts, absent("a2")...)
	facts = append(facts, fact("no_match_for", "check", s("a2"), s("a2.q0")), fact("off_question", "check", s("a2"), s("a2.q0")))
	// a3: KEV's not-listed answer: proved
	facts = append(facts, absent("a3")...)
	facts = append(facts, fact("not_listed_for", "check", s("a3"), s("a3.nl0")))
	// a4: nothing searched: unsupported
	facts = append(facts, absent("a4")...)
	// u0: a Google Maps listing with no rating on file: proved
	facts = append(facts, unrec("u0")...)
	facts = append(facts, fact("record_of", "check", s("u0"), s("u0.rec0"), s("google_maps")))
	// u1: the record gives a rating: contradicted
	facts = append(facts, unrec("u1")...)
	facts = append(facts, fact("record_of", "check", s("u1"), s("u1.rec0"), s("google_maps")), fact("record_gives", "check", s("u1"), s("u1.rec0"), s("u1.g0")))
	// u2: an NVD record lacking cvss proves nothing (a failed enrichment looks the same)
	facts = append(facts, fact("claim", "check", s("u2")), fact("claim_of", "check", s("u2"), s("unrecorded")), fact("attr_of", "check", s("u2"), s("cvss")))
	facts = append(facts, fact("record_of", "check", s("u2"), s("u2.rec0"), s("nvd")))
	// u3: a source that never records the attribute proves nothing
	facts = append(facts, unrec("u3")...)
	facts = append(facts, fact("record_of", "check", s("u3"), s("u3.rec0"), s("gleif")))
	// an assessment of each kind
	facts = append(facts,
		fact("claim", "check", s("x0")), fact("claim_of", "check", s("x0"), s("cvss")), fact("rival", "check", s("x0"), s("x0.r0")), fact("assesses", "check", s("x0")),
		fact("claim", "check", s("x1")), fact("claim_of", "check", s("x1"), s("cvss")), fact("meets", "check", s("x1"), s("x1.h0")), fact("assesses", "check", s("x1")),
		fact("claim", "check", s("x2")), fact("claim_of", "check", s("x2"), s("cvss")), fact("assesses", "check", s("x2")),
	)
	facts = append(facts,
		fact("records_attr", "check", s("google_maps"), s("rating")), fact("records_attr", "check", s("nvd"), s("cvss")),
		fact("needs_explicit_negative", "check", s("nvd")),
		// a1's search is three days old against a one-day window, and the claim is about now
		fact("about_now", "check", s("a1")),
		fact("observed", "check", s("S1"), d("2026-10-24T06:00:00Z")), fact("window", "check", s("S1"), n(24)),
		fact("eval_time", "check", d("2026-10-27T12:00:00Z")),
	)
	out, err := Evaluate(p, facts)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"a0": "contradicted", "a1": "proved", "a2": "unsupported", "a3": "proved", "a4": "unsupported",
		"u0": "proved", "u1": "contradicted", "u2": "unsupported", "u3": "unsupported",
	}
	for c, v := range want {
		got := "none"
		for _, x := range []string{"proved", "contradicted", "unsupported"} {
			if find(t, out, x, "s:"+c) != nil {
				got = x
			}
		}
		if got != v {
			t.Errorf("%s: got %s, want %s", c, got, v)
		}
	}
	if find(t, out, "stale", "s:a1") == nil {
		t.Errorf("an absence proved by an aged search should be stale: %v", summary(out))
	}
	for c, v := range map[string]string{"x0": "proved", "x1": "contradicted", "x2": "unsupported"} {
		if find(t, out, "assessment", "s:"+c, "s:"+v) == nil {
			t.Errorf("assessment of %s should be %s: %v", c, v, summary(out))
		}
	}
}

func TestPoliticsRules(t *testing.T) {
	p, err := LoadProgram(rulesText)
	if err != nil {
		t.Fatal(err)
	}
	facts := []Fact{
		// the crosswalk from member_lookup, a receipt and a disbursement from fec_contributions,
		// a House roll call from congress_votes, a bill named in an LD-2 filing
		fact("campaign_committee", "S1", s("bioguide:C001098"), s("fec:C00492785")),
		fact("fec_candidate", "S1", s("bioguide:C001098"), s("fec:S2TX00312")),
		fact("fec_candidate", "S9", s("bioguide:C001098"), s("fec:S2TX99999")),
		fact("fec_contribution", "S2", s("RICHARDS, CARLEEN"), s("fec:C00492785"), f(200), d("2024-10-16")),
		fact("fec_contribution", "S2", s("fec:C00492785"), s("fec:C00900001"), f(5000), d("2026-03-02")),
		fact("vote", "S3", s("bioguide:C001098"), s("bill:hr1-119"), s("yea")),
		fact("vote", "S4", s("bioguide:C001098"), s("bill:hr1-119"), s("nay")),
		fact("vote", "S3", s("bioguide:A000055"), s("bill:hr1-119"), s("yea")),
		fact("lobbied_on", "S5", s("KALSHI, INC"), s("bill:hr1-119")),
		// congress_graph: a committee seat and the bill's referral
		fact("committee_member", "S7", s("bioguide:C001098"), s("committee:SSJU"), f(119)),
		fact("committee_member", "S7", s("bioguide:B000001"), s("committee:SSJU"), f(119)),
		fact("referred_to", "S8", s("bill:hr1-119"), s("committee:SSJU"), f(119)),
		// a seat in an earlier Congress, and a vote on the 119th Congress bill
		fact("committee_member", "S7", s("bioguide:D000002"), s("committee:SSJU"), f(105)),
		fact("vote", "S4", s("bioguide:D000002"), s("bill:hr1-119"), s("yea")),
	}
	out, err := Evaluate(p, facts)
	if err != nil {
		t.Fatal(err)
	}
	// the receipt reaches the member through the committee
	mr := find(t, out, "member_receipt", "s:bioguide:C001098", "s:RICHARDS, CARLEEN", "f:200", "d:2024-10-16")
	if mr == nil || len(mr.Premises) != 2 {
		t.Fatalf("member_receipt = %+v", mr)
	}
	if find(t, out, "funded_by", "s:bioguide:C001098", "s:RICHARDS, CARLEEN") == nil {
		t.Error("funded_by not derived")
	}
	// the committee's own giving is not a receipt of the member
	if find(t, out, "funded_by", "s:bioguide:C001098", "s:fec:C00492785") != nil {
		t.Error("a disbursement by the committee read as funding the member")
	}
	// money beside the vote, lobbying beside the vote: both positions, since both are on file
	if find(t, out, "funded_vote", "s:RICHARDS, CARLEEN", "s:bioguide:C001098", "s:bill:hr1-119", "s:yea") == nil {
		t.Error("funded_vote not derived")
	}
	if find(t, out, "lobbied_vote", "s:KALSHI, INC", "s:bioguide:C001098", "s:bill:hr1-119", "s:nay") == nil {
		t.Error("lobbied_vote not derived")
	}
	// a client never joins a member who did not vote on its bill
	if find(t, out, "lobbied_vote", "s:KALSHI, INC", "s:bioguide:A000055", "s:bill:hr1-119", "s:nay") != nil {
		t.Error("lobbied_vote invented a position")
	}
	// a committee member's vote on a bill referred to the committee; never for a member
	// with no vote on file
	if find(t, out, "committee_vote", "s:bioguide:C001098", "s:committee:SSJU", "s:bill:hr1-119", "s:yea") == nil {
		t.Error("committee_vote not derived")
	}
	if find(t, out, "committee_vote", "s:bioguide:B000001", "s:committee:SSJU", "s:bill:hr1-119", "s:yea") != nil {
		t.Error("committee_vote invented a position")
	}
	if find(t, out, "committee_vote", "s:bioguide:D000002", "s:committee:SSJU", "s:bill:hr1-119", "s:yea") != nil {
		t.Error("committee_vote joined a seat from another Congress")
	}
	// two tallies for one roll call: once, ordered
	out2, err := Evaluate(p, append(facts,
		fact("vote_tally", "S6", s("bill:hr1-119"), s("House 190"), s("yea"), s("all"), f(218)),
		fact("vote_tally", "S7", s("bill:hr1-119"), s("House 190"), s("yea"), s("all"), f(219)),
		fact("vote_tally", "S6", s("bill:hr1-119"), s("Senate 374"), s("yea"), s("all"), f(51)),
	))
	if err != nil {
		t.Fatal(err)
	}
	if find(t, out2, "conflict", "s:two tallies for one roll call", "s:bill:hr1-119", "f:218", "f:219") == nil {
		t.Error("tally conflict missing")
	}
	// two positions, two candidate ids: each conflict once
	for _, kind := range []string{"two positions on one bill", "two FEC candidate ids"} {
		n := 0
		for _, dv := range out {
			if dv.P == "conflict" && argString(dv.A[0]) == "s:"+kind {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s appears %d times in %v", kind, n, summary(out))
		}
	}
	if find(t, out, "conflict", "s:two positions on one bill", "s:bioguide:A000055", "s:yea", "s:yea") != nil {
		t.Error("one position is no conflict")
	}
	for _, dv := range out {
		if dv.Rule == "" || len(dv.Premises) == 0 {
			t.Errorf("unexplained %+v", dv)
		}
	}
}

func TestLoopEvidenceRules(t *testing.T) {
	p, err := LoadProgram(mustRead("loop.mg"))
	if err != nil {
		t.Fatal(err)
	}
	healthy := func(over map[string]int64) []Fact {
		vals := map[string]int64{
			"run": 2, "max_runs": 24, "reviewed": 1, "failed": 0, "failed_before": 0,
			"unchanged_streak": 0, "max_idle": 2, "remaining_seconds": 3000, "min_seconds": 60,
			"open_milestones": 1, "blocked_milestones": 0,
			"facts_recorded": 5, "facts_before": 3, "lookups": 10, "repeat_share": 10,
		}
		for k, v := range over {
			vals[k] = v
		}
		facts := []Fact{}
		for k, v := range vals {
			facts = append(facts, fact(k, "w", n(v)))
		}
		return facts
	}
	stops := func(facts []Fact) map[string]bool {
		out, err := Evaluate(p, facts)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, dv := range out {
			if dv.P == "stop" {
				got[argString(dv.A[0])] = true
			}
			if dv.P == "go_on" {
				got["go_on"] = true
			}
		}
		return got
	}
	if got := stops(healthy(nil)); !got["go_on"] || len(got) != 1 {
		t.Errorf("healthy run should go on, got %v", got)
	}
	// Two runs without a fact, tools called: no evidence. One such run alone is not.
	if got := stops(healthy(map[string]int64{"facts_recorded": 0, "facts_before": 0})); !got["s:no_evidence"] {
		t.Errorf("no_evidence missing: %v", got)
	}
	if got := stops(healthy(map[string]int64{"facts_recorded": 0, "facts_before": 2})); got["s:no_evidence"] {
		t.Errorf("one fact-less run is not no_evidence: %v", got)
	}
	if got := stops(healthy(map[string]int64{"facts_recorded": 0, "facts_before": 0, "lookups": 0})); got["s:no_evidence"] {
		t.Errorf("a run that called nothing is not judged on evidence: %v", got)
	}
	// Half the lookups repeated, four or more of them, and no milestone moved: repetition.
	if got := stops(healthy(map[string]int64{"repeat_share": 50, "lookups": 4, "unchanged_streak": 1})); !got["s:repetition"] {
		t.Errorf("repetition missing: %v", got)
	}
	// Run 3 on TKT-0020 (2026-10-31): 55% repeats, 1832 facts, two milestones done. Not repetition.
	if got := stops(healthy(map[string]int64{"repeat_share": 55, "lookups": 18, "unchanged_streak": 0})); got["s:repetition"] {
		t.Errorf("repetition that moves milestones is work: %v", got)
	}
	if got := stops(healthy(map[string]int64{"repeat_share": 66, "lookups": 3, "unchanged_streak": 1})); got["s:repetition"] {
		t.Errorf("three lookups are too few to call repetition: %v", got)
	}
	if got := stops(healthy(map[string]int64{"repeat_share": 49, "lookups": 40})); got["s:repetition"] {
		t.Errorf("under half is not repetition: %v", got)
	}
}

func TestRunbooksProgram(t *testing.T) {
	p, err := LoadProgram(mustRead("runbooks.mg"))
	if err != nil {
		t.Fatal(err)
	}
	facts := []Fact{
		fact("step", "TKT-0020", s("congress_votes"), s("bill,congress")),
		fact("step", "TKT-0020", s("fec_contributions"), s("committee,cycle")),
		fact("step", "TKT-0020", s("member_lookup"), s("name")),
		fact("step", "TKT-0020", s("graph_write"), s("cypher")),
		fact("dead_end", "TKT-0020", s("ticket_recall"), s("query")),
		fact("dead_end", "TKT-0020", s("web_fetch"), s("url")),
		fact("held", "tier", s("congress_votes")),
		fact("held", "tier", s("fec_contributions")),
		fact("held", "tier", s("member_lookup")),
		fact("held", "tier", s("ticket_recall")),
		fact("made", "ledger", s("member_lookup"), s("name")),
		fact("empty_here", "ledger", s("fec_contributions"), s("committee,cycle")),
	}
	out, err := Evaluate(p, facts)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, dv := range out {
		if dv.P == "advise" || dv.P == "avoid" || dv.P == "taken" {
			got[dv.P+"|"+argString(dv.A[0])[2:]] = true
			if dv.Rule == "" || len(dv.Premises) == 0 {
				t.Errorf("unexplained %+v", dv)
			}
		}
	}
	want := map[string]bool{
		"advise|congress_votes": true, // recorded facts elsewhere, held, not made here
		"avoid|ticket_recall":   true, // led nowhere there, and this tier holds it
		"taken|member_lookup":   true, // already made this run
	}
	for k := range want {
		if !got[k] {
			t.Errorf("%s not derived; got %v", k, got)
		}
	}
	for _, k := range []string{
		"advise|fec_contributions", // empty on this ticket already
		"advise|member_lookup",     // made this run
		"advise|graph_write",       // not held by this tier
		"avoid|web_fetch",          // not held: nothing to avoid
	} {
		if got[k] {
			t.Errorf("unexpected %s", k)
		}
	}
}

func TestNextProgram(t *testing.T) {
	p, err := LoadProgram(mustRead("next.mg"))
	if err != nil {
		t.Fatal(err)
	}
	facts := []Fact{
		fact("campaign_committee", "S1", s("bioguide:C001098"), s("fec:C00492785")),
		fact("campaign_committee", "S1", s("bioguide:W000832"), s("fec:C00900001")),
		fact("fec_contribution", "S2", s("RICHARDS, CARLEEN"), s("fec:C00492785"), f(200), d("2024-10-16")),
		fact("lobbied_on", "S3", s("KALSHI, INC"), s("bill:hr1-119")),
		fact("lobbied_on", "S3", s("KALSHI, INC"), s("bill:s1-119")),
		fact("vote", "S4", s("bioguide:A000055"), s("bill:hr1-119"), s("yea")),
		fact("fec_candidate", "S5", s("bioguide:T000468"), s("fec:H0NV01000")),
		fact("looked_up", "L", s("member_lookup"), s("name"), s("bioguide:T000468")),
	}
	out, err := Evaluate(p, facts)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"fec_contributions|committee|fec:C00900001": true, // Wahab's committee has no receipts
		"congress_votes|bill|bill:s1-119":           true, // lobbied, no vote on file
		"member_lookup|name|bioguide:A000055":       true, // voted, no committee
	}
	got := map[string]bool{}
	for _, dv := range out {
		if dv.P == "lookup" {
			got[argString(dv.A[0])[2:]+"|"+argString(dv.A[1])[2:]+"|"+argString(dv.A[2])[2:]] = true
			if dv.Rule == "" || len(dv.Premises) == 0 {
				t.Errorf("unexplained %+v", dv)
			}
		}
	}
	for k := range want {
		if !got[k] {
			t.Errorf("lookup %s not derived; got %v", k, got)
		}
	}
	for k := range got {
		if !want[k] {
			t.Errorf("unexpected lookup %s", k)
		}
	}
}
