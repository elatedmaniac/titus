package main

// Canary for phase 3's design choice (docs/mangle-reasoner.md, "Time: plain columns").
// Mangle v0.7.0's provenance skips temporal premises (`<-[…]`, `@[…]`): the proof of a
// rule that uses one keeps no premise, so the observation it rests on cannot be cited.
// Freshness is therefore written with plain time columns, whose proofs keep every
// ground premise. When this test fails after an upgrade, temporal proofs have improved:
// revisit the choice.

import (
	"testing"
	"time"

	"codeberg.org/TauCeti/mangle-go/ast"
	"codeberg.org/TauCeti/mangle-go/engine"
	"codeberg.org/TauCeti/mangle-go/factstore"
	"codeberg.org/TauCeti/mangle-go/provenance"
)

func canaryProof(t *testing.T, program string, plain []ast.Atom, temporal map[*ast.Atom]ast.Interval, goal ast.Atom) *provenance.ProofNode {
	t.Helper()
	p, err := LoadProgram(program)
	if err != nil {
		t.Fatal(err)
	}
	store := factstore.NewSimpleInMemoryStore()
	for _, a := range plain {
		store.Add(a)
	}
	ts := factstore.NewTemporalStore()
	for a, iv := range temporal {
		if _, err := ts.Add(*a, iv); err != nil {
			t.Fatal(err)
		}
	}
	rec := provenance.NewMemoryRecorder()
	now := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	if _, err := engine.EvalProgramWithStats(p.info, store, engine.WithDerivationRecorder(rec),
		engine.WithTemporalStore(ts), engine.WithEvaluationTime(now)); err != nil {
		t.Fatal(err)
	}
	proofs, err := provenance.BuildFromRecording(rec, store, goal, provenance.Options{MaxProofs: 4, MaxDepth: 16})
	if err != nil || len(proofs) == 0 {
		t.Fatalf("no proof of %s: %v", goal.String(), err)
	}
	return proofs[0]
}

func at(h int, d int) ast.Constant {
	return ast.Time(time.Date(2026, 10, d, h, 0, 0, 0, time.UTC).UnixNano())
}

func TestTemporalProvenanceCanary(t *testing.T) {
	cve := ast.String("CVE-1")
	// Plain columns: the observation, the evaluation time and the window are all premises.
	plain := canaryProof(t, `
Decl kev_seen(C, At).
Decl eval_time(Now).
Decl window(Pred, Hours).
# observed within the predicate's freshness window of the evaluation time
fresh(C) :- kev_seen(C, At), eval_time(Now), window("kev", H), Age = fn:time:sub(Now, At), W = fn:duration:from_hours(H), :duration:le(Age, W).
`, []ast.Atom{
		ast.NewAtom("kev_seen", cve, at(6, 27)),
		ast.NewAtom("eval_time", at(12, 27)),
		ast.NewAtom("window", ast.String("kev"), ast.Number(24)),
	}, nil, ast.NewAtom("fresh", cve))
	if len(plain.Premises) != 3 || plain.Premises[0].Fact.Predicate.Symbol != "kev_seen" {
		t.Errorf("plain-column freshness lost its premises: %+v", plain.Premises)
	}

	// Diamond-minus: the same conclusion, but the observation is not in the proof.
	seen := ast.NewAtom("kev_seen", cve)
	temporal := canaryProof(t, `
Decl kev_seen(C) temporal.
# observed within the last day
fresh(C) :- <-[0d, 1d] kev_seen(C).
`, nil, map[*ast.Atom]ast.Interval{&seen: ast.NewPointInterval(time.Date(2026, 10, 27, 6, 0, 0, 0, time.UTC))},
		ast.NewAtom("fresh", cve))
	if !temporal.Partial || len(temporal.Premises) != 0 {
		t.Errorf("temporal proofs now carry premises (partial=%v, %d premises): "+
			"revisit plain columns for freshness", temporal.Partial, len(temporal.Premises))
	}
}
