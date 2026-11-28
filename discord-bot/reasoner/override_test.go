package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func runJSON(t *testing.T, args []string, req string) (Response, error) {
	t.Helper()
	var out bytes.Buffer
	if err := run(args, strings.NewReader(req), &out); err != nil {
		return Response{}, err
	}
	var resp Response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode %s: %v", out.String(), err)
	}
	return resp, nil
}

func TestOverrideReplacesCore(t *testing.T) {
	prog := "Decl a(X).\n# r\nb(X) :- a(X).\n"
	req := `{"facts":[{"p":"a","a":[{"s":"x"}]}],"program":` + jsonString(prog) + `}`
	resp, err := runJSON(t, nil, req)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Override || len(resp.Derived) != 1 || resp.Derived[0].P != "b" || resp.Derived[0].Rule != "r" {
		t.Errorf("got %+v", resp)
	}
	// The core's own rules are gone: kev no longer derives exploited.
	resp, err = runJSON(t, nil, `{"facts":[{"p":"a","a":[{"s":"x"}]}],"program":`+jsonString(prog+"Decl kev(C, A, D).\n")+`}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, dv := range resp.Derived {
		if dv.P == "exploited" {
			t.Errorf("core rule fired under override: %+v", dv)
		}
	}
}

func TestOverrideCheckOrigins(t *testing.T) {
	prog := "Decl a(X).\n# r\nb(X) :- a(X).\n"
	req := `{"facts":[],"program":` + jsonString(prog) + `,"rules":"# extra\nc(X) :- b(X)."}`
	resp, err := runJSON(t, []string{"check"}, req)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Override || len(resp.Rules) != 2 {
		t.Fatalf("got %+v", resp)
	}
	if r := resp.Rules[0]; r.Name != "r" || r.Origin != "override" || r.Line != 3 {
		t.Errorf("override rule %+v", r)
	}
	if r := resp.Rules[1]; r.Name != "extra" || r.Origin != "request" {
		t.Errorf("request rule %+v", r)
	}
}

func TestOverrideShadowRefused(t *testing.T) {
	prog := "Decl a(X).\n# r\nb(X) :- a(X).\n"
	req := `{"facts":[],"program":` + jsonString(prog) + `,"rules":"# r again\nb(Y) :- a(Y)."}`
	if _, err := runJSON(t, []string{"check"}, req); err == nil || !strings.Contains(err.Error(), `override shadows rule "r again"`) {
		t.Errorf("want shadow refusal, got %v", err)
	}
	// Redeclaring a predicate the override declares is still an error.
	if _, err := runJSON(t, []string{"check"}, `{"facts":[],"program":`+jsonString(prog)+`,"decls":{"a":1}}`); err == nil {
		t.Error("redeclared override predicate accepted")
	}
}

func TestRuleLines(t *testing.T) {
	resp, err := runJSON(t, []string{"rules"}, "")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(rulesText, "\n")
	found := false
	for _, r := range resp.Rules {
		if r.Origin != "core" || r.Line < 1 || r.Line > len(lines) {
			t.Fatalf("rule %+v", r)
		}
		if !strings.HasPrefix(strings.TrimSpace(lines[r.Line-1]), r.Head+"(") {
			t.Errorf("line %d is %q, not a %s clause", r.Line, lines[r.Line-1], r.Head)
		}
		if r.Head == "owned_by" && strings.HasPrefix(lines[r.Line-1], "owned_by(C, P) :- direct_parent(C, M)") {
			found = true
		}
	}
	if !found {
		t.Error("transitive owned_by rule not located")
	}
}

// TestNoProgramIsUnchanged: without "program" the composed text is exactly the embedded
// program plus the request's additions, as before the override existed.
func TestNoProgramIsUnchanged(t *testing.T) {
	req := Request{Decls: map[string]int{"nonprofit_revenue": 3}, Rules: "# x\nq(E) :- nonprofit_revenue(E, P, A)."}
	want := rulesText + "\nDecl nonprofit_revenue(X0, X1, X2).\n\n# x\nq(E) :- nonprofit_revenue(E, P, A).\n"
	if got := compose(rulesText, req); got != want {
		t.Errorf("compose changed")
	}
	var out bytes.Buffer
	if err := run(nil, strings.NewReader(`{"facts":[]}`), &out); err != nil || strings.TrimSpace(out.String()) != `{"derived":[]}` {
		t.Errorf("production response changed: %v %s", err, out.String())
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// fixture is a rule test exported by the VS Code rules workbench.
type fixture struct {
	Program     string              `json:"program"`
	Facts       [][]json.RawMessage `json:"facts"`
	Rules       string              `json:"rules,omitempty"`
	ProgramText string              `json:"program_text,omitempty"`
	Expect      [][]json.RawMessage `json:"expect"`
	Forbid      [][]json.RawMessage `json:"forbid"`
}

var isoDate = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}`)

func fixtureArgs(t *testing.T, raw json.RawMessage) []Arg {
	t.Helper()
	var vals []any
	if err := json.Unmarshal(raw, &vals); err != nil {
		t.Fatalf("args %s: %v", raw, err)
	}
	out := make([]Arg, len(vals))
	for i, v := range vals {
		switch x := v.(type) {
		case string:
			if isoDate.MatchString(x) {
				out[i] = d(x)
			} else {
				out[i] = s(x)
			}
		case float64:
			out[i] = f(x)
		default:
			t.Fatalf("unsupported argument %v", v)
		}
	}
	return out
}

func fixtureAtom(t *testing.T, row []json.RawMessage) (string, []string) {
	t.Helper()
	if len(row) < 2 {
		t.Fatalf("row %v", row)
	}
	var p string
	if err := json.Unmarshal(row[0], &p); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, a := range fixtureArgs(t, row[1]) {
		keys = append(keys, argString(a))
	}
	return p, keys
}

func TestFixtures(t *testing.T) {
	paths, _ := filepath.Glob("testdata/*.json")
	if len(paths) == 0 {
		t.Skip("no fixtures in testdata/")
	}
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var fx fixture
			if err := json.Unmarshal(b, &fx); err != nil {
				t.Fatal(err)
			}
			req := Request{Rules: fx.Rules, Program: fx.ProgramText}
			for _, row := range fx.Facts {
				p, _ := fixtureAtom(t, row)
				ft := Fact{P: p, A: fixtureArgs(t, row[1])}
				if len(row) > 2 {
					_ = json.Unmarshal(row[2], &ft.Src)
				}
				req.Facts = append(req.Facts, ft)
			}
			body, _ := json.Marshal(req)
			prog := fx.Program
			if prog == "" {
				prog = "research"
			}
			resp, err := runJSON(t, []string{prog}, string(body))
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range fx.Expect {
				p, args := fixtureAtom(t, row)
				if find(t, resp.Derived, p, args...) == nil {
					t.Errorf("expected %s%v not derived", p, args)
				}
			}
			for _, row := range fx.Forbid {
				p, args := fixtureAtom(t, row)
				if find(t, resp.Derived, p, args...) != nil {
					t.Errorf("forbidden %s%v derived", p, args)
				}
			}
		})
	}
}
