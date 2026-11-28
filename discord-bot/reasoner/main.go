// reasoner: the Mangle Datalog engine behind the Discord bot's claims checker.
//
// One request per process, JSON on stdin, JSON on stdout. The bot's tools record
// ground facts; this program saturates them under the rules in rules.mg and returns
// every derived fact with the rule that produced it and the premises it rests on,
// so the Python side can unfold any conclusion to the tool calls behind it.
//
//	reasoner [research]         evaluate: {"facts":[{"p":"cvss","a":[{"s":"CVE-1"},{"f":9.4}]}]}
//	reasoner operational        the same, under operational.mg
//	reasoner verdicts           claim verdicts (verdicts.mg); derived facts list their absence leaves
//	reasoner <program> rules    the rules: name, head predicate, body predicates
//
// Argument encodings: {"s": string}, {"f": float64}, {"n": int64},
// {"d": "YYYY[-MM[-DD]]" or an RFC 3339 instant}.
// A date becomes a Mangle time constant so rules can order dates; it is rendered back
// in the form it arrived in.
package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"codeberg.org/TauCeti/mangle-go/analysis"
	"codeberg.org/TauCeti/mangle-go/ast"
	"codeberg.org/TauCeti/mangle-go/engine"
	"codeberg.org/TauCeti/mangle-go/factstore"
	"codeberg.org/TauCeti/mangle-go/parse"
	"codeberg.org/TauCeti/mangle-go/provenance"
)

//go:embed *.mg
var programs embed.FS

// rulesText is the research program, the default.
var rulesText = mustRead("rules.mg")

// programFiles names each program's rules file.
var programFiles = map[string]string{
	"research":    "rules.mg",
	"operational": "operational.mg",
	"verdicts":    "verdicts.mg",
	"loop":        "loop.mg",
	"next":        "next.mg",
	"runbooks":    "runbooks.mg",
}

func mustRead(name string) string {
	b, err := programs.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// Arg is one argument of a fact; exactly one field is set.
type Arg struct {
	S *string  `json:"s,omitempty"`
	F *float64 `json:"f,omitempty"`
	N *int64   `json:"n,omitempty"`
	D *string  `json:"d,omitempty"`
}

// Fact is a predicate applied to constants, with the source call that recorded it.
type Fact struct {
	P   string `json:"p"`
	A   []Arg  `json:"a"`
	Src string `json:"src,omitempty"`
}

// Derived is a fact the rules produced: the rule's name and its direct premises.
type Derived struct {
	P        string `json:"p"`
	A        []Arg  `json:"a"`
	Rule     string `json:"rule"`
	Premises []Fact `json:"premises"`
	// Absent: the negated premises the derivation relied on, each a fact the store
	// did not hold when the rule fired (stratified negation's absence leaves).
	Absent []Fact `json:"absent,omitempty"`
}

// RuleInfo describes one rule to the Python side.
type RuleInfo struct {
	Name string   `json:"name"`
	Head string   `json:"head"`
	Body []string `json:"body"`
	// Line: the 1-based line of the clause in the composed text. Origin: "core" (the
	// embedded program), "override" (the request's program text) or "request" (a rule
	// from the request's rules).
	Line   int    `json:"line,omitempty"`
	Origin string `json:"origin,omitempty"`
}

type Request struct {
	Facts []Fact `json:"facts"`
	// Decls: ground predicates declared beside the program's own, with their arity: the
	// facts a data-source spec records (sources/*.yaml) and the heads of approved rules.
	// A predicate the program already declares is an error, not an override: the embedded
	// program is the core and wins.
	Decls map[string]int `json:"decls,omitempty"`
	// Rules: extra named rules appended to the program (approved rules, or a proposed rule
	// evaluated in shadow), in the same syntax, each with its name comment above it.
	Rules string `json:"rules,omitempty"`
	// Program: a replacement for the embedded program text (the rules workbench edits a
	// core program live). Production turns never send it.
	Program string `json:"program,omitempty"`
}

// compose is the program text plus the request's declarations and rules.
func compose(base string, req Request) string {
	var b strings.Builder
	b.WriteString(base)
	b.WriteString("\n")
	names := make([]string, 0, len(req.Decls))
	for name := range req.Decls {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		args := make([]string, req.Decls[name])
		for i := range args {
			args[i] = fmt.Sprintf("X%d", i)
		}
		fmt.Fprintf(&b, "Decl %s(%s).\n", name, strings.Join(args, ", "))
	}
	if strings.TrimSpace(req.Rules) != "" {
		b.WriteString("\n")
		b.WriteString(strings.TrimSpace(req.Rules))
		b.WriteString("\n")
	}
	return b.String()
}

type Response struct {
	Derived []Derived      `json:"derived"`
	Rules   []RuleInfo     `json:"rules,omitempty"`
	Edb     map[string]int `json:"edb,omitempty"` // declared tool predicates and their arities
	// Override: the request replaced the embedded program text.
	Override bool `json:"override,omitempty"`
}

// Program is the analysed rule set plus the name of each rule.
type Program struct {
	info  *analysis.ProgramInfo
	names map[string]string // rule key -> name
	rules []RuleInfo
	edb   map[string]int // extensional predicate -> arity
}

// LoadProgram parses rules.mg. The comment line before a rule is its name.
func LoadProgram(text string) (*Program, error) {
	return loadProgram(text, -1, "core", false)
}

// loadProgram parses text whose first baseLines lines are the base program (-1: all of it),
// whose rules carry baseOrigin; later lines are the request's. With refuseShadow, a request
// rule whose key equals a base rule's is an error (an override must not be silently
// shadowed by an extra rule of the same shape).
func loadProgram(text string, baseLines int, baseOrigin string, refuseShadow bool) (*Program, error) {
	unit, err := parse.Unit(strings.NewReader(text))
	if err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	info, err := analysis.AnalyzeOneUnit(unit, nil)
	if err != nil {
		return nil, fmt.Errorf("analyse rules: %w", err)
	}
	p := &Program{info: info, names: map[string]string{}, edb: map[string]int{}}
	// Every declared ground predicate, read by a rule or not yet (phase 3's time facts
	// are declared before any rule reads them): EdbPredicates lists only the read ones.
	for sym := range info.Decls {
		if _, derived := info.IdbPredicates[sym]; !derived && !strings.HasPrefix(sym.Symbol, ":") {
			p.edb[sym.Symbol] = sym.Arity
		}
	}
	var pending string
	baseKeys := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case t == "":
			pending = ""
		case strings.HasPrefix(t, "#"):
			pending = strings.TrimSpace(t[1:])
		case strings.HasPrefix(t, "Decl "):
			pending = ""
		default:
			clause, err := parse.Clause(t)
			if err != nil {
				return nil, fmt.Errorf("rule %q: %w", t, err)
			}
			if pending == "" {
				return nil, fmt.Errorf("rule %q has no name comment above it", t)
			}
			k := ruleKey(clause)
			origin := baseOrigin
			if baseLines >= 0 && i >= baseLines {
				origin = "request"
				if refuseShadow && baseKeys[k] {
					return nil, fmt.Errorf("override shadows rule %q", pending)
				}
			} else {
				baseKeys[k] = true
			}
			p.names[k] = pending
			p.rules = append(p.rules, RuleInfo{Name: pending, Head: clause.Head.Predicate.Symbol, Body: bodyPredicates(clause), Line: i + 1, Origin: origin})
			pending = ""
		}
	}
	if len(p.rules) != len(info.Rules) {
		return nil, fmt.Errorf("named %d rules but the program has %d", len(p.rules), len(info.Rules))
	}
	return p, nil
}

// ruleKey identifies a rule by its shape, independent of variable names and of the
// rewriting analysis does (wildcards become fresh variables): the head predicate with its
// constant arguments, then each premise with its predicate and constant arguments.
func ruleKey(c ast.Clause) string {
	var b strings.Builder
	b.WriteString(atomKey(c.Head))
	for _, t := range c.Premises {
		b.WriteString(" | ")
		switch p := t.(type) {
		case ast.Atom:
			b.WriteString(atomKey(p))
		case ast.NegAtom:
			b.WriteString("!" + atomKey(p.Atom))
		case ast.Eq:
			b.WriteString("= " + termKey(p.Left) + " " + termKey(p.Right))
		case ast.Ineq:
			b.WriteString("!= " + termKey(p.Left) + " " + termKey(p.Right))
		default:
			b.WriteString(t.String())
		}
	}
	return b.String()
}

func atomKey(a ast.Atom) string {
	parts := make([]string, len(a.Args))
	for i, arg := range a.Args {
		parts[i] = termKey(arg)
	}
	return a.Predicate.Symbol + "(" + strings.Join(parts, ",") + ")"
}

func termKey(t ast.BaseTerm) string {
	if c, ok := t.(ast.Constant); ok {
		return c.String()
	}
	return "?"
}

func bodyPredicates(c ast.Clause) []string {
	var out []string
	for _, t := range c.Premises {
		if a, ok := t.(ast.Atom); ok && !strings.HasPrefix(a.Predicate.Symbol, ":") {
			out = append(out, a.Predicate.Symbol)
		}
	}
	return out
}

// dates renders time constants back to the date string they were read from.
type dates map[int64]string

func (d dates) constant(arg Arg) (ast.Constant, error) {
	switch {
	case arg.S != nil:
		return ast.String(*arg.S), nil
	case arg.F != nil:
		return ast.Float64(*arg.F), nil
	case arg.N != nil:
		return ast.Number(*arg.N), nil
	case arg.D != nil:
		nanos, err := dateNanos(*arg.D)
		if err != nil {
			return ast.Constant{}, err
		}
		if _, seen := d[nanos]; !seen {
			d[nanos] = *arg.D
		}
		return ast.Time(nanos), nil
	}
	return ast.Constant{}, fmt.Errorf("argument with no value")
}

// dateNanos reads YYYY, YYYY-MM or YYYY-MM-DD as the first instant of that period, UTC.
func dateNanos(s string) (int64, error) {
	// A day, month or year as a source writes it, or an observation instant (RFC 3339).
	for _, layout := range []string{time.RFC3339, "2006-01-02", "2006-01", "2006"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UnixNano(), nil
		}
	}
	return 0, fmt.Errorf("%q is not a date", s)
}

func (d dates) arg(c ast.Constant) (Arg, error) {
	switch c.Type {
	case ast.StringType:
		s, _ := c.StringValue()
		return Arg{S: &s}, nil
	case ast.Float64Type:
		f, _ := c.Float64Value()
		return Arg{F: &f}, nil
	case ast.NumberType:
		n, _ := c.NumberValue()
		return Arg{N: &n}, nil
	case ast.TimeType:
		nanos, _ := c.TimeValue()
		s, ok := d[nanos]
		if !ok {
			s = time.Unix(0, nanos).UTC().Format("2006-01-02")
		}
		return Arg{D: &s}, nil
	}
	return Arg{}, fmt.Errorf("unsupported constant %s", c.String())
}

func (d dates) fact(a ast.Atom) (Fact, error) {
	f := Fact{P: a.Predicate.Symbol, A: make([]Arg, len(a.Args))}
	for i, t := range a.Args {
		c, ok := t.(ast.Constant)
		if !ok {
			return Fact{}, fmt.Errorf("%s is not ground", a.String())
		}
		arg, err := d.arg(c)
		if err != nil {
			return Fact{}, err
		}
		f.A[i] = arg
	}
	return f, nil
}

// Evaluate saturates the facts under the program and explains every derived fact.
func Evaluate(p *Program, facts []Fact) ([]Derived, error) {
	store := factstore.NewSimpleInMemoryStore()
	d := dates{}
	given := map[string]bool{}
	for _, f := range facts {
		args := make([]ast.BaseTerm, len(f.A))
		for i, a := range f.A {
			c, err := d.constant(a)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f.P, err)
			}
			args[i] = c
		}
		atom := ast.NewAtom(f.P, args...)
		store.Add(atom)
		given[atom.String()] = true
	}
	rec := provenance.NewMemoryRecorder()
	if _, err := engine.EvalProgramWithStats(p.info, store, engine.WithDerivationRecorder(rec)); err != nil {
		return nil, fmt.Errorf("evaluate: %w", err)
	}
	var out []Derived
	err := factstore.GetAllFacts(store, func(a ast.Atom) error {
		if given[a.String()] {
			return nil
		}
		// Several derivations may exist (a cycle gives owned_by(A, B) a route through
		// owned_by(B, B)); keep the smallest, so a proof reads as the shortest chain.
		proofs, err := provenance.BuildFromRecording(rec, store, a, provenance.Options{MaxProofs: 16, MaxDepth: 64})
		if err != nil {
			return fmt.Errorf("explain %s: %w", a.String(), err)
		}
		proofs = smallestFirst(proofs)
		if len(proofs) == 0 || proofs[0].Rule == nil {
			return fmt.Errorf("no derivation recorded for %s", a.String())
		}
		fact, err := d.fact(a)
		if err != nil {
			return err
		}
		name, ok := p.names[ruleKey(*proofs[0].Rule)]
		if !ok {
			return fmt.Errorf("unnamed rule fired: %s", proofs[0].Rule.String())
		}
		dv := Derived{P: fact.P, A: fact.A, Rule: name, Premises: []Fact{}}
		for _, prem := range proofs[0].Premises {
			pf, err := d.fact(prem.Fact)
			if err != nil {
				return err
			}
			if prem.Kind == provenance.KindAbsence {
				dv.Absent = append(dv.Absent, pf)
				continue
			}
			dv.Premises = append(dv.Premises, pf)
		}
		out = append(out, dv)
		return nil
	})
	if err != nil {
		return nil, err
	}
	out = dedupeSymmetric(out)
	sort.Slice(out, func(i, j int) bool { return key(out[i]) < key(out[j]) })
	return out, nil
}

// smallestFirst orders proofs by the number of nodes they contain, then by text, so the
// derivation kept is the shortest and the choice is stable across runs.
func smallestFirst(proofs []*provenance.ProofNode) []*provenance.ProofNode {
	sort.SliceStable(proofs, func(i, j int) bool {
		si, sj := proofSize(proofs[i]), proofSize(proofs[j])
		if si != sj {
			return si < sj
		}
		return proofText(proofs[i]) < proofText(proofs[j])
	})
	return proofs
}

func proofSize(n *provenance.ProofNode) int {
	size := 1
	for _, p := range n.Premises {
		size += proofSize(p)
	}
	return size
}

func proofText(n *provenance.ProofNode) string {
	parts := []string{n.Fact.String()}
	for _, p := range n.Premises {
		parts = append(parts, proofText(p))
	}
	return strings.Join(parts, ";")
}

// dedupeSymmetric keeps one of a pair of conflicts that differ only by swapping their two
// values: "two ultimate parents" is stated with P != Q, since Mangle orders numbers and
// times but not strings, so each pair arrives twice.
func dedupeSymmetric(in []Derived) []Derived {
	seen := map[string]bool{}
	var out []Derived
	for _, dv := range in {
		if dv.P == "conflict" && len(dv.A) == 4 {
			a, b := argString(dv.A[2]), argString(dv.A[3])
			if a > b {
				a, b = b, a
			}
			k := argString(dv.A[0]) + "|" + argString(dv.A[1]) + "|" + a + "|" + b
			if seen[k] {
				continue
			}
			seen[k] = true
		}
		out = append(out, dv)
	}
	return out
}

func argString(a Arg) string {
	switch {
	case a.S != nil:
		return "s:" + *a.S
	case a.F != nil:
		return fmt.Sprintf("f:%g", *a.F)
	case a.N != nil:
		return fmt.Sprintf("n:%d", *a.N)
	case a.D != nil:
		return "d:" + *a.D
	}
	return ""
}

func key(dv Derived) string {
	parts := []string{dv.P}
	for _, a := range dv.A {
		parts = append(parts, argString(a))
	}
	return strings.Join(parts, "\x00")
}

// run: `reasoner [program]` evaluates a request; `reasoner [program] rules` describes the
// embedded program; `reasoner [program] check` loads the program with the request's
// declarations and rules and describes the result without evaluating (a proposed rule is
// parsed, analysed and stratified here before anything runs it).
func run(args []string, in io.Reader, out io.Writer) error {
	program := "research"
	if len(args) > 0 && args[0] != "rules" && args[0] != "check" && args[0] != "source" {
		program, args = args[0], args[1:]
	}
	file, ok := programFiles[program]
	if !ok {
		return fmt.Errorf("unknown program %q", program)
	}
	mode := "evaluate"
	if len(args) > 0 {
		mode = args[0]
	}
	enc := json.NewEncoder(out)
	if mode == "source" { // the embedded program text, for the linter and the docs
		_, err := io.WriteString(out, mustRead(file))
		return err
	}
	if mode == "rules" {
		p, err := LoadProgram(mustRead(file))
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		return enc.Encode(Response{Derived: []Derived{}, Rules: p.rules, Edb: p.edb})
	}
	var req Request
	if err := json.NewDecoder(in).Decode(&req); err != nil {
		return fmt.Errorf("read request: %w", err)
	}
	base, origin := mustRead(file), "core"
	if req.Program != "" {
		base, origin = req.Program, "override"
	}
	// compose writes base then "\n": every line from index strings.Count(base, "\n")+1 on
	// is the request's.
	p, err := loadProgram(compose(base, req), strings.Count(base, "\n")+1, origin, req.Program != "")
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if mode == "check" {
		// Analysis alone accepts a program that cannot be stratified; evaluation refuses
		// it. Run the stratifier over no facts so a check means the program can run.
		if _, err := Evaluate(p, nil); err != nil {
			return err
		}
		return enc.Encode(Response{Derived: []Derived{}, Rules: p.rules, Edb: p.edb, Override: req.Program != ""})
	}
	derived, err := Evaluate(p, req.Facts)
	if err != nil {
		return err
	}
	if derived == nil {
		derived = []Derived{}
	}
	return enc.Encode(Response{Derived: derived, Override: req.Program != ""})
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "reasoner:", err)
		os.Exit(1)
	}
}
