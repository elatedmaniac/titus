"""A linter for Mangle rules as this project writes them: the checks a reviewer makes before
the engine's own (parse, analysis, stratification; `mangle.check`), with the reason in words.

Errors refuse a proposal (app/hypotheses.py, `rule_propose`); warnings travel with it. The
same lint runs over the core programs in a boot test, so the house rules hold there too:

- every rule has a `# name` comment directly above it, unique in its program;
- the clause reads `head(Args) :- body.`: balanced parentheses, a final full stop;
- every body predicate is known (the program's declarations, the vocabulary, a head defined
  in the same text, or a `:builtin`) and used with its arity;
- the rule is SAFE: every head variable, and every variable in a negated atom, a comparison
  or an inequality, is bound by a positive body atom (or by `=` from bound variables);
- no `_` wildcard: a wildcard premise drops out of the recorded proof, so every variable is
  named (the project's rule, reasoner/rules.mg);
- a bare word where an argument should be is an error (strings are quoted, variables start
  with a capital);
- kinds: a comparison builtin fits the kind of what it compares (`:float:` on numbers,
  `:time:` on dates, `:lt` on integers), a constant in a known predicate's position is of
  that argument's kind, and a variable joined across two positive atoms has one kind family.

`python -m app.rulelint FILE [program]` lints a file against a program's declarations.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Literal

Level = Literal["error", "warning"]
KindsOf = Callable[[str], Sequence[str] | None]  # predicate -> kind name per argument, if known

_VAR = re.compile(r"^[A-Z][A-Za-z0-9_]*$")
_PRED = re.compile(r"^[a-z][a-z0-9_]*$")
_NUMBER = re.compile(r"^-?\d+(\.\d+)?$")
_STRING = re.compile(r'^"(?:[^"\\]|\\.)*"$')
_NAME_CONST = re.compile(r"^/[A-Za-z0-9_./-]+$")
_FN = re.compile(r"^fn:[a-z_:]+\(.*\)$")
_DATE = re.compile(r"^\d{4}(-\d{2}(-\d{2})?)?$")
# Comparison builtins and the kind family each compares.
_CMP: dict[str, str] = {
    ":lt": "int",
    ":le": "int",
    ":gt": "int",
    ":ge": "int",
    ":float:lt": "number",
    ":float:le": "number",
    ":float:gt": "number",
    ":float:ge": "number",
    ":time:lt": "date",
    ":time:le": "date",
    ":time:gt": "date",
    ":time:ge": "date",
    ":duration:lt": "duration",
    ":duration:le": "duration",
    ":duration:gt": "duration",
    ":duration:ge": "duration",
}


@dataclass(frozen=True)
class Finding:
    level: Level
    line: int
    message: str

    def __str__(self) -> str:
        return f"line {self.line}: {self.level}: {self.message}"


@dataclass(frozen=True)
class Atom:
    predicate: str
    args: tuple[str, ...]
    negated: bool = False


@dataclass
class Clause:
    line: int
    name: str
    head: Atom
    atoms: list[Atom]  # body atoms, positive and negated, builtins excluded
    builtins: list[Atom]  # :cmp(...) calls
    bindings: list[tuple[str, str]]  # (Var, expression) from `Var = expr`
    inequalities: list[tuple[str, str]]


def split_top(text: str, sep: str = ",") -> list[str]:
    """Split at `sep` outside parentheses, brackets and strings."""
    out, depth, buf, quoted = [], 0, [], False
    i = 0
    while i < len(text):
        ch = text[i]
        if quoted:
            buf.append(ch)
            if ch == "\\" and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 1
            elif ch == '"':
                quoted = False
        elif ch == '"':
            quoted = True
            buf.append(ch)
        elif ch in "([":
            depth += 1
            buf.append(ch)
        elif ch in ")]":
            depth -= 1
            buf.append(ch)
        elif depth == 0 and text.startswith(sep, i):
            out.append("".join(buf).strip())
            buf = []
            i += len(sep) - 1
        else:
            buf.append(ch)
        i += 1
    if "".join(buf).strip():
        out.append("".join(buf).strip())
    return out


def parse_atom(text: str) -> Atom | None:
    text = text.strip()
    negated = text.startswith("!")
    if negated:
        text = text[1:].strip()
    m = re.fullmatch(r"([A-Za-z_:][A-Za-z0-9_:.]*)\s*\((.*)\)", text, re.S)
    if not m:
        return None
    args = tuple(split_top(m.group(2))) if m.group(2).strip() else ()
    return Atom(m.group(1), args, negated)


def parse(text: str) -> tuple[list[Clause], list[Finding]]:
    """Clauses with their names, and the findings parsing alone produces."""
    findings: list[Finding] = []
    clauses: list[Clause] = []
    pending: tuple[str, int] | None = None
    for n, raw in enumerate(text.split("\n"), 1):
        line = raw.strip()
        if not line:
            pending = None
            continue
        if line.startswith("#"):
            pending = (line[1:].strip(), n)
            continue
        if line.startswith("Decl "):
            pending = None
            continue
        if not line.endswith("."):
            findings.append(Finding("error", n, "a clause ends with a full stop"))
            continue
        body_text = ""
        if ":-" in line:
            head_text, body_text = line[:-1].split(":-", 1)
        else:
            head_text = line[:-1]
        head = parse_atom(head_text)
        if head is None or head.negated:
            findings.append(
                Finding("error", n, f"the head must read head(Args): {head_text.strip()!r}")
            )
            continue
        if not _PRED.match(head.predicate):
            findings.append(Finding("error", n, f"{head.predicate!r} is not a predicate name"))
        if pending is None or not pending[0]:
            findings.append(Finding("error", n, "no `# name` comment directly above the rule"))
            name = ""
        else:
            name = pending[0]
        if body_text.count("(") != body_text.count(")"):
            findings.append(Finding("error", n, "unbalanced parentheses"))
            pending = None
            continue
        atoms: list[Atom] = []
        builtins: list[Atom] = []
        bindings: list[tuple[str, str]] = []
        ineqs: list[tuple[str, str]] = []
        for term in split_top(body_text):
            if not term:
                continue
            if "!=" in term and not term.startswith("!"):
                left, right = (s.strip() for s in term.split("!=", 1))
                ineqs.append((left, right))
                continue
            if (
                re.search(r"(?<![!<>=])=(?!=)", term)
                and not term.startswith("!")
                and "(" not in term.split("=", 1)[0]
            ):
                left, right = (s.strip() for s in term.split("=", 1))
                bindings.append((left, right))
                continue
            atom = parse_atom(term)
            if atom is None:
                findings.append(Finding("error", n, f"cannot read the premise {term!r}"))
                continue
            (builtins if atom.predicate.startswith(":") else atoms).append(atom)
        clauses.append(Clause(n, name, head, atoms, builtins, bindings, ineqs))
        pending = None
    return clauses, findings


def _vars_in(expr: str) -> set[str]:
    return {
        t
        for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", re.sub(r'"(?:[^"\\]|\\.)*"', "", expr))
        if _VAR.match(t)
    }


def _constant_kind(arg: str) -> str | None:
    """The family a constant plainly has: number, string or date; None for anything else."""
    if _NUMBER.match(arg):
        return "number"
    if _STRING.match(arg):
        return "date" if _DATE.match(arg[1:-1]) else "string"
    return None


def lint(
    text: str,
    known: dict[str, int],
    kinds_of: KindsOf = lambda _p: None,
    families: Callable[[str], str] = lambda _k: "",
) -> list[Finding]:
    """Findings for `text`. `known` maps every predicate the rules may use to its arity;
    `kinds_of` gives a known predicate's kind per argument; `families` a kind's family
    (entity, text, date, number, label, place)."""
    clauses, findings = parse(text)
    heads = {c.head.predicate: len(c.head.args) for c in clauses}
    names: dict[str, int] = {}
    # Stratification within the text: a head that reaches itself through a negated premise
    # has no least model. (The engine does not refuse this at analysis; the lint does.)
    edges: dict[str, set[tuple[str, bool]]] = {}
    for c in clauses:
        for atom in c.atoms:
            if atom.predicate in heads:
                edges.setdefault(c.head.predicate, set()).add((atom.predicate, atom.negated))
    for start in heads:
        seen: set[tuple[str, bool]] = set()
        stack = [(start, False)]
        while stack:
            node, negative = stack.pop()
            for nxt, neg in edges.get(node, ()):
                state = (nxt, negative or neg)
                if nxt == start and state[1]:
                    findings.append(
                        Finding(
                            "error",
                            next(c.line for c in clauses if c.head.predicate == start),
                            f"{start} depends on itself through a negation: not stratifiable",
                        )
                    )
                    stack = []
                    break
                if state not in seen:
                    seen.add(state)
                    stack.append(state)
    for c in clauses:
        if c.name:
            if c.name in names:
                findings.append(
                    Finding(
                        "error",
                        c.line,
                        f"rule name {c.name!r} already used on line {names[c.name]}",
                    )
                )
            names[c.name] = c.line
        if c.head.predicate in known and known[c.head.predicate] != len(c.head.args):
            findings.append(
                Finding(
                    "error",
                    c.line,
                    f"{c.head.predicate} has {known[c.head.predicate]} argument(s), the head gives {len(c.head.args)}",
                )
            )
        for a in c.head.args:
            if not (_VAR.match(a) or _constant_kind(a) or _NAME_CONST.match(a)):
                findings.append(
                    Finding(
                        "error",
                        c.line,
                        f"head argument {a!r}: a variable (capitalised) or a quoted string",
                    )
                )
        bound: set[str] = set()
        var_kind: dict[str, tuple[str, str]] = {}  # var -> (family, where)
        for atom in c.atoms:
            arity = known.get(atom.predicate, heads.get(atom.predicate))
            if arity is None:
                findings.append(
                    Finding(
                        "error",
                        c.line,
                        f"unknown predicate {atom.predicate}(…): not declared, not in the vocabulary, not a head here",
                    )
                )
                continue
            if arity != len(atom.args):
                findings.append(
                    Finding(
                        "error",
                        c.line,
                        f"{atom.predicate} takes {arity} argument(s), given {len(atom.args)}",
                    )
                )
            kinds = kinds_of(atom.predicate) if atom.predicate in known else None
            for i, a in enumerate(atom.args):
                if a == "_":
                    findings.append(
                        Finding(
                            "error",
                            c.line,
                            "`_` wildcard: a wildcard premise drops out of the proof; name every variable",
                        )
                    )
                    continue
                if _VAR.match(a):
                    if not atom.negated:
                        bound.add(a)
                    if kinds and i < len(kinds):
                        fam = families(kinds[i]) or kinds[i]
                        if (
                            fam
                            and a in var_kind
                            and var_kind[a][0] != fam
                            and "" not in (fam, var_kind[a][0])
                        ):
                            findings.append(
                                Finding(
                                    "warning",
                                    c.line,
                                    f"{a} is a {var_kind[a][0]} in {var_kind[a][1]} and a {fam} in {atom.predicate}: a join across kinds never meets",
                                )
                            )
                        elif fam:
                            var_kind.setdefault(a, (fam, atom.predicate))
                    continue
                ck = _constant_kind(a)
                if ck is None and not _NAME_CONST.match(a) and not _FN.match(a):
                    findings.append(
                        Finding(
                            "error",
                            c.line,
                            f"{a!r} in {atom.predicate}: a bare word; quote a string, capitalise a variable",
                        )
                    )
                    continue
                if kinds and i < len(kinds) and ck is not None:
                    fam = families(kinds[i]) or kinds[i]
                    if fam == "number" and ck != "number":
                        findings.append(
                            Finding(
                                "error",
                                c.line,
                                f"{atom.predicate} argument {i + 1} is a number; {a} is not",
                            )
                        )
                    elif fam == "date" and ck != "date":
                        findings.append(
                            Finding(
                                "error",
                                c.line,
                                f"{atom.predicate} argument {i + 1} is a date (YYYY[-MM[-DD]] in quotes); {a} is not",
                            )
                        )
                    elif fam in ("entity", "text", "label", "place") and ck == "number":
                        findings.append(
                            Finding(
                                "error",
                                c.line,
                                f"{atom.predicate} argument {i + 1} is text; {a} is a number (quote it)",
                            )
                        )
        # Bindings `Var = expr` bind their left side once the right side's variables are bound.
        for left, right in c.bindings:
            if not _VAR.match(left):
                findings.append(
                    Finding(
                        "error", c.line, f"`{left} = …`: the left side of a binding is a variable"
                    )
                )
                continue
            free = _vars_in(right) - bound
            if free:
                findings.append(
                    Finding(
                        "error",
                        c.line,
                        f"{left} = {right}: {', '.join(sorted(free))} not bound by a positive premise",
                    )
                )
            bound.add(left)
            if right.startswith("fn:time:sub") or right.startswith("fn:duration"):
                var_kind[left] = ("duration", right.split("(")[0])
        for b in c.builtins:
            cmp = _CMP.get(b.predicate)
            if b.predicate not in _CMP and not b.predicate.startswith(":"):
                findings.append(Finding("error", c.line, f"unknown builtin {b.predicate}"))
            for a in b.args:
                if _VAR.match(a) and a not in bound:
                    findings.append(
                        Finding(
                            "error",
                            c.line,
                            f"{a} in {b.predicate} is not bound by a positive premise",
                        )
                    )
                elif _VAR.match(a) and cmp and a in var_kind:
                    have = var_kind[a][0]
                    if cmp == "int" and have == "number":
                        findings.append(
                            Finding(
                                "warning",
                                c.line,
                                f"{b.predicate} compares int64; {a} is a float ({var_kind[a][1]}): use :float{b.predicate}",
                            )
                        )
                    elif cmp in ("number", "date", "duration") and have not in (cmp, ""):
                        findings.append(
                            Finding(
                                "error",
                                c.line,
                                f"{b.predicate} compares {cmp}s; {a} is a {have} ({var_kind[a][1]})",
                            )
                        )
                elif not _VAR.match(a) and cmp == "number" and _constant_kind(a) != "number":
                    findings.append(Finding("error", c.line, f"{b.predicate}: {a} is not a number"))
        for left, right in c.inequalities:
            for a in (left, right):
                if _VAR.match(a) and a not in bound:
                    findings.append(
                        Finding(
                            "error",
                            c.line,
                            f"{a} in {left} != {right} is not bound by a positive premise",
                        )
                    )
        for atom in c.atoms:
            if atom.negated:
                for a in atom.args:
                    if _VAR.match(a) and a not in bound:
                        findings.append(
                            Finding(
                                "error",
                                c.line,
                                f"{a} in !{atom.predicate}(…) is not bound by a positive premise: negation needs bound variables",
                            )
                        )
        for a in c.head.args:
            if _VAR.match(a) and a not in bound:
                findings.append(
                    Finding(
                        "error",
                        c.line,
                        f"head variable {a} is not bound by a positive premise (unsafe rule)",
                    )
                )
    return sorted(findings, key=lambda f: (f.line, f.level != "error", f.message))


def errors(findings: Sequence[Finding]) -> list[Finding]:
    return [f for f in findings if f.level == "error"]


def project_lint(
    text: str, program: str = "research", extra_known: dict[str, int] | None = None
) -> list[Finding]:
    """Lint against this project's vocabulary and a program's declarations."""
    from . import mangle, reasoning
    from .kinds import KINDS

    known = {p: len(spec[0]) for p, spec in reasoning.VOCABULARY.items()}
    known.update(mangle.declared(program))
    known.update(
        {r.head: 0 for r in mangle.rules(program)}
    )  # arity filled from the file's own heads
    for r in mangle.rules(program):
        known.pop(r.head, None)
    known.update(extra_known or {})

    def kinds_of(p: str) -> Sequence[str] | None:
        spec = reasoning.VOCABULARY.get(p)
        if spec is None or p in reasoning.RAW:
            return None
        return [reasoning.ARG_KIND[a] for a in spec[0]]

    return lint(text, known, kinds_of, lambda k: KINDS[k].family if k in KINDS else "")


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: python -m app.rulelint FILE [program]")
        return 2
    text = Path(argv[1]).read_text()
    found = project_lint(text, argv[2] if len(argv) > 2 else "research")
    for f in found:
        print(f)
    print(f"{len(errors(found))} error(s), {len(found) - len(errors(found))} warning(s)")
    return 1 if errors(found) else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
