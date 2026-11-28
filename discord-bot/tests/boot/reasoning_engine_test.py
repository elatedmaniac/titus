"""The bridge to the reasoner binary (reasoner/rules.mg, verdicts.mg): proofs unfold to
sourced ground facts and name their rule, derived values come back typed, and every
predicate verdicts.mg declares is stated by `_verdict_model` from one piece of evidence in
its role, decided and explained from it. Rule semantics are reasoner/main_test.go's."""

from _check import check, summary  # noqa: E402

import os
from fractions import Fraction

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import mangle, reasoning  # noqa: E402


def engine_bridge():
    m = mangle.Model()
    chain = (("lei:A", "lei:B"), ("lei:B", "lei:C"), ("lei:C", "lei:D"), ("lei:D", "lei:B"))
    for a, b in chain:
        m.add("direct_parent", (a, b), f"src {a[-1]}{b[-1]}")
    for score in (9.4, 5.3):
        m.add("cvss", ("CVE-1", score), f"nvd {score}")
    mangle.evaluate(m, reasoning._tags)
    steps = m.proof(("owned_by", ("lei:A", "lei:D")))
    check(
        "1c. proof unfolds to ground facts with sources",
        [w.source for _, w in steps if w.source],
        ["src AB", "src BC", "src CD"],
    )
    check(
        "1d. ...and names the rule",
        steps[-1][1].rule,
        "ownership is transitive through direct parents",
    )
    check(
        "1g. derived facts are typed like recorded ones",
        all(
            isinstance(f[2], float)
            for f in m.query("conflict", "two CVSS scores", None, None, None)
        ),
    )


def verdict_plumbing():
    """14. The boundary with verdicts.mg: every predicate it declares is stated by
    `_verdict_model` from some piece of evidence, each piece under one id in its role."""
    print("\n14. verdict plumbing: every declared predicate has an emitter")
    s1, s2, s3, s4 = (
        "S1 threat_lookup(query=CVE-2024-0001)",
        "S2 threat_lookup(query=CVE-2024-0002)",
        "S3 lei_lookup(query=Dot Matrix)",
        "S4 cve_lookup(cve=CVE-2024-0002)",
    )
    research = reasoning.Research(
        [
            ("kev", ("CVE-2024-0001", "2024-01-02", "2024-01-23"), s1),
            ("not_in_kev", ("CVE-2024-0002",), s2),
            ("no_match", ("kev", "CVE-2024-0002"), s2),
            ("cvss", ("CVE-2024-0002", 5.0), s2),
            ("cvss", ("CVE-2024-0002", 7.0), s4),  # a second source's score: c5's rival
            ("no_match", ("gleif", "Dot Matrix"), s3),
        ],
        observed={s1: "2026-10-31T23:00:00Z", s2: "2026-10-31T23:00:00Z"},
        as_of={s2: "2026-10-30"},
        window={s1: 24.0, s2: 24.0},
        now="2026-11-01T00:00:00Z",
    )
    m = research.model()
    ids_for = reasoning._ids(m)

    def claim(pred, args, sentence, assessment=None):
        return reasoning.Claim(predicate=pred, args=args, sentence=sentence, assessment=assessment)

    def absent(source, subject, asked):
        c = claim("absent", [source, subject], f"{source} has no record of {subject}.")
        return reasoning._absence_pending(c, [source, subject], m, ids_for, asked)

    def unrecorded(subject, attr):
        c = claim("unrecorded", [subject, attr], f"{subject} has no {attr}.")
        return reasoning._unrecorded_pending(c, [subject, attr], m, ids_for)

    cvss = claim("cvss", ["CVE-2024-0002", 5.0], "CVE-2024-0002 scores 5.0.")
    assessed = claim(
        "cvss",
        ["CVE-2024-0002", 5.0],
        "The claim that it scores 5.0 is contradicted.",
        "contradicted",
    )
    kind = ["entity", "score"]
    total = claim(
        "lobbying_sum", ["PhRMA", "2022", "2022", 500000], "PhRMA spent $500,000 in 2022."
    )
    pending = [
        absent("kev", "CVE-2024-0001", None),  # c0: held -> contradicted
        absent(
            "kev", "CVE-2024-0002", "is CVE-2024-0002 in KEV"
        ),  # c1: no_match_for + not_listed_for
        absent("gleif", "Dot Matrix", "who owns Acme"),  # c2: off_question -> unsupported
        unrecorded("CVE-2024-0002", "epss"),  # c3: record_of, nvd needs an explicit negative
        unrecorded("CVE-2024-0002", "cvss"),  # c4: record_gives -> contradicted
        reasoning.Pending(
            cvss,
            "",
            kind,
            cvss.args,
            [("cvss", ("CVE-2024-0002", 5.0))],
            [("CVE-2024-0002", 7.0)],
            ["CVE-2024-0001", "CVE-2024-0002"],
        ),  # c5: meets, rival, names (a named CVE's kev / not_in_kev record travels with the claims)
        reasoning.Pending(
            assessed, "", kind, assessed.args, [("cvss", ("CVE-2024-0002", 5.0))], [], []
        ),  # c6: assesses
        reasoning.Pending(
            total,
            "",
            ["entity", "date", "date", "money"],
            total.args,
            [],
            [],
            [],
            derived=reasoning.DerivedCheck(
                ("PhRMA", "2022", "2022", 0.0),
                Fraction(860000),
                Fraction(860000),
                12,
                True,
                True,
                "disjoint",
            ),
        ),  # c7: derived_for, derived_total, claim_pop, cmp, complete_pop, identity_resolved
    ]
    v = reasoning._verdict_model(pending, m, research)
    stated = {p for p, fs in v.facts.items() if fs}
    check(
        "14a. every predicate verdicts.mg declares is stated by _verdict_model",
        sorted(set(mangle.declared("verdicts")) - stated),
        [],
    )
    check(
        "14b. each piece of evidence has one id in its role",
        (
            sorted(v.facts["held"]),
            sorted(v.facts["no_match_for"]),
            sorted(v.facts["not_listed_for"]),
            sorted(v.facts["off_question"]),
            sorted(v.facts["record_of"]),
            sorted(v.facts["record_gives"]),
        ),
        (
            [("c0", "c0.e0")],
            [("c1", "c1.e0"), ("c2", "c2.e0")],
            [("c1", "c1.e1")],
            [("c2", "c2.e0")],
            [("c3", "c3.e0", "nvd"), ("c4", "c4.e0", "nvd")],
            [("c4", "c4.e0", "c4.e0.g")],
        ),
    )
    check(
        "14c. every evidence id names the call it came from",
        sorted(v.facts["source_of"]),
        sorted(
            [
                ("c0.e0", s1),
                ("c1.e0", s2),
                ("c1.e1", s2),
                ("c2.e0", s3),
                ("c3.e0", s2),
                ("c4.e0", s2),
                ("c5.h0", s2),
                ("c5.r0", s4),
                ("c6.h0", s2),
            ]
        ),
    )
    verdicts = reasoning._verdicts(pending, m, research)
    check(
        "14d. the rules decide each from its evidence",
        [(x[0], x[1]) for x in verdicts],
        [
            ("contradicted", None),
            ("proved", None),
            ("unsupported", None),
            ("unsupported", None),
            ("contradicted", None),
            ("proved", None),
            ("proved", "contradicted"),
            ("contradicted", None),  # c7: a complete derivation the claim lies outside
        ],
    )
    because = [
        reasoning._settle(p, x[0], m, ids_for, research).because
        for p, x in zip(pending, verdicts, strict=True)
    ]
    check(
        "14e. the because cites the evidence and its call",
        (
            because[0],
            because[1],
            because[2],
            because[3],
            because[4],
        ),
        (
            f"kev has CVE-2024-0001 — {s1}",
            f"KEV lookup returned: not listed — {s2}",
            "gleif was searched for 'Dot Matrix', a name the question does not use",
            "no explicit evidence establishes that CVE-2024-0002 lacks epss",
            f"the record gives cvss(CVE-2024-0002, 5) — {s2}",
        ),
    )


def review_regressions():
    """Row/cell facts stay out of the gate's facts; the research program's own names are core;
    a bad cue regex is refused at registration (from the 2026-11-02 review)."""
    from app.context import LoopState

    src = "S1 source_fetch(source=propublica_nonprofits, operation=filings)"
    loop = LoopState()
    loop.facts.append(("nonprofit_revenue", ("ein:1", "2023", 5.0), src))
    loop.rows += [("row", ("t:ab:0", "t"), src), ("cell", ("t:ab:0", "ein", 1.0), src)]
    research = reasoning.research_of(loop)
    check("R1. the research model sees facts and rows", len(research.facts), 3)
    check(
        "R1b. the gate and goal store see facts only",
        [f[0] for f in loop.facts],
        ["nonprofit_revenue"],
    )
    check(
        "R1c. the brief counts rows",
        "Rows on file: 1 record(s) with 1 cells" in reasoning.brief(research),
    )
    four = {"a": "text", "b": "text", "c": "text", "d": "text"}
    check(
        "R2. a core predicate name is refused",
        "core research program"
        in (reasoning.extension_problem("conflict", ("a", "b", "c", "d"), four, "x" * 12) or ""),
    )
    check(
        "R2b. a vocabulary predicate with its own arguments is served by the core",
        reasoning.extension_problem("owned_by", ("child", "owner"), {}, "x" * 12),
        None,
    )
    three = {"x": "text", "y": "text", "z": "text"}
    check(
        "R2c. ...with other arguments, the core wins",
        "core wins"
        in (reasoning.extension_problem("owned_by", ("x", "y", "z"), three, "x" * 12) or ""),
    )
    check(
        "R3. a bad cue regex is refused at registration",
        "not a valid regular expression"
        in (
            reasoning.extension_problem(
                "new_thing", ("id",), {"id": "entity"}, "x" * 12, cues="revenue|(income"
            )
            or ""
        ),
    )
    check(
        "R3b. a good cue regex registers",
        reasoning.extension_problem(
            "new_thing", ("id",), {"id": "entity"}, "x" * 12, cues="revenue|income"
        ),
        None,
    )


engine_bridge()
review_regressions()
verdict_plumbing()
raise SystemExit(summary())
