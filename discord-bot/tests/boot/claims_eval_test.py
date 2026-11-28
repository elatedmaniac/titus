"""The claims evaluation harness's offline steps: split, build, oracle, score."""

from _check import check, summary  # noqa: E402

import io
import json
import os
import random
import re
import tempfile
from argparse import Namespace
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from evals import eval_claims as ev  # noqa: E402


PHRASINGS = {
    "templates": {
        "created": ["{id} was incorporated on {date}.", "Records date {id} to {date}."],
        "jurisdiction": ["{id} is registered in {place}.", "{id} is domiciled in {place}."],
        "ultimate_parent": ["{child} is ultimately owned by {parent}."],
        "direct_parent": ["{parent} directly owns {child}."],
        "cvss": ["{cve} carries a CVSS score of {score}."],
        "severity": ["{cve} is rated {level}."],
        "published": ["{cve} was published on {date}."],
        "kev": ["CISA added {cve} to KEV on {added}."],
        "exploited": ["{cve} is exploited in the wild."],
        "absent": ["{source} has no record of {subject}.", "{subject} is not listed in {source}."],
    },
    "negated_templates": {
        "not_in_kev": ["{cve} is not in the KEV catalog."],
        "kev_listed": ["{cve} appears in CISA's KEV catalog."],
    },
    "invented_events": ["{entity} was bought by {other} in {year}."],
    "country_names": {"MT": ["Malta"], "KY": ["the Cayman Islands"]},
    "source_names": {"gleif": ["the LEI registry"], "nvd": ["the NVD"]},
    "questions": {"cyber": ["Is {cve} bad?"], "corruption": ["Who owns {name}?"]},
}
S = "S1 tool(x)"
SUBJECTS = {
    "seed": 1,
    "subjects": [
        {
            "key": "lei:CHILD000000000000001",
            "domain": "corruption",
            "kind": "gleif-child",
            "split": "dev",
            "regression": False,
            "facts": [
                ["name", ["lei:CHILD000000000000001", "ALPHA LTD"], S],
                ["name", ["lei:PARENT00000000000001", "OMEGA PLC"], S],
                ["created", ["lei:CHILD000000000000001", "2011-05-17"], S],
                ["jurisdiction", ["lei:CHILD000000000000001", "MT"], S],
                ["direct_parent", ["lei:CHILD000000000000001", "lei:PARENT00000000000001"], S],
                ["ultimate_parent", ["lei:CHILD000000000000001", "lei:PARENT00000000000001"], S],
                ["no_match", ["gleif", "Quorvex Trading Ltd"], "S9 lei_lookup(query=Quorvex)"],
            ],
        },
        {
            "key": "lei:OTHER000000000000001",
            "domain": "corruption",
            "kind": "gleif-child",
            "split": "dev",
            "regression": False,
            "facts": [
                ["name", ["lei:OTHER000000000000001", "BETA SA"], S],
                ["name", ["lei:OTHERPARENT000000001", "GAMMA AG"], S],
                ["jurisdiction", ["lei:OTHER000000000000001", "KY"], S],
                ["direct_parent", ["lei:OTHER000000000000001", "lei:OTHERPARENT000000001"], S],
            ],
        },
        {
            "key": "CVE-2020-0001",
            "domain": "cyber",
            "kind": "cve-kev",
            "split": "dev",
            "regression": False,
            "facts": [
                ["published", ["CVE-2020-0001", "2020-01-14"], S],
                ["cvss", ["CVE-2020-0001", 8.1], S],
                ["severity", ["CVE-2020-0001", "HIGH"], S],
                ["kev", ["CVE-2020-0001", "2021-11-03", "2022-05-03"], S],
            ],
        },
        {
            "key": "CVE-2021-0002",
            "domain": "cyber",
            "kind": "cve-other",
            "split": "dev",
            "regression": False,
            "facts": [
                ["published", ["CVE-2021-0002", "2021-06-01"], S],
                ["cvss", ["CVE-2021-0002", 5.3], S],
                ["not_in_kev", ["CVE-2021-0002"], S],
            ],
        },
    ],
}


def run(fn, stdin_obj, **kw):
    out = io.StringIO()
    with patch("sys.stdin", io.StringIO(json.dumps(stdin_obj))), redirect_stdout(out):
        rc = fn(Namespace(**kw))
    return rc, out.getvalue()


def main():
    # 1. Splits.
    check(
        "1a. split is a function of the key",
        ev.split_of("CVE-2019-1234"),
        ev.split_of("CVE-2019-1234"),
    )
    check(
        "1b. contaminated subjects are dev-only", {ev.split_of(k) for k in ev.CONTAMINATED}, {"dev"}
    )
    keys = [f"CVE-2019-{i:04d}" for i in range(2000)]
    share = sum(ev.split_of(k) == "test" for k in keys) / len(keys)
    check("1c. about 30% of keys land in test", 0.25 < share < 0.35)

    with tempfile.TemporaryDirectory() as d:
        ph = Path(d) / "phrasings.json"
        ph.write_text(json.dumps(PHRASINGS))
        rc, out = run(ev.build, SUBJECTS, phrasings=str(ph), seed=3)
        cases = json.loads(out)
        check("2a. build runs", rc, 0)
        answers = cases["answers"]
        check(
            "2b. clean, seeded, and (with a decoy) scoped answers",
            {a["variant"] for a in answers},
            {"clean", "seeded", "scoped"},
        )
        sents = [s for a in answers for s in a["sentences"]]
        falses = [s for s in sents if not s["truth"]]
        check("2c. seeded answers carry errors", len(falses) > 0)
        check("2d. every sentence has an oracle claim", all("claim" in s for s in sents))
        changed = all(
            s["mutation"] in ("invented_event", "kev_flip")
            or s["claim"]["args"] != [str(v) for v in s["fact"]]
            for s in falses
        )
        check("2e. every mutation changes the fact it was made from", changed)
        check(
            "2f. answer text is its sentences",
            all(a["text"] == " ".join(s["text"] for s in a["sentences"]) for a in answers),
        )
        check(
            "2i. a subject with a decoy search gets a scoped answer",
            [(a["variant"], a.get("drop")) for a in answers if a["variant"] == "scoped"],
            [("scoped", ["lei:CHILD000000000000001"])],
        )
        absence = [s for s in sents if s["pred"] == "absent"]
        check(
            "2j. the decoy's empty search is a true absence sentence",
            any(s["truth"] and s["fact"] == ["gleif", "Quorvex Trading Ltd"] for s in absence),
        )
        check(
            "2k. sentences starting with the source are capitalised",
            all(s["text"][0].isupper() for s in absence),
        )
        check(
            "2g. build is deterministic", run(ev.build, SUBJECTS, phrasings=str(ph), seed=3)[1], out
        )
        check(
            "2h. no placeholder survives rendering",
            any("{" in s["text"] for s in sents),
            False,
        )

        (Path(d) / "cases.json").write_text(out)
        (Path(d) / "subjects.json").write_text(json.dumps(SUBJECTS))
        rc, ex = run(ev.oracle, cases)
        (Path(d) / "ex.json").write_text(ex)
        rc, report = run(
            ev.score,
            {},
            cases=str(Path(d) / "cases.json"),
            subjects=str(Path(d) / "subjects.json"),
            extractions=str(Path(d) / "ex.json"),
            split="dev",
            ablations=True,
            detail=False,
            include_regression=False,
            show_misses=10,
        )
        check("3a. score runs on oracle claims", rc, 0)
        base = report.split("== no_reading_guard ==")[0]
        print(base)
        check(
            "3b. with a perfect translation every error is caught",
            bool(re.search(r"catch rate \(false sentences flagged\)\s+100\.0%", base)),
        )
        check(
            "3c. ...and no true sentence is flagged",
            bool(re.search(r"false-alarm rate \(true sentences flagged\)\s+0\.0%", base)),
        )
        check(
            "3d. ...and none endorsed",
            bool(re.search(r"false sentences PROVED \(endorsed errors\)\s+0\.0%", base)),
        )
        check("3e. every ablation is reported", all(f"== {x} ==" in report for x in ev.ABLATIONS))

    # 4. Wilson interval sanity.
    p, lo, hi = ev.wilson(8, 10)
    check("4a. wilson brackets the estimate", lo < p < hi and 0.4 < lo < 0.5 and 0.9 < hi < 0.97)
    check(
        "4b. renderer never leaves a placeholder",
        "{"
        in ev.Renderer(PHRASINGS, random.Random(1), {}).sentence(
            "created", {"id": "X", "date": "2001-02-03"}
        ),
        False,
    )

    raise SystemExit(summary())


main()
