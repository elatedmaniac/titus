"""Claims first, verify-then-render: a draft whose claims fail is rendered again from its
verdicts and checked again; the revision is kept only when it fails fewer claims and
contradicts nothing new, and the footer says the answer was revised."""

from __future__ import annotations

from _check import check, summary  # noqa: E402

import asyncio
import sys

from app import reasoning as r


RESEARCH = r.Research([("cvss", ("CVE-2023-4966", 9.4), "S1 threat_lookup(query=CVE-2023-4966)")])
DRAFT = "CVE-2023-4966 has a CVSS score of 7.5. It is a serious issue."
GOOD = "CVE-2023-4966 has a CVSS score of 9.4. It is a serious issue."
WORSE = "CVE-2023-4966 has a CVSS score of 7.5. Its EPSS is 0.9."


def claim(text: str) -> r.Claim:
    score = 9.4 if "9.4" in text else 7.5
    return r.Claim(
        sentence=text.split(". ")[0] + ".", predicate="cvss", args=["CVE-2023-4966", score]
    )


class Model:
    """Translates by reading the score from the text; revises to a scripted text.
    `slow` makes the revision outlast its budget; `break_second` makes the second
    translation fail."""

    def __init__(self, revision: str | None, fail=False, slow=False, break_second=False):
        self.revision, self.fail, self.slow, self.break_second = revision, fail, slow, break_second
        self.calls = []

    async def structured_output(self, schema, prompt, system_prompt=None):
        text = prompt[0]["content"][0]["text"]
        self.calls.append(schema.__name__)
        if schema is r.Revision:
            if self.fail:
                raise RuntimeError("model down")
            if self.slow:
                await asyncio.sleep(5)
            yield {"output": r.Revision(text=self.revision) if self.revision else None}
            return
        if self.break_second and self.calls.count("Claims") > 1:
            raise RuntimeError("translation down")
        body = text.split("Answer to translate:\n\n", 1)[-1]
        claims = [claim(body)] if "CVSS" in body else []
        if "EPSS" in body:
            claims.append(
                r.Claim(sentence="Its EPSS is 0.9.", predicate="epss", args=["CVE-2023-4966", 0.9])
            )
        yield {"output": r.Claims(claims=[r.typed(c) for c in claims])}


async def main() -> int:
    print("claims first: verify, then render\n")
    model = Model(GOOD)
    text, results = await r.review(DRAFT, RESEARCH, model)
    check(
        "1. the revision replaces the contradicted value and is kept", text.startswith(GOOD), True
    )
    check("1b. its claims are proved", [x.verdict for x in results], ["proved"])
    check(
        "1c. the footer says the answer was revised from a draft with one failed claim",
        "✍️ revised from a draft with 1 failed claim" in text and "1 proved" in text,
        True,
    )
    check("1d. translate, revise, translate", model.calls, ["Claims", "Revision", "Claims"])
    check(
        "1e. the harness record",
        r.last_review,
        {"before": (1, 0), "after": (0, 0), "revised": True, "feedback": False},
    )

    model = Model(WORSE)
    text, results = await r.review(DRAFT, RESEARCH, model)
    check(
        "2. a revision that fails as many claims is not kept; the draft and its footer stand",
        text.startswith(DRAFT) and "⚠️ 1 contradicted" in text and "revised" not in text,
        True,
    )

    model = Model(None, fail=True)
    text, results = await r.review(DRAFT, RESEARCH, model)
    check(
        "3. a model failure during revision leaves the draft, footer intact",
        text.startswith(DRAFT) and "⚠️ 1 contradicted" in text,
        True,
    )

    model = Model(GOOD)
    text, results = await r.review(DRAFT, RESEARCH, model, revise_failed=False)
    check(
        "4. revision off: one translation, the draft stands",
        (model.calls, text.startswith(DRAFT)),
        (["Claims"], True),
    )

    model = Model(GOOD)
    text, results = await r.review(GOOD, RESEARCH, model)
    check(
        "5. a draft with nothing failed is never revised",
        (model.calls, "revised" in text),
        (["Claims"], False),
    )

    model = Model(GOOD, slow=True)
    text, results = await r.review(DRAFT, RESEARCH, model, revise_seconds=0.2)
    check(
        "6. a revision past its budget is dropped; the draft keeps its footer",
        text.startswith(DRAFT) and "⚠️ 1 contradicted" in text,
        True,
    )
    model = Model(GOOD, break_second=True)
    text, results = await r.review(DRAFT, RESEARCH, model)
    check(
        "7. a revision whose translation failed is never kept (nothing was verified)",
        text.startswith(DRAFT) and "⚠️ 1 contradicted" in text,
        True,
    )
    model = Model("It is a serious issue.")
    text, results = await r.review(DRAFT, RESEARCH, model)
    check(
        "8. a revision that drops the claim instead of correcting it is not kept",
        text.startswith(DRAFT) and "⚠️ 1 contradicted" in text,
        True,
    )

    return summary()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
