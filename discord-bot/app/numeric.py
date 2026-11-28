"""The numeric slice: a number as the sentence wrote it, against a recorded value.

A sentence states a number with a precision ("$1.2B" is to a tenth of a billion, "9.8" to
a tenth) and sometimes a modifier ("about", "over", "under"). The translation step hands
the checker a bare number, so the precision and the modifier are read here from the
sentence, turned into constraints on the recorded value, and decided by Z3. The solver is
exact arithmetic over rationals; the point of a constraint language is that sums, unit
conversions and ranges slot in beside the interval later without another comparison rule.

`fits(kind, claimed, value, sentence)` is None when the sentence has no literal close to
the claimed number (the kind's own tolerance then applies), else whether the recorded
value satisfies what the sentence wrote.

A value may be DERIVED from several recorded facts (`Derived`): the sum of the amounts of
the awards in a period, how many trades met a qualifier, the change between two closes.
The derivation is then one more constraint in the same solver (`v == a + b + c`, or
`v == (new - old) / old`), decided together with the literal's precision and modifier:
"about $4M across its awards" is one question, not an arithmetic step and then a
comparison.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from fractions import Fraction

try:
    import z3
except ImportError:  # pragma: no cover - the image installs it; a dev box may not
    z3 = None

_SCALE = {
    "k": 1e3,
    "thousand": 1e3,
    "m": 1e6,
    "mn": 1e6,
    "million": 1e6,
    "b": 1e9,
    "bn": 1e9,
    "billion": 1e9,
    "t": 1e12,
    "trillion": 1e12,
}
_SCALED = frozenset({"money", "signed_money", "count", "quantity"})
# Kinds a percent literal is a value of: a probability ("76%" is 0.76) and a change ("rose
# 5.6%" is 0.056, "fell 5.6%" is -0.056).
_PERCENT = frozenset({"probability", "change"})
# Words before a percent that make a change a fall.
_FALL = re.compile(
    r"\b(?:fell|fall|falling|dropped|drop|declined|decline|down|lost|lower|slid|slipped|"
    r"decreased|decrease|shed|retreated|tumbled|sank|off)\b",
    re.I,
)
_LITERAL = re.compile(
    r"(?<![\w.])(-?\d{1,3}(?:,\d{3})+|-?\d+)(\.\d+)?\s*"
    r"(%|k\b|thousand\b|mn?\b|million\b|bn?\b|billion\b|t\b|trillion\b)?",
    re.I,
)
# What the three words before a number may say about it.
_APPROX = re.compile(
    r"\b(?:about|around|roughly|approximately|approx\.?|some|nearly|almost|close to|near|"
    r"circa|est\.?|estimated|or so)\b|[~≈]",
    re.I,
)
_LOWER = re.compile(
    r"\b(?:over|more than|above|at least|upwards of|exceed(?:s|ed|ing)?|no less than)\b", re.I
)
_UPPER = re.compile(r"\b(?:under|less than|below|at most|up to|within)\b", re.I)
# "adds up to $144,000" states a total, not a ceiling: "up to" after a summing verb is no bound.
_SUM_IDIOM = re.compile(
    r"\b(?:add(?:s|ed|ing)?|sum(?:s|med|ming)?|total(?:s|led|ling|ed)?|come|comes|came|"
    r"amount(?:s|ed|ing)?)\s+up to$",
    re.I,
)
# A negated modifier ("not more than", "no less than") reverses its sense; the sentence is
# then left to the kind's strict rule rather than read the wrong way round.
_NEGATED = re.compile(r"\b(?:not|never|no|nor)\b|n't\b", re.I)


@dataclass(frozen=True)
class Literal:
    """A number as written: its value, the half-width its precision implies, and whether
    it is a bound rather than a point."""

    value: float
    half: float
    lower: bool = False  # "over X": the value is at least X
    upper: bool = False  # "under X": the value is at most X
    approx: bool = False

    def constraints(self, v):
        """Z3 constraints on `v` for this literal. Approximation widens the interval to
        five percent of the value when the written precision is tighter."""
        half = max(self.half, 0.05 * abs(self.value)) if self.approx else self.half
        # A bound is the number itself ("over 9" is at least 9), with only float slack.
        slack = 1e-9 * max(abs(self.value), 1.0)
        if self.lower:
            return [v >= z3.RealVal(repr(self.value - slack))]
        if self.upper:
            return [v <= z3.RealVal(repr(self.value + slack))]
        lo, hi = self.value - half - slack, self.value + half + slack
        return [v >= z3.RealVal(repr(lo)), v <= z3.RealVal(repr(hi))]


@dataclass(frozen=True)
class Range:
    """A number stated as a range ("between 9 and 12", "$1.1M to $1.3M"): the translation
    step writes it `lo-hi`; the recorded value must lie between the endpoints, each read with
    the precision it was written with."""

    lo: float
    hi: float

    def __post_init__(self):
        if self.lo > self.hi:
            raise ValueError(f"range {self.lo}-{self.hi} is reversed")

    def __str__(self) -> str:
        return f"{self.lo:g}-{self.hi:g}"


@dataclass(frozen=True)
class Derived:
    """A value computed from recorded parts: `sum` of them, their `count`, or the `change`
    from the first to the second ((new - old) / old). Equal derivations are one fact."""

    op: str  # sum | count | change
    parts: tuple[float, ...]

    def __post_init__(self):
        if self.op not in ("sum", "count", "change") or (
            self.op == "change" and (len(self.parts) != 2 or self.parts[0] == 0)
        ):
            raise ValueError(f"bad derivation {self.op} over {len(self.parts)} parts")

    @property
    def value(self) -> float:
        """The derived number in exact arithmetic, as a float for the fallback rule."""
        if self.op == "count":
            return float(len(self.parts))
        exact = [Fraction(repr(p)) for p in self.parts]
        if self.op == "sum":
            return float(sum(exact))
        return float((exact[1] - exact[0]) / exact[0])

    def expr(self):
        """The Z3 term for the value, over exact rationals."""
        if self.op == "count":
            return z3.RealVal(len(self.parts))
        terms = [z3.RealVal(repr(p)) for p in self.parts]
        if self.op == "sum":
            return z3.Sum(terms) if terms else z3.RealVal(0)
        return (terms[1] - terms[0]) / terms[0]

    def __float__(self) -> float:
        return self.value

    def __str__(self) -> str:
        return f"{self.value:g}"


def literals(kind: str, sentence: str) -> list[Literal | None]:
    """Every number the sentence writes, read for `kind` (a percent is a probability)."""
    out: list[Literal | None] = []
    for m in _LITERAL.finditer(sentence):
        whole, frac, unit = (
            m.group(1).replace(",", ""),
            m.group(2) or "",
            (m.group(3) or "").lower(),
        )
        value = float(whole + frac)
        scale = 1.0
        if unit == "%":
            if kind not in _PERCENT:
                continue
            scale = 0.01
        elif unit:
            if kind not in _SCALED:
                continue
            scale = _SCALE[unit]
        places = len(frac) - 1 if frac else 0
        # The modifier must stand directly before the number (a currency mark may sit
        # between), within the three words before it.
        words = sentence[: m.start()].split()
        before = re.sub(r"[\s$€£¥₹]+$", "", " ".join(words[-3:]))
        # One word more, for the verb that makes "up to" a total rather than a ceiling.
        wider = re.sub(r"[\s$€£¥₹]+$", "", " ".join(words[-4:]))
        after = sentence[m.end() : m.end() + 1]
        if _NEGATED.search(before):
            out.append(None)
            continue
        # A change written as a fall is negative, whatever sign the digits carry.
        if kind == "change" and unit == "%" and _FALL.search(before) and value > 0:
            value = -value
        out.append(
            Literal(
                value * scale,
                0.5 * 10**-places * scale,
                lower=_tail(_LOWER, before) or after == "+",
                upper=_tail(_UPPER, before) and not _SUM_IDIOM.search(wider),
                approx=_tail(_APPROX, before),
            )
        )
    return out


def _tail(pattern: re.Pattern, before: str) -> bool:
    """Whether `before` ends with the modifier (an optional article between)."""
    m = pattern.search(before)
    return m is not None and re.fullmatch(r"\s*(?:an?\s+|the\s+)?", before[m.end() :]) is not None


def _near(found: list[Literal], claimed: float) -> Literal | None:
    """The literal that is the claimed number (within 1%), or None: a literal that differs
    is a translator miscopy, left to the kind's strict rule."""
    scale = max(abs(claimed), 1e-9)
    near = [lit for lit in found if abs(lit.value - claimed) / max(scale, abs(lit.value)) <= 0.01]
    return min(near, key=lambda lit: abs(lit.value - claimed)) if near else None


def _value_term(value: float | Derived):
    return value.expr() if isinstance(value, Derived) else z3.RealVal(repr(float(value)))


def fits(kind: str, claimed: float | Range, value: float | Derived, sentence: str) -> bool | None:
    """Whether `value` (recorded, or derived from recorded parts) satisfies the number the
    sentence wrote for `claimed`: a point with its precision and modifier, or a range whose
    endpoints the sentence wrote."""
    if z3 is None:
        return None
    found = literals(kind, sentence)
    if isinstance(claimed, Range):
        if any(lit is None for lit in found):
            return None
        written = [lit for lit in found if lit is not None]
        lo, hi = _near(written, claimed.lo), _near(written, claimed.hi)
        if lo is None or hi is None:
            return None
        v = z3.Real("v")
        solver = z3.Solver()
        solver.add(v == _value_term(value))
        slack = 1e-9 * max(abs(hi.value), 1.0)
        solver.add(v >= z3.RealVal(repr(lo.value - lo.half - slack)))
        solver.add(v <= z3.RealVal(repr(hi.value + hi.half + slack)))
        return solver.check() == z3.sat
    # A change the translator signed from the verb ("fell 5.6%" as -0.056) where the
    # literal reader saw no fall word: the literal is the claim's magnitude, mirrored.
    if kind == "change" and claimed < 0:
        found = [
            lit
            if lit is None or lit.value <= 0
            else Literal(-lit.value, lit.half, lit.upper, lit.lower, lit.approx)
            for lit in found
        ]
    if any(lit is None for lit in found):
        return None  # a negated modifier in the sentence: the strict rule decides
    # The literal must be the claimed number itself (the translation step normalizes
    # "1.2B" to 1200000000); a literal that differs is a miscopy, which the kind's own
    # rule judges against the claimed value.
    lit = _near([lit for lit in found if lit is not None], claimed)
    if lit is None:
        return None
    v = z3.Real("v")
    solver = z3.Solver()
    solver.add(v == _value_term(value))
    solver.add(*lit.constraints(v))
    return solver.check() == z3.sat


def interval(
    kind: str, claimed: float | Range, sentence: str
) -> tuple[Fraction | None, Fraction | None]:
    """The values the sentence's number admits, exactly, read as `fits` reads it: a point
    widened by its written precision (five percent when approximate), a bound open on one
    side (None), or a range. A literal that cannot be found leaves the claimed value itself."""

    def q(x: float) -> Fraction:
        return Fraction(repr(float(x)))

    found = literals(kind, sentence)
    written = [lit for lit in found if lit is not None]
    if isinstance(claimed, Range):
        lo = hi = None
        if all(lit is not None for lit in found):
            lo, hi = _near(written, claimed.lo), _near(written, claimed.hi)
        if lo is None or hi is None:
            return q(claimed.lo), q(claimed.hi)
        return q(lo.value) - q(lo.half), q(hi.value) + q(hi.half)
    lit = None
    if all(x is not None for x in found):
        lit = _near(written, claimed)
    if lit is None:
        return q(claimed), q(claimed)
    if lit.lower:
        return q(lit.value), None
    if lit.upper:
        return None, q(lit.value)
    half = max(lit.half, 0.05 * abs(lit.value)) if lit.approx else lit.half
    return q(lit.value) - q(half), q(lit.value) + q(half)


def compare(
    claim: tuple[Fraction | None, Fraction | None], lo: Fraction, hi: Fraction | None
) -> str:
    """How a claimed interval stands to a derived range [lo, hi] (hi None: unbounded), in
    exact arithmetic (design §4.1): `inside` (the whole range is in the claim), `disjoint`
    (no overlap, the range bounded), `below_floor` (the claim is under lo) or `overlap`."""
    c_lo, c_hi = claim
    if hi is not None and (c_lo is None or c_lo <= lo) and (c_hi is None or hi <= c_hi):
        return "inside"
    below = c_hi is not None and c_hi < lo
    if hi is not None and (below or (c_lo is not None and c_lo > hi)):
        return "disjoint"
    return "below_floor" if below else "overlap"
