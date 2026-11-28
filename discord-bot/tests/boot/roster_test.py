"""The congress-legislators roster as a name index: current members first, former members
without a state, nicknames, the roster's own FEC ids, and a plain answer for a name no
member ever had (shapes from legislators-current/historical.json)."""

from _check import check, summary  # noqa: E402
import os

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from app import roster  # noqa: E402


def person(bioguide, first, last, terms, fec=(), official=None, nickname=None, middle=None):
    name = {"first": first, "last": last}
    if official:
        name["official_full"] = official
    if nickname:
        name["nickname"] = nickname
    if middle:
        name["middle"] = middle
    return {"id": {"bioguide": bioguide, "fec": list(fec)}, "name": name, "terms": terms}


rep = lambda st, s, e, d=1: {
    "type": "rep",
    "start": f"{s}-01-03",
    "end": f"{e}-01-03",
    "state": st,
    "district": d,
}  # noqa: E731
sen = lambda st, s, e: {"type": "sen", "start": f"{s}-01-03", "end": f"{e}-01-03", "state": st}  # noqa: E731
CURRENT = [
    person(
        "T000463",
        "Michael",
        "Turner",
        [rep("OH", 2003, 2027, 10)],
        ["H2OH03067"],
        "Michael R. Turner",
        middle="R.",
    ),
    person(
        "F000450", "Virginia", "Foxx", [rep("NC", 2005, 2027, 5)], ["H4NC05146"], "Virginia Foxx"
    ),
    person("Y000064", "Todd", "Young", [sen("IN", 2017, 2029)], ["S6IN00191"], "Todd Young"),
    person("K000397", "Young", "Kim", [rep("CA", 2021, 2027, 40)], ["H8CA39240"], "Young Kim"),
]
HISTORICAL = [
    person("I000024", "James", "Inhofe", [sen("OK", 1994, 2023)], ["S4OK00083"], "James M. Inhofe"),
    person("R000354", "Tommy", "Robinson", [rep("AR", 1985, 1991, 2)], (), "Tommy F. Robinson"),
    person("T000423", "James", "Turner", [rep("NY", 1837, 1839)]),
]
idx = roster.build(CURRENT, HISTORICAL)
ids = lambda people: [p.bioguide for p in people]  # noqa: E731

check("surname finds the current member", ids(idx.search("Turner")), ["T000463", "T000423"])
check("current members come first", idx.search("Turner")[0].current, True)
check("a nickname finds the formal name", ids(idx.search("Mike Turner")), ["T000463"])
check("the roster's own FEC ids", idx.search("Virginia Foxx")[0].fec, ("H4NC05146",))
check(
    "'Young' is a surname match, not Young Kim's given name", ids(idx.search("Young")), ["Y000064"]
)
check("a former member without a state", ids(idx.search("Inhofe")), ["I000024"])
check("state narrows", ids(idx.search("Turner", state="NY")), ["T000423"])
check("chamber narrows", ids(idx.search("Turner", chamber="senate")), [])
check("current-only leaves the former out", ids(idx.search("Inhofe", current=True)), [])
check("titles are ignored", ids(idx.search("Rep. Foxx")), ["F000450"])
check("a name no member had matches no one", ids(idx.search("Calvert Campbell")), [])
check("a near miss is suggested", [p.bioguide for p in idx.suggest("Virginia Fox")], ["F000450"])
check("served() reads", idx.search("Inhofe")[0].served(), "Senate OK 1994–2023")
raise SystemExit(summary())
