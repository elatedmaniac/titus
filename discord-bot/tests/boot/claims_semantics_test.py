"""The check of an answer's claims against tool facts: the brief, corruption (companies,
money, leaks) and cyber (CVE, KEV, ATT&CK) claims, typed values, the reading guard, the footer,
absence claims, roles and polarity, faithful translation. The engine bridge is
reasoning_engine_test; what each tool records is contracts_test; the rules themselves are
reasoner/main_test.go."""

from _check import check, summary  # noqa: E402

import asyncio
import os

os.environ.setdefault("DISCORD_MODEL_API_KEY", "unused")

from unittest.mock import patch  # noqa: E402


from app import kinds, reasoning, toolauthz, tools  # noqa: E402

toolauthz.load_policy()


MSFT, KING, KING_MT = (
    "lei:INR2EJN1ERAN0W5ZP974",
    "lei:KINGPARENT0000000001",
    "lei:KINGMALTA00000000001",
)
FACTS = [
    # corruption: a GLEIF chain, a federal award, an offshore match
    ("name", (MSFT, "MICROSOFT CORPORATION"), "S1 lei_lookup(query=microsoft)"),
    ("name", (KING, "King Digital Entertainment Limited"), "S2 lei_lookup(lei=KING)"),
    ("name", (KING_MT, "King.com Limited"), "S2 lei_lookup(lei=KING)"),
    ("direct_parent", (KING_MT, KING), "S2 lei_lookup(lei=KING)"),
    ("direct_parent", (KING, MSFT), "S3 lei_lookup(lei=KINGP)"),
    ("ultimate_parent", (KING_MT, MSFT), "S2 lei_lookup(lei=KING)"),
    ("jurisdiction", (KING_MT, "MT"), "S2 lei_lookup(lei=KING)"),
    ("created", (KING_MT, "2007-03-14"), "S2 lei_lookup(lei=KING)"),
    ("name", ("uei:MSFTUEI", "MICROSOFT CORPORATION"), "S4 federal_awards(recipient=microsoft)"),
    (
        "award",
        ("award:CONT_1", "uei:MSFTUEI", 480000000.0, "Department of Defense", "2023-06-01"),
        "S4 federal_awards(recipient=microsoft)",
    ),
    ("leak_match", ("uei:MSFTUEI", "icij:80012345", "family"), "S5 offshore_contractors()"),
    ("leak_match", ("uei:OTHER", "icij:80099999", "medium"), "S5 offshore_contractors()"),
    # cyber: one CVE in KEV, one not, an ATT&CK technique
    ("published", ("CVE-2023-4966", "2023-10-10"), "S6 threat_lookup(query=CVE-2023-4966)"),
    ("cvss", ("CVE-2023-4966", 9.4), "S6 threat_lookup(query=CVE-2023-4966)"),
    ("severity", ("CVE-2023-4966", "CRITICAL"), "S6 threat_lookup(query=CVE-2023-4966)"),
    ("kev", ("CVE-2023-4966", "2023-10-18", "2023-11-08"), "S6 threat_lookup(query=CVE-2023-4966)"),
    ("ransomware_use", ("CVE-2023-4966", "Known"), "S6 threat_lookup(query=CVE-2023-4966)"),
    (
        "affects",
        ("CVE-2023-4966", "citrix", "netscaler_adc"),
        "S6 threat_lookup(query=CVE-2023-4966)",
    ),
    ("published", ("CVE-2024-0001", "2024-01-02"), "S7 threat_lookup(query=CVE-2024-0001)"),
    ("cvss", ("CVE-2024-0001", 5.3), "S7 threat_lookup(query=CVE-2024-0001)"),
    ("not_in_kev", ("CVE-2024-0001",), "S7 threat_lookup(query=CVE-2024-0001)"),
    ("attack_object", ("T1190", "attack-pattern"), "S8 threat_lookup(query=T1190)"),
    ("name", ("T1190", "Exploit Public-Facing Application"), "S8 threat_lookup(query=T1190)"),
    ("tactic", ("T1190", "initial-access"), "S8 threat_lookup(query=T1190)"),
]
RESEARCH = reasoning.Research(FACTS)


def claim(sentence, pred, *args):
    return reasoning.Claim(sentence=sentence, predicate=pred, args=list(args))


def verdicts(claims):
    return [r.verdict for r in reasoning.check(RESEARCH, claims)]


def verdicts_of(research, claims):
    return [r.verdict for r in reasoning.check(research, claims)]


def main():
    # 2. The brief: premises with sources, derivations, conflicts.
    b = reasoning.brief(RESEARCH)
    check("2a. premises cite their call", "S2 lei_lookup(lei=KING)" in b)
    check(
        "2b. ownership chain derived from two GLEIF facts",
        "owned_by(lei:KINGMALTA00000000001, lei:INR2EJN1ERAN0W5ZP974)" in b,
    )
    check("2c. family match is a lead; medium is not", "contractor_in_leaks(uei:MSFTUEI" in b)
    check("2d. ...medium match not promoted", "contractor_in_leaks(uei:OTHER" in b, False)
    check("2e. KEV-listed, CVSS 9.4 => urgent", "urgent(CVE-2023-4966)" in b)
    check("2f. not in KEV is not exploited", "exploited(CVE-2024-0001)" in b, False)
    check("2g. no conflicts in consistent sources", "none found" in b)
    check("2h. names resolved for the reader", "lei:KINGMALTA00000000001 = King.com Limited" in b)
    check("2i. says what it does not establish", "acquisitions" in b)

    bad = reasoning.Research(
        FACTS
        + [
            ("ultimate_parent", (KING_MT, "lei:ACTIVISION0000000001"), "S9 lei_lookup(x)"),
            ("kev", ("CVE-2024-0001", "2023-12-01", "2024-01-01"), "S10 threat_lookup(y)"),
            ("inactivated", (KING_MT, "2001-01-01"), "S11 offshore_node(z)"),
        ]
    )
    b = reasoning.brief(bad)
    check("2j. conflict: two ultimate parents", "two ultimate parents" in b)
    check("2k. conflict: KEV listed and not listed", "KEV listed and not listed" in b)
    check("2l. conflict: in KEV before publication", "in KEV before publication" in b)
    check("2m. conflict: inactivated before created", "inactivated before created" in b)
    check(
        "2n. empty research says which tools record",
        "lei_lookup" in reasoning.brief(reasoning.Research([])),
    )

    # 3. Corruption claims.
    king = "Microsoft acquired King.com in 2007, and it is incorporated in Malta (MT)."
    check(
        "3a. the King.com slip: an acquisition no tool records is unsupported",
        verdicts([claim(king, "acquired", "Microsoft", "King.com", "2007")]),
        ["unsupported"],
    )
    check(
        "3b. a mistranslation (acquisition as creation) is caught by the sentence guard",
        verdicts([claim("Microsoft acquired King.com in 2007.", "created", "King.com", "2007")]),
        ["mistranslated"],
    )
    check(
        "3c. incorporation year proved by name, via its date",
        verdicts([claim("King.com was incorporated in 2007.", "created", "King.com", "2007")]),
        ["proved"],
    )
    check(
        "3d. a wrong incorporation year is contradicted",
        verdicts([claim("King.com was incorporated in 2009.", "created", "King.com", "2009")]),
        ["contradicted"],
    )
    check(
        "3e. ownership through a chain is proved by rule",
        verdicts(
            [claim("King.com is owned by Microsoft.", "owned_by", "King.com Limited", "Microsoft")]
        ),
        ["proved"],
    )
    check(
        "3f. a different ultimate parent is contradicted",
        verdicts(
            [claim("King.com's parent is Activision.", "ultimate_parent", "King.com", "Activision")]
        ),
        ["contradicted"],
    )
    check(
        "3g. award amount within rounding, by agency",
        verdicts(
            [
                claim(
                    "Microsoft received a $480 million contract from the Department of Defense.",
                    "award",
                    "_",
                    "Microsoft",
                    "$480 million",
                    "Department of Defense",
                    "_",
                )
            ]
        ),
        ["proved"],
    )
    check(
        "3h. a medium name match is not 'in the leaks'",
        verdicts([claim("OTHER appears in the leaks.", "contractor_in_leaks", "uei:OTHER", "_")]),
        ["unsupported"],
    )

    check(
        "3i. arguments written as the answer writes them still match",
        verdicts(
            [
                claim(
                    "Microsoft (LEI INR2EJN1ERAN0W5ZP974) is the ultimate parent of King.com.",
                    "ultimate_parent",
                    "King.com Limited (Malta)",
                    "Microsoft Corporation (LEI INR2EJN1ERAN0W5ZP974)",
                ),
                claim(
                    "Incorporated: 2007-03-14 in Malta.",
                    "created",
                    "King.com Limited",
                    "2007-03-14 in Malta",
                ),
            ]
        ),
        ["proved", "proved"],
    )

    check(
        "3j. a country name matches GLEIF's ISO code; a wrong one is contradicted",
        verdicts(
            [
                claim("Incorporated in Malta.", "jurisdiction", "King.com Limited", "Malta"),
                claim("Incorporated in Cyprus.", "jurisdiction", "King.com Limited", "Cyprus"),
            ]
        ),
        ["proved", "contradicted"],
    )

    # 4. Cyber claims.
    check(
        "4a. KEV listing means exploited (derived)",
        verdicts([claim("CVE-2023-4966 is exploited in the wild.", "exploited", "CVE-2023-4966")]),
        ["proved"],
    )
    check(
        "4b. claiming KEV lists a CVE it does not is contradicted",
        verdicts([claim("CVE-2024-0001 is in CISA KEV.", "kev", "CVE-2024-0001", "_", "_")]),
        ["contradicted"],
    )
    check(
        "4c. exploitation of a non-KEV CVE is unsupported, not false",
        verdicts([claim("CVE-2024-0001 is being exploited.", "exploited", "CVE-2024-0001")]),
        ["unsupported"],
    )
    check(
        "4d. a wrong CVSS score is contradicted",
        verdicts([claim("It has a CVSS score of 9.8.", "cvss", "CVE-2023-4966", "9.8")]),
        ["contradicted"],
    )
    check(
        "4d1. a score written with its label matches",
        verdicts(
            [claim("CVSS: 9.4 CRITICAL", "cvss", "CVE-2023-4966 (Citrix Bleed)", "9.4 CRITICAL")]
        ),
        ["proved"],
    )
    check(
        "4e. ransomware use and tactic by name",
        verdicts(
            [
                claim(
                    "KEV notes known ransomware use.", "ransomware_use", "CVE-2023-4966", "Known"
                ),
                claim(
                    "Exploit Public-Facing Application serves the initial-access tactic.",
                    "tactic",
                    "Exploit Public-Facing Application",
                    "initial-access",
                ),
            ]
        ),
        ["proved", "proved"],
    )
    check(
        "4f. an unknown predicate is mistranslated, never proved",
        verdicts([claim("Citrix was hacked by APT29.", "hacked_by", "citrix", "APT29")]),
        ["mistranslated"],
    )

    # 4g-4m. Values are read by their kind before they are compared (the typed fact model).
    check(
        "4g. a value that is not a score is mistranslated, never contradicted",
        verdicts([claim("It scores 9.8.", "cvss", "CVE-2023-4966", "]} , {")]),
        ["mistranslated"],
    )
    check(
        "4h. a claim that leaves out the value it is about is mistranslated, never proved",
        verdicts([claim("It has a CVSS score of 7.5.", "cvss", "CVE-2023-4966", None)]),
        ["mistranslated"],
    )
    check(
        "4i. optional arguments left null still prove the listing",
        verdicts([claim("CVE-2023-4966 is in CISA KEV.", "kev", "CVE-2023-4966", None, None)]),
        ["proved"],
    )
    check(
        "4j. out of range or ambiguous numbers are mistranslated",
        verdicts(
            [
                claim("It scores 94 under CVSS.", "cvss", "CVE-2023-4966", "94"),
                claim("CVSS 3.1 base score 9.4.", "cvss", "CVE-2023-4966", "CVSS 3.1 score 9.4"),
            ]
        ),
        ["mistranslated", "mistranslated"],
    )
    check(
        "4k. typed numbers compare as numbers",
        verdicts(
            [
                claim("It scores 9.4 under CVSS.", "cvss", "CVE-2023-4966", 9.4),
                claim("It scores 9.8 under CVSS.", "cvss", "CVE-2023-4966", 9.8),
            ]
        ),
        ["proved", "contradicted"],
    )
    check(
        "4l. a date with digits left over does not read as its year",
        verdicts(
            [
                claim(
                    "King.com was incorporated on March 15, 2007.",
                    "created",
                    "King.com",
                    "March 15, 2007",
                )
            ]
        ),
        ["mistranslated"],
    )
    check(
        "4m. severity NONE is a value; null is not",
        [reasoning._read("severity", "none"), reasoning._read("severity", None)],
        [("NONE", None), (None, None)],
    )

    # 4n-4t. The reading guard: a claim is rejected on evidence of another reading, never
    # for wording its predicate's cue words do not list.
    check(
        "4n. a paraphrase with none of the predicate's cue words is still read",
        verdicts(
            [
                claim(
                    "King.com Limited sits directly beneath King Digital Entertainment.",
                    "direct_parent",
                    "King.com Limited",
                    "King Digital Entertainment",
                ),
                claim(
                    "Organizations running citrix netscaler_adc are exposed to CVE-2023-4966.",
                    "affects",
                    "CVE-2023-4966",
                    "citrix",
                    "netscaler_adc",
                ),
            ]
        ),
        ["proved", "proved"],
    )
    check(
        "4o. a denial translated to a rival positive is checked as the denial: here, contradicted",
        verdicts(
            [
                claim(
                    "No known exploitation of CVE-2023-4966 has been reported.",
                    "ransomware_use",
                    "CVE-2023-4966",
                    "Known",
                )
            ]
        ),
        ["contradicted"],
    )
    check(
        "4o'. a sentence that cues another predicate and not this one is mistranslated",
        verdicts(
            [
                claim(
                    "CVE-2023-4966 is rated critical.",
                    "ransomware_use",
                    "CVE-2023-4966",
                    "Known",
                )
            ]
        ),
        ["mistranslated"],
    )
    check(
        "4p. a rival must be able to hold the claim's values (a place is no creation date)",
        verdicts(
            [claim("King.com was set up as a Malta company.", "jurisdiction", "King.com", "Malta")]
        ),
        ["proved"],
    )
    check(
        "4q. naming the source is no rival reading",
        verdicts(
            [
                claim(
                    "King.com has existed since 2007, according to the leak data.",
                    "created",
                    "King.com",
                    "2007",
                )
            ]
        ),
        ["proved"],
    )
    check(
        "4r. a predicate a rule derives is no rival (KEV listing -> exploited)",
        verdicts([claim("CVE-2023-4966 is a KEV-listed flaw.", "exploited", "CVE-2023-4966")]),
        ["proved"],
    )
    check(
        "4s. a negative claim needs a negation; it needs no topic word",
        verdicts(
            [
                claim("CVE-2024-0001 is in CISA's catalog.", "not_in_kev", "CVE-2024-0001"),
                claim(
                    "No known exploitation of CVE-2024-0001 has been reported.",
                    "not_in_kev",
                    "CVE-2024-0001",
                ),
            ]
        ),
        ["mistranslated", "proved"],
    )
    check(
        "4t. a negative predicate is a rival only where the sentence negates",
        reasoning._rival("exploited", set(), "CVE-2024-0001 is in KEV.") is None,
    )

    # 5. The footer.
    results = reasoning.check(
        RESEARCH,
        [
            claim(king, "acquired", "Microsoft", "King.com", "2007"),
            claim("King.com was incorporated in 2007.", "created", "King.com", "2007"),
            claim("It has a CVSS score of 9.8.", "cvss", "CVE-2023-4966", "9.8"),
        ],
    )
    note = reasoning.footer(results)
    check("5a. counts in one line", note.startswith(f"{reasoning.MARK} 1 proved"))
    check("5b. contradicted claim shown with the source", "cvss(CVE-2023-4966, 9.4)" in note)
    check("5c. unsupported claim shown as unverified", "unverified: “Microsoft acquired" in note)

    hedged = (
        "The tools don't establish the path. The actual acquisition (Microsoft bought King in "
        "2016 for ~$6.9B) is not in the tool results.\nKing.com was incorporated in 2007."
    )
    missed = reasoning.unclaimed(
        hedged, [claim("King.com was incorporated in 2007.", "created", "King.com", "2007")]
    )
    check(
        "5d. an untranslated deal sentence with a year is still flagged",
        [m.verdict for m in missed] == ["unsupported"] and "2016" in missed[0].claim.sentence,
    )
    check(
        "5e. one claimed twice counts once",
        reasoning.footer(results + results[:1]).count("unverified: “Microsoft acquired"),
        1,
    )

    unread = reasoning.footer(
        reasoning.check(RESEARCH, [claim("It scores 9.8.", "cvss", "CVE-2023-4966", "]} {")])
    )
    check(
        "5f. claims that could not be read are counted, not hidden", "1 could not be read" in unread
    )

    # 7. The typed fact model the translation step decodes into.
    schema = reasoning.Claims.model_json_schema()
    defs = schema["$defs"]
    check("7a. one claim type per claimable predicate", len(defs), len(reasoning.CLAIMABLE))
    nullable = all(
        {"type": "null"} in arg.get("anyOf", []) or None in arg.get("enum", [])
        for d in defs.values()
        for name, arg in d["properties"].items()
        if name not in ("sentence", "predicate")
    )
    check("7b. every argument admits null", nullable)
    stated = defs["Claim_cvss"]["properties"]["score"]["anyOf"][0]
    score = stated["anyOf"][0]
    check(
        "7c. a CVSS score is a number from 0 to 10",
        (score["type"], score["minimum"], score["maximum"]),
        ("number", 0.0, 10.0),
    )
    check(
        "7c2. ...or a range the sentence wrote, as a 'lo-hi' string",
        stated["anyOf"][1]["type"] == "string" and "-" in stated["anyOf"][1]["pattern"],
        True,
    )
    check(
        "7d. enums list null as a member",
        defs["Claim_severity"]["properties"]["level"]["enum"][-1],
        None,
    )
    back = [
        reasoning.untyped(reasoning.typed(c))
        for c in (
            claim("s", "offshore_link", "icij:1", None, "icij:2"),
            claim("s", "cvss", "CVE-2023-4966", 9.4),
        )
    ]
    check(
        "7e. typed and back is lossless, keyword fields included",
        [c.args for c in back],
        [["icij:1", None, "icij:2"], ["CVE-2023-4966", 9.4]],
    )
    check(
        "7f. the prompt shows types and optional arguments",
        "kev(cve: id or name, added?: YYYY-MM-DD, YYYY-MM or YYYY" in reasoning.EXTRACT_SYSTEM,
    )
    loose = reasoning.Claims.model_validate(
        {"claims": [{"sentence": "s", "predicate": "cvss", "cve": "C", "score": "]} {"}]}
    )
    check(
        "7g. one bad value does not fail the whole answer's parse",
        reasoning.untyped(loose.claims[0]).args,
        ["C", "]} {"],
    )

    # 8. Absence claims: only as wide as a search that was run.
    absence = reasoning.Research(
        [
            *FACTS,
            ("no_match", ("gleif", "Dot Matrix"), "S9 lei_lookup(query=Dot Matrix)"),
            ("no_match", ("offshore_leaks", "Northwind Trading"), "S10 offshore_search(…)"),
        ]
    )

    def absent(sentence, source, subject, asked=None):
        got = reasoning.check(absence, [claim(sentence, "absent", source, subject)], asked)[0]
        return got.verdict, got.because

    check(
        "8a. 'no record' of an entity the source returned is contradicted",
        absent("GLEIF has no record of King.com Limited.", "gleif", "King.com Limited")[0],
        "contradicted",
    )
    check(
        "8b. an empty search for the same name proves the absence",
        absent("GLEIF has no entity named Dot Matrix.", "gleif", "Dot Matrix Inc.")[0],
        "proved",
    )
    v, why = absent(
        "GLEIF has no entity named Dot Matrix.",
        "gleif",
        "Dot Matrix",
        asked="How much federal money has ドットマティクス株式会社 been awarded?",
    )
    check(
        "8c. ...but not when the name searched is not the one asked about",
        (v, "question does not use" in why),
        ("unsupported", True),
    )
    v, why = absent("GLEIF has no record of it.", "gleif", "ドットマティクス株式会社")
    check(
        "8d. a name never searched is unverified, saying what was",
        (v, "searched only for 'Dot Matrix'" in why),
        ("unsupported", True),
    )
    check(
        "8e. a source never searched is unverified",
        absent("EDGAR has no filer named Acme.", "sec", "Acme"),
        ("unsupported", "no search of sec is recorded"),
    )
    check(
        "8f. KEV absence: proved by a not-listed lookup, contradicted by a listing",
        [
            absent("CVE-2024-0001 is not in KEV.", "kev", "CVE-2024-0001")[0],
            absent("CVE-2023-4966 is not in KEV.", "kev", "CVE-2023-4966")[0],
        ],
        ["proved", "contradicted"],
    )
    check(
        "8g. a name the question does use is in scope",
        absent(
            "No Offshore Leaks node is named Northwind Trading.",
            "offshore_leaks",
            "Northwind Trading",
            asked="Is Northwind Trading in the Panama Papers?",
        )[0],
        "proved",
    )
    check(
        "8h. an absence claim with no source cannot be read",
        absent("It has no record of Acme.", None, "Acme")[0],
        "mistranslated",
    )
    check(
        "8l. a positive sentence is never an absence claim",
        absent("GLEIF lists Dot Matrix.", "gleif", "Dot Matrix")[0],
        "mistranslated",
    )
    check(
        "8k. the brief warns that an empty search is only that search",
        "only that THAT search came back empty" in reasoning.brief(absence, limit=200),
    )
    asyncio.run(no_match_recording())

    # 9. Kinds: one canonical form per value, read on both sides.
    check(
        "9a. a jurisdiction by formal country name is proved against the code",
        verdicts(
            [
                claim(
                    "King.com is registered in the Republic of Malta.",
                    "jurisdiction",
                    "King.com Limited",
                    "Republic of Malta",
                )
            ]
        ),
        ["proved"],
    )
    check(
        "9b. a wrong country by name is contradicted",
        verdicts(
            [
                claim(
                    "King.com is registered in Bermuda.",
                    "jurisdiction",
                    "King.com Limited",
                    "Bermuda",
                )
            ]
        ),
        ["contradicted"],
    )
    check(
        "9c. a place that is no country or region is mistranslated, never a verdict",
        verdicts(
            [
                claim(
                    "King.com is based in the Caribbean.",
                    "jurisdiction",
                    "King.com Limited",
                    "the Caribbean",
                )
            ]
        ),
        ["mistranslated"],
    )
    with reasoning.collecting() as got:
        reasoning.record("jurisdiction", "icij:1", "Barbados")
        reasoning.record("jurisdiction", "icij:2", "Undetermined")
        reasoning.record("jurisdiction", "icij:3", "USA (Delaware)")
    check(
        "9d. facts are read by kind: names become codes, non-places are not recorded",
        got,
        [("jurisdiction", ("icij:1", "BB")), ("jurisdiction", ("icij:3", "US-DE"))],
    )
    delaware = reasoning.Research(
        [("name", ("lei:DEL", "Dover Holdings"), "S"), ("jurisdiction", ("lei:DEL", "US-DE"), "S")]
    )
    check(
        "9e. a country holds for its subdivision; a different state does not",
        [
            r.verdict
            for r in reasoning.check(
                delaware,
                [
                    claim(
                        "Dover Holdings is a United States company.",
                        "jurisdiction",
                        "Dover Holdings",
                        "United States",
                    ),
                    claim(
                        "Dover Holdings is registered in Nevada.",
                        "jurisdiction",
                        "Dover Holdings",
                        "Nevada",
                    ),
                ],
            )
        ],
        ["proved", "contradicted"],
    )
    catalogue = reasoning.Research(
        [
            ("attack_object", ("TA0001", "x-mitre-tactic"), "S8"),
            ("name", ("TA0001", "Initial Access"), "S8"),
            ("alias", ("TA0001", "initial-access"), "S8"),
            ("name", ("T1190", "Exploit Public-Facing Application"), "S8"),
            ("tactic", ("T1190", "TA0001"), "S8"),
        ]
    )
    check(
        "9f. a tactic from the source's catalogue: name, shortname and id all resolve; a wrong id does not",
        [
            r.verdict
            for r in reasoning.check(
                catalogue,
                [
                    claim("T1190 serves Initial Access.", "tactic", "T1190", "Initial Access"),
                    claim("T1190 falls under initial-access.", "tactic", "T1190", "initial-access"),
                    claim("T1190 maps to TA0001.", "tactic", "T1190", "TA0001"),
                    claim("T1190 maps to TA001.", "tactic", "T1190", "TA001"),
                    claim(
                        "T1190 serves Resource Development.",
                        "tactic",
                        "T1190",
                        "Resource Development",
                    ),
                ],
            )
        ],
        ["proved", "proved", "proved", "unsupported", "unsupported"],
    )
    check(
        "9g. an older shortname fact still meets the name as written (hyphens are spaces)",
        verdicts([claim("T1190 is used for Initial Access.", "tactic", "T1190", "Initial Access")]),
        ["proved"],
    )
    statuses = reasoning.Research(
        [
            ("name", ("lei:BM1", "Hamilton Re Ltd"), "S"),
            ("entity_status", ("lei:BM1", "ACTIVE"), "S"),
            ("lei_status", ("lei:BM1", "LAPSED"), "S"),
        ]
    )
    check(
        "9h. a lapsed LEI is proved; 'its registration lapsed' reads as the company's status; 'inactive' is contradicted",
        [
            (r.verdict, r.because[:28])
            for r in reasoning.check(
                statuses,
                [
                    claim(
                        "Hamilton Re's LEI registration has lapsed.",
                        "lei_status",
                        "Hamilton Re Ltd",
                        "LAPSED",
                    ),
                    claim(
                        "Hamilton Re's Bermuda registration lapsed.",
                        "lei_status",
                        "Hamilton Re Ltd",
                        "LAPSED",
                    ),
                    claim(
                        "Hamilton Re is inactive.", "entity_status", "Hamilton Re Ltd", "INACTIVE"
                    ),
                ],
            )
        ],
        [
            ("proved", "S"),
            ("mistranslated", "the sentence reads as entity"),
            ("contradicted", "source says entity_status(le"),
        ],
    )
    check(
        "9i. the translation prompt and schema come from the kinds",
        (
            "lei_status(id: id or name, registration: ISSUED|LAPSED" in reasoning.EXTRACT_SYSTEM,
            kinds.schema("place"),
            kinds.schema("entity_status"),
        ),
        (
            True,
            {"anyOf": [{"type": "string"}, {"type": "null"}]},
            {"enum": ["ACTIVE", "INACTIVE", None]},
        ),
    )

    # 10. Roles and polarity: reference predicates are not claims; a denial is never a
    # positive claim; parent_unreported carries its level and reason as separate values.
    check(
        "10a. no_match is not in the translation schema or prompt; name is, with its limit",
        (
            set(reasoning.TYPED) & reasoning.TOOL_ONLY,
            "- no_match(" in reasoning.EXTRACT_SYSTEM,
            "in passing to refer to something is not a claim" in reasoning.EXTRACT_SYSTEM,
        ),
        (set(), False, True),
    )
    naming = reasoning.check(
        RESEARCH,
        [
            claim(
                "King.com Limited (LEI KINGMALTA00000000001) sits at the top of the structure.",
                "name",
                KING_MT,
                "King.com Limited",
            ),
            claim("T1190 is called File Staging.", "name", "T1190", "File Staging"),
            claim("GLEIF search for Dot Matrix found nothing.", "no_match", "gleif", "Dot Matrix"),
        ],
    )
    check(
        "10b. a matching name claim is resolved, never proved; a wrong name is unsupported; no_match is not a claim",
        [(r.verdict, r.because[:24]) for r in naming],
        [
            ("resolved", "S2 lei_lookup(lei=KING)"),
            ("unsupported", "no recorded fact or rule"),
            ("mistranslated", "no_match is what a tool "),
        ],
    )
    check(
        "10b'. the footer neither counts nor shows a resolved claim",
        reasoning.footer(naming[:1]),
        f"{reasoning.MARK} 0 proved from tool facts",
    )
    denial = "There is currently no evidence that CVE-2024-0001 is being exploited in the wild."
    check(
        "10c. a denial translated to the positive predicate is checked as the denial it states",
        [
            (r.claim.predicate, r.verdict, r.because[:38])
            for r in reasoning.check(
                RESEARCH,
                [
                    claim(denial, "exploited", "CVE-2024-0001"),
                    claim(denial, "not_in_kev", "CVE-2024-0001"),
                    claim(
                        "No KEV listing records CVE-2023-4966 as exploited.",
                        "exploited",
                        "CVE-2023-4966",
                    ),
                ],
            )
        ],
        [
            ("not_in_kev", "proved", "as not_in_kev: S7 threat_lookup(query="),
            ("not_in_kev", "proved", "S7 threat_lookup(query=CVE-2024-0001)"),
            ("not_in_kev", "contradicted", "as not_in_kev: KEV lists it, added 202"),
        ],
    )
    saved = reasoning.DENIAL_ARGS
    reasoning.DENIAL_ARGS = {}
    try:
        check(
            "10c'. with no denial reading defined, a denied positive claim is set aside as before",
            [
                (r.verdict, r.because[:38])
                for r in reasoning.check(RESEARCH, [claim(denial, "exploited", "CVE-2024-0001")])
            ],
            [("mistranslated", "the sentence denies this; it reads as ")],
        )
    finally:
        reasoning.DENIAL_ARGS = saved
    check(
        "10d. 'zero-day' and 'no longer' are not denials; a cvss claim has no denial form",
        verdicts(
            [
                claim(
                    "CVE-2023-4966 is a zero-day exploited in the wild.",
                    "exploited",
                    "CVE-2023-4966",
                ),
                claim(
                    "CVE-2023-4966 is no longer unpatched and is exploited.",
                    "exploited",
                    "CVE-2023-4966",
                ),
                claim("CVE-2024-0001 does not exceed a CVSS of 5.3.", "cvss", "CVE-2024-0001", 5.3),
            ]
        ),
        ["proved", "proved", "proved"],
    )
    check(
        "10e. a tactic sentence about attackers is no longer read as exploitation",
        verdicts(
            [
                claim(
                    "Attackers typically leverage T1190 for Initial Access.",
                    "tactic",
                    "T1190",
                    "Initial Access",
                )
            ]
        ),
        ["proved"],
    )
    with reasoning.collecting() as got:
        reasoning.record("parent_unreported", "lei:X", "ultimate", "NO_LEI")
        reasoning.record("parent_unreported", "lei:X", "ultimate: NO_LEI")
        reasoning.record("parent_unreported", "lei:X", "sideways", "NO_LEI")
    check(
        "10f. parent_unreported records level and reason by kind; the old packed form is dropped",
        got,
        [("parent_unreported", ("lei:X", "ultimate", "NO_LEI"))],
    )
    unreported = reasoning.Research(
        [
            ("name", ("lei:X", "Dover Holdings"), "S"),
            ("parent_unreported", ("lei:X", "ultimate", "NO_LEI"), "S"),
            ("parent_unreported", ("lei:X", "direct: NO_LEI"), "S"),
        ]
    )
    check(
        "10g. the claim may leave level or reason unstated; a wrong reason is unsupported",
        [
            r.verdict
            for r in reasoning.check(
                unreported,
                [
                    claim(
                        "GLEIF reports no ultimate parent for Dover Holdings; the parent has no LEI.",
                        "parent_unreported",
                        "Dover Holdings",
                        "ultimate",
                        "no lei",
                    ),
                    claim(
                        "Dover Holdings has not reported a parent.",
                        "parent_unreported",
                        "Dover Holdings",
                        None,
                        None,
                    ),
                    claim(
                        "Dover Holdings reports no ultimate parent because it is held by natural persons.",
                        "parent_unreported",
                        "Dover Holdings",
                        "ultimate",
                        "NATURAL_PERSONS",
                    ),
                    claim(
                        "Dover Holdings is owned by Microsoft.",
                        "owned_by",
                        "Dover Holdings",
                        "Microsoft",
                    ),
                ],
            )
        ],
        ["proved", "proved", "unsupported", "unsupported"],
    )
    aliased = reasoning.Research(
        [
            ("name", ("lei:BM1", "Hamilton Re Ltd"), "S"),
            ("alias", ("lei:BM1", "Hamilton Reinsurance"), "S"),
            ("jurisdiction", ("lei:BM1", "BM"), "S"),
        ]
    )
    check(
        "10h. an alias fact resolves the other name an answer uses",
        verdicts_of(
            aliased,
            [
                claim(
                    "Hamilton Reinsurance is registered in Bermuda.",
                    "jurisdiction",
                    "Hamilton Reinsurance",
                    "Bermuda",
                )
            ],
        ),
        ["proved"],
    )

    # 12. Faithful translation: ids come from the answer; vendor and product may be one phrase.
    text = "Email Accounts is categorized under Resource Development. T1190 serves Initial Access."
    check(
        "12a. an id the answer gives neither as itself nor by a recorded name is a guess, set aside",
        [
            (r.verdict, r.because[:34])
            for r in reasoning.check(
                RESEARCH,
                [
                    claim(
                        "Email Accounts is categorized under Resource Development.",
                        "tactic",
                        "T1566.002",
                        "Resource Development",
                    ),
                    claim("T1190 serves Initial Access.", "tactic", "T1190", "Initial Access"),
                    claim("King.com is incorporated in Malta.", "jurisdiction", KING_MT, "Malta"),
                ],
                text=text,
            )
        ],
        [
            ("mistranslated", "the answer does not give the id T1"),
            ("proved", "S8 threat_lookup(query=T1190)"),
            ("mistranslated", "the answer does not give the id le"),
        ],
    )
    check(
        "12b. without the answer's text, ids are taken as given",
        verdicts([claim("King.com is incorporated in Malta.", "jurisdiction", KING_MT, "Malta")]),
        ["proved"],
    )
    check(
        "12c. vendor and product written as one phrase meet the (vendor, product) fact",
        verdicts(
            [
                claim(
                    "CVE-2023-4966 affects Citrix NetScaler ADC.",
                    "affects",
                    "CVE-2023-4966",
                    None,
                    "Citrix NetScaler ADC",
                ),
                claim(
                    "CVE-2023-4966 affects NetScaler ADC.",
                    "affects",
                    "CVE-2023-4966",
                    None,
                    "NetScaler ADC",
                ),
                claim(
                    "CVE-2023-4966 affects Citrix Gateway.",
                    "affects",
                    "CVE-2023-4966",
                    None,
                    "Citrix Gateway",
                ),
            ]
        ),
        ["proved", "proved", "unsupported"],
    )

    # 13. Two dates that read alike; a denied relation; a record without one attribute; one
    # set of names; the wrong id for the right name.
    dates = reasoning.Research(
        [
            ("name", ("lei:FL1", "XS-Global LLC"), "S1 lei_lookup(query=xs-global)"),
            ("jurisdiction", ("lei:FL1", "US-FL"), "S1 lei_lookup(query=xs-global)"),
            ("created", ("lei:FL1", "2019-09-30"), "S1 lei_lookup(query=xs-global)"),
            ("lei_issued", ("lei:FL1", "2019-10-18"), "S1 lei_lookup(query=xs-global)"),
            ("entity_status", ("lei:FL1", "ACTIVE"), "S1 lei_lookup(query=xs-global)"),
            ("name", ("lei:HK1", "Harbour Trading"), "S2 lei_lookup(query=harbour)"),
            ("jurisdiction", ("lei:HK1", "HK"), "S2 lei_lookup(query=harbour)"),
            ("name", ("lei:PARENT1", "Harbour Group"), "S2 lei_lookup(query=harbour)"),
            ("direct_parent", ("lei:HK1", "lei:PARENT1"), "S2 lei_lookup(query=harbour)"),
            ("name", ("icij:1", "Harbour Trading"), "S3 offshore_search(name=harbour)"),
            (
                "offshore_record",
                ("icij:1", "Entity", "Panama Papers"),
                "S3 offshore_search(name=harbour)",
            ),
            ("jurisdiction", ("icij:1", "PA"), "S3 offshore_search(name=harbour)"),
        ]
    )
    issued = "XS-Global LLC is a Florida LLC (active, LEI issued 2019-10-18)."
    check(
        "13a. 'LEI issued' is lei_issued: proved as such, a rival reading as created",
        [
            (r.verdict, r.because[:34])
            for r in reasoning.check(
                dates,
                [
                    claim(issued, "lei_issued", "XS-Global LLC", "2019-10-18"),
                    claim(issued, "created", "XS-Global LLC", "2019-10-18"),
                    claim(
                        "XS-Global LLC (LEI FL1XXXXXXXXXXXXXXXX1) was formed on 2019-09-30.",
                        "created",
                        "XS-Global LLC",
                        "2019-09-30",
                    ),
                ],
            )
        ],
        [
            ("proved", "S1 lei_lookup(query=xs-global)"),
            ("mistranslated", "the sentence reads as lei_issued"),
            ("proved", "S1 lei_lookup(query=xs-global)"),
        ],
    )
    check(
        "13b. a date claim with no value in a denying sentence is the attribute's absence",
        [
            (r.claim.predicate, r.verdict, r.because[:60])
            for r in reasoning.check(
                dates,
                [
                    claim(
                        "That record does not state an incorporation date.",
                        "created",
                        "XS-Global LLC",
                        None,
                    ),
                    claim(
                        "Harbour Trading's GLEIF entry gives no creation date.",
                        "unrecorded",
                        "lei:HK1",
                        "created",
                    ),
                    claim(
                        "The Panama Papers entry for Harbour Trading has no incorporation date.",
                        "unrecorded",
                        "icij:1",
                        "created",
                    ),
                    claim(
                        "The record gives no CVSS score for Harbour Trading.",
                        "unrecorded",
                        "lei:HK1",
                        "cvss",
                    ),
                    claim(
                        "Harbour Group's record gives no jurisdiction.",
                        "unrecorded",
                        "Harbour Group",
                        "jurisdiction",
                    ),
                    claim(
                        "The record has an incorporation date.", "created", "XS-Global LLC", None
                    ),
                ],
            )
        ],
        [
            (
                "unrecorded",
                "contradicted",
                "as unrecorded: the record gives created(lei:FL1, 2019-09-30)",
            ),
            (
                "unrecorded",
                "unsupported",
                "no explicit evidence establishes that lei:HK1 lacks created",
            ),
            (
                "unrecorded",
                "proved",
                "the offshore_leaks record of icij:1 has no created — S3 offs",
            ),
            ("unrecorded", "unsupported", "the gleif tool does not record cvss"),
            ("unrecorded", "unsupported", "no record of Harbour Group is on file"),
            ("created", "mistranslated", "the claim states no date"),
        ],
    )
    check(
        "13c. a valued claim under a passing negation is not a denial",
        verdicts(
            [
                claim(
                    "CVE-2023-4966 scores 9.4 and is not yet patched everywhere.",
                    "cvss",
                    "CVE-2023-4966",
                    9.4,
                )
            ]
        ),
        ["proved"],
    )
    check(
        "13d. a denied parent is parent_unreported with the relation carried over; not_in_kev meets a KEV listing",
        [
            (r.claim.predicate, r.claim.args, r.verdict)
            for r in reasoning.check(
                RESEARCH,
                [
                    claim(
                        "GLEIF shows no direct parent for King.com Limited.",
                        "direct_parent",
                        "King.com Limited",
                        None,
                    ),
                    claim(
                        "CVE-2023-4966 is not in the KEV catalog.", "not_in_kev", "CVE-2023-4966"
                    ),
                ],
            )
        ],
        [
            ("parent_unreported", ["King.com Limited", "direct", None], "unsupported"),
            ("not_in_kev", ["CVE-2023-4966"], "contradicted"),
        ],
    )
    check(
        "13e. a legal name written as alias, or an alias written as name, is resolved",
        [
            r.verdict
            for r in reasoning.check(
                aliased,
                [
                    claim(
                        "The record is also known as Hamilton Re Ltd.",
                        "alias",
                        "lei:BM1",
                        "Hamilton Re Ltd",
                    ),
                    claim(
                        "Its legal name is Hamilton Reinsurance.",
                        "name",
                        "lei:BM1",
                        "Hamilton Reinsurance",
                    ),
                    claim(
                        "Its legal name is Hamilton Shipping.",
                        "name",
                        "lei:BM1",
                        "Hamilton Shipping",
                    ),
                ],
            )
        ],
        ["resolved", "resolved", "unsupported"],
    )
    text = (
        "Email Accounts is categorized under Resource Development. Phishing is under Initial "
        "Access. Phishing and Email Accounts both lead to Initial Access."
    )
    guessed = reasoning.Research(
        [
            ("name", ("T1586.002", "Email Accounts"), "S1 threat_lookup(query=T1586)"),
            ("name", ("TA0042", "Resource Development"), "S1 threat_lookup(query=T1586)"),
            ("tactic", ("T1586.002", "TA0042"), "S1 threat_lookup(query=T1586)"),
            ("name", ("T1566", "Phishing"), "S2 threat_lookup(query=T1566)"),
            ("name", ("T1566.002", "Spearphishing Link"), "S2 threat_lookup(query=T1566)"),
            ("name", ("TA0001", "Initial Access"), "S2 threat_lookup(query=T1566)"),
            ("tactic", ("T1566", "TA0001"), "S2 threat_lookup(query=T1566)"),
            ("tactic", ("T1566.002", "TA0001"), "S2 threat_lookup(query=T1566)"),
        ]
    )
    check(
        "13f. a guessed id is read as the one recorded entity the sentence names; none or two leave it a guess",
        [
            (r.verdict, r.because[:44])
            for r in reasoning.check(
                guessed,
                [
                    claim(
                        "Email Accounts is categorized under Resource Development.",
                        "tactic",
                        "T1566.002",
                        "Resource Development",
                    ),
                    claim("Phishing is under Initial Access.", "tactic", "T1598", "Initial Access"),
                    claim(
                        "Phishing and Email Accounts both lead to Initial Access.",
                        "tactic",
                        "T1598",
                        "Initial Access",
                    ),
                    claim(
                        "Email Accounts is categorized under Resource Development.",
                        "tactic",
                        "T1566.002",
                        "Reconnaissance",
                    ),
                ],
                text=text,
            )
        ],
        [
            ("proved", "T1566.002 read as T1586.002; S1 threat_looku"),
            ("proved", "T1598 read as T1566; S2 threat_lookup(query="),
            ("mistranslated", "the answer does not give the id T1598"),
            ("unsupported", "T1566.002 read as T1586.002; no recorded fac"),
        ],
    )
    concessive = (
        "Microsoft (LEI INR2EJN1ERAN0W5ZP974) surfaces in the Paradise Papers as an Officer, "
        "though appearing there does not imply wrongdoing."
    )
    check(
        "13h. a denial in a concessive clause does not deny the claim in the main clause",
        [
            (r.claim.predicate, r.verdict)
            for r in reasoning.check(
                reasoning.Research(
                    [
                        ("name", ("icij:7", "Microsoft"), "S1 offshore_search(name=microsoft)"),
                        (
                            "offshore_record",
                            ("icij:7", "Officer", "Paradise Papers"),
                            "S1 offshore_search(name=microsoft)",
                        ),
                    ]
                ),
                [
                    claim(concessive, "offshore_record", "Microsoft", "Officer", "Paradise Papers"),
                    claim(
                        "Microsoft does not appear in the Paradise Papers, but its subsidiary does.",
                        "offshore_record",
                        "Microsoft",
                        None,
                        "Paradise Papers",
                    ),
                ],
            )
        ],
        [("offshore_record", "proved"), ("absent", "contradicted")],
    )
    typed_objects = reasoning.Research(
        [
            ("name", ("T1583.001", "Domains"), "S1 threat_lookup(query=T1583.001)"),
            ("attack_object", ("T1583.001", "attack-pattern"), "S1 threat_lookup(query=T1583.001)"),
            ("name", ("G0016", "APT29"), "S2 threat_lookup(query=APT29)"),
            ("attack_object", ("G0016", "intrusion-set"), "S2 threat_lookup(query=APT29)"),
            ("epss", ("CVE-2018-6893", 0.025), "S3 threat_lookup(query=CVE-2018-6893)"),
        ]
    )
    check(
        "13i. an ATT&CK object's type reads the same in STIX and in prose; a rounded EPSS at its edge holds",
        verdicts_of(
            typed_objects,
            [
                claim("Domains is an ATT&CK technique.", "attack_object", "Domains", "technique"),
                claim("Domains is a sub-technique.", "attack_object", "Domains", "sub-technique"),
                claim("APT29 is a threat group.", "attack_object", "APT29", "group"),
                claim("APT29 is a piece of malware.", "attack_object", "APT29", "software"),
                claim("Its EPSS is about 2%.", "epss", "CVE-2018-6893", 0.02),
                claim("Its EPSS is about 3%.", "epss", "CVE-2018-6893", 0.03),
                claim("Its EPSS is about 1%.", "epss", "CVE-2018-6893", 0.01),
            ],
        ),
        ["resolved", "resolved", "resolved", "unsupported", "proved", "proved", "contradicted"],
    )
    check(
        "13g. the prompt tells the translator a denial is a claim, and lists the new predicates",
        (
            "A sentence that DENIES something IS a claim" in reasoning.EXTRACT_SYSTEM,
            "skip it instead" in reasoning.EXTRACT_SYSTEM,
            "- lei_issued(id: id or name, date:" in reasoning.EXTRACT_SYSTEM,
            "- unrecorded(id: id or name, attribute: created|cvss|" in reasoning.EXTRACT_SYSTEM,
            set(reasoning.ATTRIBUTES) <= set(reasoning.TYPED),
        ),
        (True, False, True, True, True),
    )

    raise SystemExit(summary())


async def no_match_recording():
    """A search that succeeded and found nothing is recorded; one that failed is not."""

    async def empty(*_a, **_k):
        return ({"data": [], "results": []}, None)

    async def down(*_a, **_k):
        return tools.Failure("GLEIF is unavailable.", "unavailable")

    with patch.object(tools, "_json_get", empty), reasoning.collecting() as got:
        await tools.lei_lookup(query=" Dot Matrix ")
        await tools.federal_recipient("Dot Matrix")
    check(
        "8i. empty GLEIF and USAspending searches record no_match",
        got,
        [("no_match", ("gleif", "Dot Matrix")), ("no_match", ("usaspending", "Dot Matrix"))],
    )
    with patch.object(tools, "_json_get", down), reasoning.collecting() as got:
        await tools.lei_lookup(query="Dot Matrix")
    check("8j. a failed search records nothing", got, [])


main()
