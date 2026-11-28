"""Small congress-legislators shaped fixtures."""

import datetime as dt

TODAY = dt.date(2026, 11, 2)


def person(bioguide, first, last, terms, **ids):
    return {"id": {"bioguide": bioguide, **ids}, "name": {"first": first, "last": last},
            "bio": {"birthday": "1960-01-01", "gender": "F"}, "terms": terms}  # fmt: skip


def rep(state, district, start, end, party="Democrat", **kw):
    return {
        "type": "rep",
        "state": state,
        "district": district,
        "start": start,
        "end": end,
        "party": party,
        **kw,
    }


def sen(state, start, end, party="Republican", **kw):
    return {
        "type": "sen",
        "state": state,
        "class": 1,
        "start": start,
        "end": end,
        "party": party,
        **kw,
    }


def files(house=430, senate=100):
    current = [person(f"H{i:06d}", "Rep", f"Number{i}", [rep("CA", i % 50, "2025-01-03", "2027-01-03")])
               for i in range(house)]  # fmt: skip
    current += [person(f"S{i:06d}", "Sen", f"Number{i}", [sen("TX", "2025-01-03", "2031-01-03")])
                for i in range(senate)]  # fmt: skip
    current.append(
        person(
            "V000133",
            "Jefferson",
            "Van Drew",
            [
                rep(
                    "NJ",
                    2,
                    "2019-01-03",
                    "2021-01-03",
                    "Republican",
                    party_affiliations=[
                        {"start": "2019-01-03", "end": "2019-12-18", "party": "Democrat"},
                        {"start": "2019-12-19", "end": "2021-01-03", "party": "Republican"},
                    ],
                ),
                rep("NJ", 2, "2021-01-03", "2023-01-03", "Republican"),
            ],
            icpsr=21904,
            fec=["H8NJ02166"],
        )
    )
    historical = [
        person("OLD0001", "Gone", "Before", [rep("NY", 3, "1971-01-03", "1985-01-03")]),
        person("OLD0002", "Served", "Across", [rep("NY", 4, "1983-01-03", "1989-01-03")]),
    ]
    return {
        "legislators-current.json": current,
        "legislators-historical.json": historical,
        "legislators-social-media.json": [
            {
                "id": {"bioguide": "V000133"},
                "social": {"twitter": "CongressmanJVD", "twitter_id": "1"},
            },
            {"id": {"bioguide": "NOBODY"}, "social": {"twitter": "x"}},
        ],
        "committees-current.json": [
            {
                "type": "senate",
                "name": "Armed Services",
                "thomas_id": "SSAS",
                "jurisdiction": "defense",
                "subcommittees": [{"name": "Airland", "thomas_id": "13"}],
            },
        ],
        "committees-historical.json": [
            {
                "type": "senate",
                "name": "Armed Services",
                "thomas_id": "SSAS",
                "congresses": [117, 118, 119],
                "names": {"117": "Committee on Armed Services"},
            },
            {
                "type": "house",
                "name": "Select Coronavirus",
                "thomas_id": "HSVC",
                "congresses": [117, 118],
            },
        ],
        "committee-membership-current.json": {
            "SSAS": [{"bioguide": "S000001", "party": "majority", "rank": 1, "title": "Chairman"}],
            "SSAS13": [{"bioguide": "S000002", "party": "minority", "rank": 1}],
        },
    }


def voteview(congress, letter, calls, casts, members):
    """Voteview-shaped CSV text: calls [(rollnumber, bill_number)], casts [(rollnumber,
    icpsr, cast_code)], members [(icpsr, bioguide)]."""
    chamber = "House" if letter == "H" else "Senate"
    rc = "congress,chamber,rollnumber,date,session,clerk_rollnumber,yea_count,nay_count,bill_number,vote_result,vote_desc,vote_question\n"
    rc += "".join(f"{congress},{chamber},{n},2025-02-0{n % 9 + 1},1,{n + 1},200,100,{b},Passed,desc {n},On Passage\n"
                  for n, b in calls)  # fmt: skip
    vt = "congress,chamber,rollnumber,icpsr,cast_code,prob\n" + "".join(
        f"{congress},{chamber},{n},{i},{c},99\n" for n, i, c in casts)  # fmt: skip
    mb = "congress,chamber,icpsr,bioguide_id,bioname\n" + "".join(
        f"{congress},{'President' if b is None else chamber},{i},{b or ''},X\n" for i, b in members)  # fmt: skip
    return rc, vt, mb
