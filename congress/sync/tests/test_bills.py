"""BILLSTATUS XML into bill rows."""

import io
import os
import unittest
import zipfile

from congress_sync import bills, db, jobs

URL = os.environ.get("CONGRESS_TEST_DB_URL")

XML = b"""<?xml version="1.0"?><billStatus><bill>
<number>152</number><type>HR</type><congress>119</congress><introducedDate>2025-01-03</introducedDate>
<committees><item><systemCode>ssga00</systemCode></item>
<item><systemCode>hspw00</systemCode><subcommittees><item><systemCode>hspw13</systemCode></item></subcommittees></item></committees>
<sponsors><item><bioguideId>E000235</bioguideId></item></sponsors>
<cosponsors><item><bioguideId>A000001</bioguideId><sponsorshipDate>2025-01-04</sponsorshipDate></item></cosponsors>
<policyArea><name>Emergency Management</name></policyArea>
<subjects><legislativeSubjects><item><name>Disaster relief</name></item></legislativeSubjects></subjects>
<title>Disaster Act</title>
<titles><item><titleType>Official Title as Introduced</titleType><title>A bill</title></item>
<item><titleType>Short Title(s) as Introduced</titleType><title>DA Act</title></item></titles>
<latestAction><text>Became Public Law</text></latestAction><laws><item><number>119-1</number></item></laws>
</bill></billStatus>"""

BOMB = b"""<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><billStatus>&b;</billStatus>"""


def archive(**files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, body in files.items():
            z.writestr(name, body)
    return buf.getvalue()


class Parse(unittest.TestCase):
    def test_bill(self):
        tables, unmatched = bills.build(archive(**{"BILLSTATUS-119hr152.xml": XML}))
        b = tables["bill"][0]
        self.assertEqual((b["bill_id"], b["short_title"], b["sponsor_bioguide"], b["status"]),
                         ("hr152-119", "DA Act", "E000235", "law"))  # fmt: skip
        self.assertEqual(
            {c["committee_id"] for c in tables["bill_committee"]}, {"SSGA", "HSPW", "HSPW13"}
        )
        self.assertEqual([c["bioguide"] for c in tables["bill_cosponsor"]], ["A000001"])
        self.assertEqual(unmatched, [])

    def test_entities_are_refused_not_expanded(self):
        tables, unmatched = bills.build(archive(**{"bad.xml": BOMB}))
        self.assertEqual((tables["bill"], len(unmatched)), ([], 1))


def bill_xml(kind, number, subjects):
    subs = "".join(f"<item><name>{x}</name></item>" for x in subjects)
    return (f"<billStatus><bill><number>{number}</number><type>{kind.upper()}</type><congress>119</congress>"
            f"<subjects><legislativeSubjects>{subs}</legislativeSubjects></subjects></bill></billStatus>").encode()  # fmt: skip


@unittest.skipUnless(URL, "CONGRESS_TEST_DB_URL not set")
class Load(unittest.TestCase):
    def setUp(self):
        self.conn = db.connect(URL)
        self.conn.execute("DROP SCHEMA IF EXISTS congress CASCADE")
        self.conn.commit()
        db.ensure_schema(self.conn)

    def tearDown(self):
        self.conn.close()

    def load(self, kind, n, digest):
        files = {f"b{i}.xml": bill_xml(kind, i, ["a", "b", "c"]) for i in range(1, n + 1)}
        tables, unmatched = bills.build(archive(**files))
        return db.load(self.conn, job=f"bills:{kind}119", source_id=bills.SOURCE, digest=digest,
                       specs=jobs.bill_specs(119, kind), tables=tables, unmatched=unmatched)  # fmt: skip

    def test_a_small_type_is_not_judged_against_a_large_one(self):
        self.assertEqual(self.load("hr", 100, "a").status, "ok")
        small = self.load("sres", 3, "b")
        self.assertEqual(small.status, "ok", small.reason)
        self.assertEqual(self.load("hr", 100, "c").status, "ok")  # unchanged rows, new bytes
        n = self.conn.execute("SELECT count(*) FROM congress.bill_subject").fetchone()[0]
        self.conn.commit()
        self.assertEqual(n, 309)
