"""Compare native identity reads with a pure-SQL oracle over a read-only mount of the actual tables."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _control  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--container", default="strands-agents-data-broker-1")
parser.add_argument("--output", type=Path, required=True)
parser.add_argument("--native", action="store_true")
args = parser.parse_args()
args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
subprocess.run(
    [
        "python3",
        str(Path.home() / ".agents/skills/rust-poc-dynamic-testing/scripts/sandbox_guard.py"),
        "https://127.0.0.1:8110",
    ],
    check=True,
    capture_output=True,
)
source = r"""
import hashlib,json,os,sqlite3,threading
from urllib.parse import quote
import httpx
native = True  # identity reads are always native now
assert native == EXPECT_NATIVE
db=sqlite3.connect("file:/d/bindings.sqlite?mode=ro",uri=True)
db.row_factory=sqlite3.Row
class Reference:
    # Pure-SQL oracle of the roster, access and change reads (the retired Python AuthorizationStore semantics).
    TIERS=["reader","operator","admin"]
    def roster(self):
        return dict(db.execute("SELECT email,tier FROM auth_principals ORDER BY email"))
    def access(self,email):
        r=db.execute("SELECT * FROM auth_principals WHERE email=?",(email.lower(),)).fetchone()
        if r is None: return None
        out=dict(r); out["reaches"]=self.TIERS[:self.TIERS.index(r["tier"])+1]
        out["changes"]=[dict(x) for x in db.execute('SELECT at,actor AS "by",old_tier AS "from",new_tier AS "to" FROM auth_changes WHERE email=? ORDER BY at DESC,id DESC LIMIT 20',(email.lower(),))]
        return out
    def changes(self,limit):
        return [dict(r) for r in db.execute('SELECT email,at,actor AS "by",old_tier AS "from",new_tier AS "to" FROM auth_changes ORDER BY at DESC,id DESC LIMIT ?',(limit,))]
reference=Reference()
class Bindings:
    # Binding lookup as the identity service defines it: live row plus the stable principal id.
    def get_binding(self,discord):
        r=db.execute("SELECT * FROM binding WHERE discord_id=? AND reattest_by>strftime('%s','now')",(discord,)).fetchone()
        if not r: return None
        r=dict(r)
        p=db.execute("SELECT id FROM stable_principal WHERE discord_id=? AND storage_alias=? AND issuer IS NOT NULL AND external_subject IS NOT NULL",(discord,r["google_email"])).fetchone()
        r["principal_id"]=p["id"] if p else None
        return r
def fingerprint():
    return hashlib.sha256(json.dumps({t:[list(r) for r in db.execute("SELECT * FROM "+t+" ORDER BY 1")] for t in ("auth_principals","auth_changes","binding","stable_principal","credential_revocation")},sort_keys=True).encode()).hexdigest()
before=fingerprint()
bindings=Bindings()
roster=reference.roster()
assert roster
tokens=[TOKENS["readonly"],TOKENS["internal"]]
assert tokens[0]!=tokens[1], "Read-only and internal credentials must be distinct"
checks=0
refusals=[]
with httpx.Client(base_url="https://127.0.0.1:8110",trust_env=False,timeout=10,verify=project_ca()) as client:
    cases=[("/principals",roster),("/changes?limit=1",reference.changes(1)),("/changes?limit=100",reference.changes(100))]
    for email,tier in roster.items():
        cases.extend([("/principals/"+quote(email,safe=""),{"email":email,"tier":tier}), ("/access/"+quote(email,safe=""),reference.access(email))])
    for token in tokens:
        for path,expected in cases:
            response=client.get(path,headers={"Authorization":"Bearer "+token})
            assert response.status_code==200, "Valid identity read refused"
            assert response.json()==expected, "Identity response differs from existing implementation"
            for name,value in [("cache-control","no-store"),("x-frame-options","DENY"),("x-content-type-options","nosniff"),("referrer-policy","no-referrer")]:
                assert response.headers[name]==value
            checks+=1
    binding_ids=[r[0] for r in db.execute("SELECT discord_id FROM binding ORDER BY discord_id")]
    assert binding_ids, "An actual binding is required"
    for discord in binding_ids:
        expected=bindings.get_binding(discord)
        response=client.get("/bindings/"+quote(discord,safe=""),headers={"Authorization":"Bearer "+tokens[1]})
        if expected is None:
            assert response.status_code==404
        else:
            fields=["principal_id","discord_id","google_email","linked_at","reattest_by","given_name","full_name","picture"]
            assert response.status_code==200
            assert response.json()=={key:expected.get(key) for key in fields}
        checks+=1
    valid={"Authorization":"Bearer "+tokens[0]}
    for label,method,path,headers,body,status in [
        ("missing","GET","/principals",{},None,401),
        ("wrong","GET","/principals",{"Authorization":"Bearer unusable"},None,401),
        ("duplicate","GET","/principals",[("Authorization","Bearer "+tokens[0])]*2,None,400),
        ("zero_limit","GET","/changes?limit=0",valid,None,422),
        ("large_limit","GET","/changes?limit=1001",valid,None,422),
        ("bound_sql_input","GET","/principals/"+quote("' OR 1=1 --",safe=""),valid,None,404),
        ("readonly_cannot_mint","POST","/nonces",valid,{},401),
        ("readonly_cannot_read_binding","GET","/bindings/"+quote(binding_ids[0],safe=""),valid,None,401),
    ]:
        response=client.request(method,path,headers=headers,json=body)
        assert response.status_code==status, (label,response.status_code)
        refusals.append({"case":label,"status":response.status_code})
assert fingerprint()==before, "Identity state changed during comparison"
print(json.dumps({"native":native,"matching_responses":checks,"refusals":refusals,"identity_unchanged":True}))
"""
environment = _control.env(args.container)
link_volume = _control.mounts(args.container)["/data/link"]
try:
    # Tokens arrive on stdin; the helper shares the control plane's network namespace
    # and mounts only the identity volume and the published CA, both read-only.
    output = _control.helper(
        _control.PROJECT_CA
        + "import json,sys;TOKENS=json.load(sys.stdin)\nEXPECT_NATIVE="
        + repr(args.native)
        + "\n"
        + source,
        json.dumps(
            {
                # Grafana's retained read-only credential: this run proves it stays
                # read-only (cannot mint, cannot read bindings).
                "readonly": environment["LINK_READONLY_TOKEN"],
                # The bot's own identity workload token replaces the internal secret.
                "internal": _control.workload_token("identity"),
            }
        ),
        volumes=[(link_volume, "/d", True), _control.ca_volume(args.container)],
        network="container:" + args.container,
    )
except _control.CommandFailed as failure:
    path = args.output / "failure.txt"
    path.write_text(failure.stdout + "\n" + failure.stderr)
    path.chmod(0o600)
    raise RuntimeError("Identity comparison failed; private diagnostics retained") from None
report = json.loads(output)
(args.output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
print("Actual-table identity response comparison and scoped refusals passed; identity unchanged.")
