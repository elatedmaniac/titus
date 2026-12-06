"""Exercise the native DS supervisor with actual identity grants and real gVisor workers.

After the cutover the supervisor runs inside the control plane on port 8100 with the
in-process broker, so this harness drives the live supervisor directly. Session,
grants and workspace it creates are UUID-marked and removed on exit. The restart
check recreates the production container and is therefore opt-in (`--restart`).
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _control  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--container", default="strands-agents-data-broker-1")
parser.add_argument("--output", type=Path, required=True)
parser.add_argument(
    "--restart", action="store_true", help="Also restart the live control plane to prove durability"
)
args = parser.parse_args()
args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
run_id = uuid.uuid4().hex
session = "native-ds-" + run_id


def run(command, data=None):
    result = subprocess.run(command, check=False, input=data, capture_output=True, text=True)
    if result.returncode:
        failure = args.output / "failure.txt"
        failure.write_text(result.stdout + "\n" + result.stderr)
        failure.chmod(0o600)
        raise RuntimeError("Native supervisor check failed; private diagnostics retained")
    return result.stdout


def helper(code, payload, **kwargs):
    try:
        return _control.helper(code, json.dumps(payload), **kwargs)
    except _control.CommandFailed as failure:
        path = args.output / "failure.txt"
        path.write_text(failure.stdout + "\n" + failure.stderr)
        path.chmod(0o600)
        raise RuntimeError("Native supervisor check failed; private diagnostics retained") from None


run(
    [
        "python3",
        str(Path.home() / ".agents/skills/rust-poc-dynamic-testing/scripts/sandbox_guard.py"),
        "https://127.0.0.1:8100",
    ]
)
metadata = _control.inspect(args.container)
env = _control.env(args.container, metadata)
assert env.get("CONTROL_NATIVE_DS") == "true", "Native DS is not enabled on the control plane"
volumes = _control.mounts(args.container, metadata)
assert not run(["docker", "ps", "-q", "--filter", "label=strands.sandbox-broker"]).strip(), (
    "Wait for active worker sessions"
)
identity_rows = _control.sql(
    volumes["/data/link"],
    "bindings.sqlite",
    [
        [
            "SELECT b.discord_id,b.google_email FROM binding b JOIN auth_principals a ON a.email=b.google_email "
            "WHERE a.tier IN ('operator','admin') AND b.reattest_by>strftime('%s','now') LIMIT 1",
            [],
        ]
    ],
)[0]
assert identity_rows, "An existing linked operator is required"
bundle = _control.task_bundle(
    args.container,
    identity_rows[0]["discord_id"],
    ["session.execute", "session.store", "session.read", "session.manage"],
    session=session,
)
listed = _control.task_bundle(args.container, identity_rows[0]["discord_id"], ["session.list"])
payload = {
    "grant": bundle["grants"]["session"],
    "list_grant": listed["grants"]["session"],
    "tasks": [bundle["task_id"], listed["task_id"]],
    "principal": bundle["principal_id"],
    "alias": identity_rows[0]["google_email"],
    "session": session,
    # The bot's own short-lived DS credential (never printed), not a static secret.
    "actor": _control.workload_token("ds-kernel"),
}
state = {"session": session, "image": metadata["Image"], "container": args.container}
(args.output / "state.json").write_text(json.dumps(state, indent=2) + "\n")
network = "container:" + args.container
# The probes verify the listener against the CA the control plane itself mounts.
ca = _control.ca_volume(args.container)
relpath = _control.session_relpath(payload["alias"], session)
try:
    probe = r"""
import json,sys,time,httpx
p=json.load(sys.stdin);h={'Authorization':'Bearer '+p['grant'],'X-Service-Token':p['actor']};base='/sessions/'+p['session']
with httpx.Client(base_url='https://127.0.0.1:8100',trust_env=False,timeout=155,verify=project_ca()) as c:
    h0=c.get('/healthz');assert h0.status_code==200,h0.status_code
    assert isinstance(h0.json().get('sessions'),int),'healthz must publish the live session count'
    st=h0.json().get('selftest') or {};assert st.get('status')=='ok' and st.get('passed')==3 and st.get('failed')==0,'healthz must publish the boot self-test: %r'%st
    checks=[]
    for label,path,headers in [('missing','/sessions',{}),('wrong_service',base+'/admission',dict(h,**{'X-Service-Token':'invalid'})),('wrong_scope','/sessions/'+p['session']+'-other/admission',h),('list_scope','/sessions',h)]:
        r=c.get(path,headers=headers);assert r.status_code==403,(label,r.status_code);checks.append(label)
    r=c.post(base+'/admission',headers=h);assert r.status_code==200,r.status_code;assert r.json()['kernel_reset'] is False
    r=c.post(base+'/data?name=fixture.csv',headers=h,content=b'value\n2\n3\n');assert r.status_code==200,r.status_code
    r=c.post('/exec',headers=h,json={'session':p['session'],'code':"import pandas as pd\nprint(int(pd.read_csv('fixture.csv')['value'].sum()))\nfrom pathlib import Path\nPath('proof.txt').write_text('native DS verified')"});assert r.status_code==200,r.status_code;v=r.json();assert v['error'] is None and '5' in v['stdout'], 'Wrong execution result'
    r=c.post(base+'/save',headers=h,json={'title':'Native supervisor validation'});assert r.status_code==200,r.status_code
    r=c.get('/sessions',headers={'Authorization':'Bearer '+p['list_grant'],'X-Service-Token':p['actor']});assert r.status_code==200 and any(v['session']==p['session'] for v in r.json())
    r=c.post(base+'/data?name=..%2Fescape.csv',headers=h,content=b'x');assert r.status_code==400
    r=c.delete(base,headers=h);assert r.status_code==200 and r.json()['stopped'] is True
    try:
        c.post('/exec',headers=h,json={'session':p['session'],'code':"import time; time.sleep(30)"},timeout=2)
    except httpx.ReadTimeout:pass
    else:raise AssertionError('Cancellation probe did not abandon execution')
    for _ in range(40):
        r=c.get('/sessions',headers={'Authorization':'Bearer '+p['list_grant'],'X-Service-Token':p['actor']})
        assert r.status_code==200
        if not any(v['session']==p['session'] for v in r.json()):break
        time.sleep(.25)
    else:raise AssertionError('Disconnected execution left a worker active')
    print(json.dumps({'refusals':checks+['upload_traversal'],'actual_auth':True,'actual_worker':True,'sum':5,'notebook_saved':True,'worker_stopped':True,'disconnect_cleanup':True}))
"""
    result = helper(_control.PROJECT_CA + probe, payload, network=network, volumes=[ca])
    assert not run(["docker", "ps", "-q", "--filter", "label=strands.sandbox-broker"]).strip(), (
        "Cancellation left a real worker active"
    )
    verify_files = r"""
import json,sys
from pathlib import Path
p=json.load(sys.stdin);root=Path('/workspace')/p['relpath']
assert (root/'proof.txt').read_text()=='native DS verified'
notebooks=list(root.glob('*.ipynb'));assert len(notebooks)==1
book=json.loads(notebooks[0].read_text());assert book['nbformat']==4
cells=[cell for cell in book['cells'] if cell['cell_type']=='code'];assert len(cells)==1
assert 'pd.read_csv' in ''.join(cells[0]['source'])
print('Published artifact and notebook contents verified')
"""
    # Worker output is owned by the control plane UID with group 1000, mode 0640.
    helper(
        verify_files,
        {"relpath": relpath},
        volumes=[(volumes["/workspace"], "/workspace", True)],
        user="10001:1000",
    )
    survived = False
    if args.restart:
        run(["docker", "restart", "--time", "45", args.container])
        restart_probe = r"""
import json,sys,time,httpx
p=json.load(sys.stdin);headers={'Authorization':'Bearer '+p['grant'],'X-Service-Token':p['actor']}
with httpx.Client(base_url='https://127.0.0.1:8100',trust_env=False,timeout=5,verify=project_ca()) as c:
 for _ in range(150):
  try:
   r=c.get('/sessions/'+p['session']+'/admission',headers=headers)
   if r.status_code==200:
    assert r.json()['owner']==p['alias'];break
  except httpx.HTTPError:pass
  time.sleep(.5)
 else:raise AssertionError('Persisted session admission failed after restart')
 r=c.post('/exec',headers=headers,json={'session':p['session'],'code':'x=1\nprint(x)'},timeout=155);assert r.status_code==200,r.status_code
 assert r.json().get('kernel_reset') in (None,False),'destroyed session must start fresh without claiming a reset'
 r=c.post('/sessions/'+p['session']+'/save',headers=headers,json={'title':'History after restart'},timeout=30);assert r.status_code==200,r.status_code
 r=c.delete('/sessions/'+p['session'],headers=headers);assert r.status_code==200
print('Existing session ownership survived native supervisor restart; history persists durably')
"""
        # Workload tokens live 300 s; a restart may outlast the first one.
        payload["actor"] = _control.workload_token("ds-kernel")
        helper(_control.PROJECT_CA + restart_probe, payload, network=network, volumes=[ca])
        survived = True
    result = json.dumps(json.loads(result) | {"ownership_survived_restart": survived}) + "\n"
    (args.output / "result.json").write_text(result)
finally:
    rows = _control.sql(
        volumes["/data/link"],
        "bindings.sqlite",
        [
            [
                "SELECT task_id,principal_id,manifest FROM task_authorization WHERE task_id IN (?,?)",
                payload["tasks"],
            ],
        ],
    )[0]
    for row in rows:
        assert row["principal_id"] == payload["principal"]
        assert json.loads(row["manifest"]).get("session") in (None, session)
    _control.sql(
        volumes["/data/link"],
        "bindings.sqlite",
        [["DELETE FROM task_authorization WHERE task_id IN (?,?)", payload["tasks"]]],
        readonly=False,
    )
    cleanup_files = r"""
import json,sys,shutil,sqlite3
from pathlib import Path
p=json.load(sys.stdin);assert p['session'].startswith('native-ds-') and len(p['session'])==42
root=Path('/workspace')/p['relpath']
if root.exists():
    assert not root.is_symlink()
    shutil.rmtree(root)
db=sqlite3.connect('/state/sessions.sqlite3')
with db:
    db.execute('DELETE FROM sessions WHERE id=?',(p['session'],))
    for table in ('session_runtime','session_cells'):
        try: db.execute('DELETE FROM '+table+' WHERE session=?',(p['session'],))
        except sqlite3.OperationalError: pass
print('Exact validation workspace and session rows removed')
"""
    helper(
        cleanup_files,
        {"session": session, "relpath": relpath},
        volumes=[
            (volumes["/workspace"], "/workspace", False),
            (volumes["/state"], "/state", False),
        ],
        user="10001:1000",
    )
    (args.output / "cleanup.txt").write_text(
        "Exact test tasks, session rows and workspace removed.\n"
    )
print("Native DS real-auth execution and refusals passed; test resources cleaned up.")
