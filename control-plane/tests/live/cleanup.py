"""Remove only a graph created by this live harness, including its dedicated volume."""

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _control  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--state", type=Path, required=True)
parser.add_argument("--container", default="strands-agents-data-broker-1")
args = parser.parse_args()
state = json.loads(args.state.read_text())
script = """
import json,sys,sqlite3,uuid
from pathlib import Path
import httpx
root=Path("/data/docling")
state=json.load(sys.stdin)
graph_id=str(uuid.UUID(state['graph_id']));run_id=str(uuid.UUID(state['run_id']))
db=sqlite3.connect(root/'graphs/registry.sqlite3');db.row_factory=sqlite3.Row
row=db.execute('SELECT * FROM graphs WHERE id=?',(graph_id,)).fetchone()
assert row and row['request_id']==run_id and row['name']=='Control flow test '+run_id, 'Not a harness-owned graph'
runtime=httpx.Client(transport=httpx.HTTPTransport(uds='/var/run/docker.sock'),base_url='http://docker/v1.47',timeout=30)
def call(method,path):
    response=runtime.request(method,path)
    if response.status_code==404:return None
    response.raise_for_status()
    return response.json() if response.content else True
name='managed-graph-'+graph_id
found=call('GET','/containers/'+name+'/json')
volume=call('GET','/volumes/'+name)
for labels in ([found['Config']['Labels']] if found else [])+([volume['Labels']] if volume else []):
    assert labels.get('managed-by')=='vulkan.rag-provisioner' and labels.get('graph-id')==graph_id, 'Unexpected manager labels'
name='managed-graph-'+graph_id
if found:
    if found['State']['Running']:
        call('POST','/containers/'+name+'/stop?t=10')
    call('DELETE','/containers/'+name)
if volume:
    call('DELETE','/volumes/'+name)
(root/'graphs'/(graph_id+'.secret')).unlink(missing_ok=True)
with db:
    # `graphs` is a view: its INSTEAD OF DELETE trigger marks the resource deleted and
    # drops the backend row. SQLite reports 0 changes for trigger work, so verify by reading.
    db.execute('DELETE FROM graphs WHERE id=? AND request_id=?',(graph_id,run_id))
    state=db.execute('SELECT state FROM resources WHERE id=?',(graph_id,)).fetchone()
    backend=db.execute('SELECT 1 FROM graph_backends WHERE id=?',(graph_id,)).fetchone()
    assert state and state['state']=='deleted' and backend is None, 'Catalog row not retired'

runtime.close()
print(json.dumps({'graph_id':graph_id,'test_graph_removed':True}))
"""
# The control plane has no interpreter; run the removal in a helper that mounts the
# registry volume read-write and the same rootless Docker socket.
volumes = _control.mounts(args.container)
socket = next(
    m["Source"]
    for m in _control.inspect(args.container)["Mounts"]
    if m["Destination"] == "/var/run/docker.sock"
)
try:
    output = _control.helper(
        script,
        json.dumps(state),
        volumes=[(volumes["/data/docling"], "/data/docling", False)],
        extra=["-v", socket + ":/var/run/docker.sock"],
    )
except _control.CommandFailed:
    raise SystemExit(
        "Cleanup refused or failed; inspect the exact test graph before retrying"
    ) from None
print(output.strip())
args.state.with_name("cleanup.json").write_text(output)
