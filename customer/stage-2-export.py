import os, json, base64, urllib.request
base=os.environ["BASE_URL"]
def call(path, data=None, token=None, key=None):
    headers={"Content-Type":"application/json"}
    if token: headers["Authorization"]="Bearer "+token
    if key: headers["Idempotency-Key"]=key
    with urllib.request.urlopen(urllib.request.Request(base+path, data=json.dumps(data).encode() if data is not None else None, headers=headers)) as r:
        return r.read()
call("/_test/reset", dict(teams=[dict(team_id="t",token="team")],deployments=[dict(deployment_id="legacy",team_id="t",criticality=3,windows=[0,1,2,3,4,5,6])],feed_token="feed",scanner_token="scan",ops_token="ops"))
call("/releases",dict(package="old",version="1.0.0",day=0),"feed","legacy-release")
call("/deployments/legacy/scans",dict(packages=[dict(package="old",version="1.0.0")],day=1),"scan","legacy-scan")
print("EXPORT",base64.b64encode(call("/_test/export")).decode())
