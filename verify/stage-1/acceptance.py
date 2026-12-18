#!/usr/bin/env python3
import concurrent.futures as cf, json, os, random, re, sys, time
import urllib.error as ue, urllib.parse as up, urllib.request as ur

VR = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
VF, UA, FB, NF, AR, AE, AP, TT, IKR, UR, ST = (
 "validation_failed", "unauthenticated", "forbidden", "not_found",
 "already_released", "already_exploited", "already_planned",
 "token_taken", "idempotency_key_reuse", "unknown_release", "stale_time"
)
TF, TS, TO, LZ = "tok-feed", "tok-scan", "tok-ops", "libz"
D = lambda p, v, d: {"package": p, "version": v, "day": d}
PV = lambda p, v: {"package": p, "version": v}
RG = lambda i, f: [{"introduced": i, "fixed": f}]
AD = lambda a, p, r, s, l, d: {"advisory_id": a, "package": p, "ranges": r, "severity": s, "likelihood": l, "day": d}
RST = lambda t, d, f=TF, s=TS, o=TO: {"teams": t, "deployments": d, "feed_token": f, "scanner_token": s, "ops_token": o}

def pv(v):
 m = VR.match(v)
 if not m: raise ValueError(v)
 return (int(m[1]), int(m[2]), int(m[3]))
def in_rs(v, rs):
 for r in rs:
  i = pv(r["introduced"]) if r["introduced"] is not None else None
  f = pv(r["fixed"]) if r["fixed"] is not None else None
  if (i is None or v >= i) and (f is None or v < f): return True
 return False
def fbd(s): return 7 if s >= 90 else (30 if s >= 70 else (90 if s >= 40 else 180))

class Model:
 def __init__(self): self.day = 0; self.ft = self.st = self.ot = ""; self.deps = {}; self.rels = set(); self.advs = {}; self.exps = {}; self.plans = {}
 def reset(self, b):
  self.day = 0; self.ft, self.st, self.ot = b["feed_token"], b["scanner_token"], b["ops_token"]
  self.deps = {d["deployment_id"]: {"t": d["team_id"], "c": d["criticality"], "w": list(d["windows"]), "p": {}, "ls": None} for d in b["deployments"]}
  self.rels, self.advs, self.exps, self.plans = set(), {}, {}, {}
 def add_rel(self, p, v, d): self.day = max(self.day, d); self.rels.add((p, v))
 def add_adv(self, aid, pkg, rs, sev, d):
  self.day = max(self.day, d); self.advs[aid] = {"pkg": pkg, "rs": rs, "sev": sev, "ed": None}
  for did, dep in self.deps.items():
   if pkg in dep["p"] and in_rs(pv(dep["p"][pkg]), rs):
    self.exps[(did, aid)] = {"pkg": pkg, "v": dep["p"][pkg], "od": d, "fb": d + fbd(sev)}
 def exploited(self, aid, d): self.day = max(self.day, d); self.advs[aid]["ed"] = d
 def scan(self, did, pkgs, d):
  self.day = max(self.day, d); dep = self.deps[did]
  dep["p"] = {p["package"]: p["version"] for p in pkgs}; dep["ls"] = d
  for aid, adv in self.advs.items():
   k, pkg = (did, aid), adv["pkg"]; v = dep["p"].get(pkg)
   if v is not None and in_rs(pv(v), adv["rs"]):
    if k in self.exps: self.exps[k]["v"] = v
    else: self.exps[k] = {"pkg": pkg, "v": v, "od": d, "fb": d + fbd(adv["sev"])}
   else: self.exps.pop(k, None)
 def change(self, did, d, crit=None, wins=None):
  self.day = max(self.day, d)
  if crit is not None: self.deps[did]["c"] = crit
  if wins is not None: self.deps[did]["w"] = list(wins)
 def add_plan(self, d, plan): self.day = max(self.day, d); self.plans[d] = plan
 def validate_plan(self, d, sl, upgs):
  if len(upgs) > sl: return f"len>{sl}"
  seen = set()
  for u in upgs:
   did, pkg, ver = u.get("deployment_id"), u.get("package"), u.get("version")
   if did not in self.deps: return f"unk {did}"
   dep = self.deps[did]
   if (d % 7) not in dep["w"] or pkg not in dep["p"] or (pkg, ver) not in self.rels or pv(ver) <= pv(dep["p"][pkg]) or (did, pkg) in seen: return f"bad {u}"
   seen.add((did, pkg))
  if len(upgs) < sl:
   for (did, aid) in self.exps:
    dep = self.deps[did]; pkg = self.advs[aid]["pkg"]
    if (d % 7) not in dep["w"] or (did, pkg) in seen: continue
    cur, rs = pv(dep["p"][pkg]), self.advs[aid]["rs"]
    for rp, rv in self.rels:
     if rp == pkg and pv(rv) > cur and not in_rs(pv(rv), rs): return f"missed {did}/{pkg}->{rv}"
  return None
 def gd(self, did):
  d = self.deps[did]
  return {"deployment_id":did,"team_id":d["t"],"criticality":d["c"],"windows":list(d["w"]),"packages":[PV(p,d["p"][p]) for p in sorted(d["p"])],"last_scan_day":d["ls"]}
 def ge(self, tid=None, limit=100, after=None):
  ak = tuple(after.split("/", 1)) if after else None; out = []
  for k in sorted(self.exps):
   d_id, a_id = k
   if (tid and self.deps[d_id]["t"] != tid) or (ak and k <= ak): continue
   e, a = self.exps[k], self.advs[a_id]
   out.append({"deployment_id":d_id,"advisory_id":a_id,"package":e["pkg"],"version":e["v"],"opened_day":e["od"],"fix_by":e["fb"],"exploited":a["ed"] is not None,"overdue":self.day>e["fb"]})
  return {"exposures":out[:limit],"has_more":len(out)>limit}
 def sm(self):
  d = self.day; ov = ex = risk = 0
  for (did, aid), e in self.exps.items():
   dep, adv = self.deps[did], self.advs[aid]
   io, ie = d > e["fb"], adv["ed"] is not None and adv["ed"] <= d
   ov += int(io); ex += int(adv["ed"] is not None)
   risk += dep["c"] * adv["sev"] * (10 if ie else 1) * (5 if io else 1)
  return {"day":d,"open_exposures":len(self.exps),"overdue":ov,"exploited_open":ex,"risk":risk}

class Client:
 def __init__(self, base): self.base = base.rstrip("/")
 def req(self, m, path, tok=None, body=None, raw=None, ikey=None, timeout=2.0):
  h = {}; data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
  if data is not None: h["Content-Type"] = "application/json"
  if tok is not None: h["Authorization"] = f"Bearer {tok}"
  if ikey is not None: h["Idempotency-Key"] = ikey
  r = ur.Request(f"{self.base}{path}", data=data, headers=h, method=m)
  try:
   with ur.urlopen(r, timeout=timeout) as resp: b = resp.read(); return resp.status, (json.loads(b.decode()) if b else None)
  except ue.HTTPError as e:
   b = e.read()
   try: return e.code, (json.loads(b.decode()) if b else None)
   except Exception: return e.code, b.decode(errors="replace")

def eq(a, b, msg=""):
 if a != b: raise AssertionError(f"{msg}: actual={a!r} expected={b!r}")
def err(s, b, es, ec, msg=""):
 if s != es or not isinstance(b, dict) or not isinstance(b.get("error"), dict) or b["error"].get("code") != ec or not isinstance(b["error"].get("message"), str) or not b["error"]["message"]:
  raise AssertionError(f"{msg}: {es}/{ec} vs {s}/{b!r}")
def base_reset():
 return RST([{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t2", "token": "tok-t2"}], [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}, {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1, 4]}])
def do_reset(c, m, p=None):
 p = p or base_reset(); eq(c.req("POST", "/_test/reset", body=p, timeout=10.0)[0], 204, "reset"); m.reset(p)
def P(c, p, t, k, b): return c.req("POST", p, tok=t, ikey=k, body=b)
def G(c, p, t): return c.req("GET", p, tok=t)
def rel(c, p, v, d, k, t=TF): return P(c, "/releases", t, k, D(p, v, d))
def scn(c, d, p, dy, k, t=TS): return P(c, f"/deployments/{d}/scans", t, k, {"day": dy, "packages": p})

def t_health_reset(c):
 eq(c.req("GET","/health")[0],200); m=Model(); do_reset(c,m)
 eq(rel(c,LZ,"1.0.0",1,"r1")[0],201)
 tt=[{"team_id":"t1","token":"t"}]
 for bad in [b"{",RST([],[],"","s","o"),RST([{"team_id":"t1","token":"x"}],[],"x","s","o"),RST(tt,[{"deployment_id":"d1","team_id":"m","criticality":3,"windows":[0]}],"f","s","o"),RST(tt,[{"deployment_id":"d1","team_id":"t1","criticality":6,"windows":[0]}],"f","s","o"),RST(tt,[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,0]}],"f","s","o"),{**RST(tt,[],"f","s","o"),"x":1}]:
  err(*c.req("POST","/_test/reset",raw=bad if isinstance(bad,bytes) else None,body=None if isinstance(bad,bytes) else bad,timeout=10.0),422,VF)
 err(*rel(c,LZ,"1.0.0",1,"r2"),409,AR)

def t_auth_order(c):
 m = Model(); do_reset(c, m)
 err(*G(c, "/summary", None), 401, UA); err(*G(c, "/summary", "bad"), 401, UA)
 err(*c.req("POST", "/deployments/m/scans", tok="bad", raw=b"{"), 401, UA)
 err(*c.req("POST", "/deployments/m/scans", tok="tok-t1", raw=b"{"), 403, FB)
 err(*G(c, "/advisories/m", TF), 403, FB)
 err(*c.req("POST", "/deployments/m/scans", tok=TS, ikey="k1", raw=b"{"), 404, NF)
 err(*G(c, "/deployments/d2", "tok-t1"), 404, NF); err(*G(c, "/exposures?deployment_id=d2", "tok-t1"), 404, NF)
 eq(G(c, "/deployments/d1", "tok-t1"), (200, {"deployment": m.gd("d1")}))

def t_validation_stale(c):
 m = Model(); do_reset(c, m)
 for i, v in enumerate(["1.2", "1.2.3.4", "01.0.0", "v1.0.0", "1.0.0-a", "1000000000.0.0", "-1.0.0"]): err(*rel(c, LZ, v, 0, f"bv{i}"), 422, VF)
 for i, p in enumerate(["", "-a", "A", "a_b", "a"*65, "a.b"]): err(*rel(c, p, "1.0.0", 0, f"bp{i}"), 422, VF)
 err(*P(c, "/releases", TF, "ef", {**D(LZ, "1.0.0", 0), "x": 1}), 422, VF); err(*rel(c, LZ, "1.0.0", True, "bl"), 422, VF)
 eq(rel(c, LZ, "1.9.0", 0, "r9")[0], 201); eq(rel(c, LZ, "1.10.0", 0, "r10")[0], 201)
 err(*P(c, "/advisories", TF, "abr", AD("A1", LZ, RG("1.10.0", "1.9.0"), 50, 1, 0)), 422, VF)
 err(*scn(c, "d1", [PV(LZ, "1.0.0")], 100, "sf"), 409, UR)
 eq(rel(c, LZ, "2.0.0", 5, "r5")[0], 201); err(*rel(c, LZ, "2.1.0", 4, "r4"), 409, ST)

def t_tokens_idem(c):
 m=Model(); do_reset(c,m)
 for k in [None,"","x"*201]: err(*rel(c,LZ,"1.0.0",1,k),422,VF)
 b1=D(LZ,"1.0.0",2); s1,r1=P(c,"/releases",TF,"k1",b1); eq(s1,201)
 eq(rel(c,LZ,"2.0.0",10,"k2")[0],201); eq(P(c,"/releases",TF,"k1",b1),(s1,r1))
 err(*rel(c,LZ,"3.0.0",10,"k1"),409,IKR)
 err(*P(c,"/advisories",TF,"k1",AD("A1",LZ,RG("1.0.0","2.0.0"),80,1,10)),409,IKR)
 b2=D(LZ,"1.0.0",10); sf,bf=P(c,"/releases",TF,"kf",b2); err(sf,bf,409,AR); eq(P(c,"/releases",TF,"kf",b2),(sf,bf))
 eq(P(c,"/tokens",TO,"t1",{"role":"feed","token":"tok-feed-2","day":11}),(200,{"token":{"role":"feed","day":11}}))
 err(*rel(c,LZ,"3.0.0",11,"ko"),401,UA); err(*P(c,"/tokens",TO,"t2",{"team_id":"t1","token":TF,"day":11}),409,TT)
 eq(P(c,"/releases","tok-feed-2","k1",b1),(s1,r1))
 err(*P(c,"/tokens",TO,"tb1",{"role":"feed","team_id":"t1","token":"x","day":11}),422,VF)
 err(*P(c,"/tokens",TO,"tb2",{"role":"ops","token":"x","day":11}),422,VF)
 err(*P(c,"/tokens",TO,"tb3",{"team_id":"none","token":"x","day":11}),404,NF)

def t_flow_export_import(c):
 m=Model(); do_reset(c,m)
 for i,(p,v) in enumerate([(LZ,"1.0.0"),(LZ,"1.1.0"),(LZ,"1.2.0"),("ossl","3.0.0")]):
  eq(rel(c,p,v,0,f"r{i}")[0],201); m.add_rel(p,v,0)
 pkgs=[PV("ossl","3.0.0"),PV(LZ,"1.0.0")]
 s,b=scn(c,"d1",pkgs,1,"s1"); m.scan("d1",pkgs,1); eq((s,b),(200,{"deployment":m.gd("d1")}))
 eq(P(c,"/advisories",TF,"a1",AD("A1",LZ,RG("1.0.0","1.2.0"),90,500,2))[0],201); m.add_adv("A1",LZ,RG("1.0.0","1.2.0"),90,2)
 pkgs2=[PV(LZ,"1.1.0"),PV("ossl","3.0.0")]
 eq(scn(c,"d1",pkgs2,3,"s2")[0],200); m.scan("d1",pkgs2,3); eq(G(c,"/exposures","tok-t1"),(200,m.ge(tid="t1")))
 eq(P(c,"/deployments/d1/changes",TO,"c1",{"day":4,"criticality":5})[0],200); m.change("d1",4,crit=5)
 eq(P(c,"/advisories/A1/exploited",TF,"e1",{"day":5})[0],200); m.exploited("A1",5); eq(G(c,"/summary",TO),(200,m.sm()))
 s,b=P(c,"/plans",TO,"p10",{"day":10,"slots":5}); eq(s,201)
 upgs=b["plan"]["upgrades"]; e=m.validate_plan(10,5,upgs)
 if e: raise AssertionError(e)
 m.add_plan(10,b["plan"]); eq(upgs,[{"deployment_id":"d1","package":LZ,"version":"1.2.0"}])
 err(*P(c,"/plans",TO,"p10d",{"day":10,"slots":5}),409,AP); eq(G(c,"/summary",TO),(200,m.sm()))
 s,exp_doc=c.req("GET","/_test/export",tok=TO,timeout=10.0); eq(s,200); do_reset(c,Model())
 err(*c.req("POST","/_test/import",body={"bad":1},timeout=10.0),422,VF); eq(G(c,"/summary",TO)[1]["open_exposures"],0)
 eq(c.req("POST","/_test/import",body=exp_doc,timeout=10.0)[0],204); eq(G(c,"/summary",TO),(200,m.sm()))
 eq(P(c,"/plans",TO,"p10",{"day":10,"slots":5})[1]["plan"]["upgrades"],upgs)

def t_differential(c,seed=20261218,steps=50):
 rng,m=random.Random(seed),Model()
 teams=[{"team_id":f"t{i}","token":f"tk{i}"} for i in range(4)]
 deps=[{"deployment_id":f"d{i:02d}","team_id":f"t{i%4}","criticality":rng.randint(1,5),"windows":sorted(rng.sample(range(7),rng.randint(1,4)))} for i in range(10)]
 do_reset(c,m,RST(teams,deps,"tf","ts","to"))
 pkgs,vers=["p0","p1","p2","p3"],["0.1.0","0.2.0","1.0.0","1.2.0","1.10.0","2.0.0"]
 day=ai=kc=0
 for st in range(steps):
  if rng.random()<0.35: day+=rng.randint(1,3)
  op=rng.choices(["rel","adv","exp","scan","chg","plan","exps","sum"],[20,15,8,25,8,12,6,6])[0]
  kc+=1; ik=f"d-{kc}"
  if op=="rel":
   p,v=rng.choice(pkgs),rng.choice(vers); s,b=rel(c,p,v,day,ik,m.ft)
   if (p,v) in m.rels: err(s,b,409,AR)
   else: eq(s,201); m.add_rel(p,v,day)
  elif op=="adv":
   ai+=1; aid,p=f"A{ai}",rng.choice(pkgs); v1,v2=sorted(rng.sample(vers,2),key=pv)
   rs,sev=RG(v1,v2),rng.choice([20,50,75,95])
   eq(P(c,"/advisories",m.ft,ik,AD(aid,p,rs,sev,rng.randint(0,1000),day))[0],201); m.add_adv(aid,p,rs,sev,day)
  elif op=="exp" and m.advs:
   aid=rng.choice(list(m.advs)); s,b=P(c,f"/advisories/{aid}/exploited",m.ft,ik,{"day":day})
   if m.advs[aid]["ed"] is not None: err(s,b,409,AE)
   else: eq(s,200); m.exploited(aid,day)
  elif op=="scan":
   did=rng.choice(list(m.deps)); bp={}
   for p,v in m.rels: bp.setdefault(p,[]).append(v)
   if not bp: continue
   sp=[PV(p,rng.choice(bp[p])) for p in rng.sample(list(bp),rng.randint(0,len(bp)))]
   s,b=scn(c,did,sp,day,ik,m.st); m.scan(did,sp,day); eq((s,b),(200,{"deployment":m.gd(did)}))
  elif op=="chg":
   did=rng.choice(list(m.deps)); cr,wi=rng.randint(1,5),sorted(rng.sample(range(7),rng.randint(1,4)))
   eq(P(c,f"/deployments/{did}/changes",m.ot,ik,{"day":day,"criticality":cr,"windows":wi})[0],200); m.change(did,day,cr,wi)
  elif op=="plan":
   sl=rng.randint(0,4); s,b=P(c,"/plans",m.ot,ik,{"day":day,"slots":sl})
   if day in m.plans: err(s,b,409,AP)
   else:
    eq(s,201); upgs=b["plan"]["upgrades"]; e=m.validate_plan(day,sl,upgs)
    if e: raise AssertionError(f"st{st}: {e}")
    m.add_plan(day,b["plan"]); bd={}
    for u in upgs: bd.setdefault(u["deployment_id"],{})[u["package"]]=u["version"]
    for did,upd in bd.items():
     kc+=1; cur=dict(m.deps[did]["p"]); cur.update(upd); sp=[PV(p,v) for p,v in cur.items()]
     eq(scn(c,did,sp,day,f"d-{kc}",m.st)[0],200); m.scan(did,sp,day)
  elif op=="exps":
   col,after=[],None
   while True:
    qs="limit=3"+(f"&after={up.quote(after,safe='')}" if after else "")
    s,b=G(c,f"/exposures?{qs}",m.ot); eq(s,200); col.extend(b["exposures"])
    if not b["has_more"]: break
    last=b["exposures"][-1]; after=f"{last['deployment_id']}/{last['advisory_id']}"
   eq(col,m.ge(limit=500)["exposures"],f"st{st}")
  elif op=="sum": eq(G(c,"/summary",m.ot),(200,m.sm()),f"st{st}")
 eq(G(c,"/summary",m.ot),(200,m.sm()),"final")

def t_concurrency(c):
 do_reset(c, Model())
 with cf.ThreadPoolExecutor(max_workers=25) as p:
  if any(s != 201 for s in p.map(lambda i: rel(c, f"pkg-{i%5}", f"1.{i}.0", 1, f"c{i}")[0], range(50))): raise AssertionError("conc")
  if any(s != 201 for s in p.map(lambda _: rel(c, "pkg-0", "9.0.0", 2, "cdup")[0], range(20))): raise AssertionError("conc retry")

def main():
 c=Client(os.environ.get("BASE_URL") or (sys.argv[1] if len(sys.argv)>1 else "http://localhost:8080"))
 dl=time.monotonic()+60.0
 while time.monotonic()<dl:
  try:
   if c.req("GET","/health",timeout=2.0)[0]==200: break
  except Exception: pass
  time.sleep(0.25)
 else: raise RuntimeError("unhealthy")
 for fn in (t_health_reset,t_auth_order,t_validation_stale,t_tokens_idem,t_flow_export_import,t_differential,t_concurrency):
  fn(c); print("PASS",fn.__name__)
 print("ALL PASS"); return 0

if __name__ == "__main__": sys.exit(main())
