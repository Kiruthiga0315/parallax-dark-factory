#!/usr/bin/env python3
import concurrent.futures as cf,functools as ft,json,os,random,re,time
import urllib.error as ue,urllib.request as ur

N=r"(0|[1-9][0-9]{0,8})"; NN=r"(?:0|[1-9][0-9]{0,8})"; NR=re.compile(f"^{N}$"); PR=re.compile(f"^{N}\\.{N}\\.{N}$")
WR=re.compile(f"^{N}\\.{N}\\.{N}(?:-([0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*))?(?:\\+([0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*))?$")
HR=re.compile(f"^(?:{N}!)?({NN}(?:\\.{NN}){{0,4}})(?:(a|b|rc|\\.post|\\.dev){N})?$")
CR=re.compile(f"^(?:{N}:)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?$")
ECOS=("plain","wren","heron","crane")
VF,UA,FB,NF,AR,AP,AY,UR,ST,IKR=("validation_failed","unauthenticated","forbidden","not_found","already_released","already_planned","already_yanked","unknown_release","stale_time","idempotency_key_reuse")
TF,TS,TO,LZ="tok-feed","tok-scan","tok-ops","libz"
PV=lambda p,v,e=None:({"ecosystem":e,"package":p,"version":v} if e else {"package":p,"version":v})
RG=lambda i,f:[{"introduced":i,"fixed":f}]
RST=lambda t,d,f=TF,s=TS,o=TO:{"teams":t,"deployments":d,"feed_token":f,"scanner_token":s,"ops_token":o}

_nd=lambda s:tuple((0,) if c=="~" else ((2,) if c=="." else ((3,) if c=="+" else (1,c))) for c in s)+((0.5,),)
def _pk(s):
 if any(len(r)>9 for r in re.findall(r"[0-9]+",s)): raise ValueError(s)
 return [(_nd(a),int(b) if b else 0) for a,b in re.findall(r"([^0-9]*)([0-9]*)",s) if a or b]
def pver(e,v):
 assert isinstance(v,str) and len(v)<=64 and e in ECOS
 if e=="plain": m=PR.match(v); return tuple(int(m[i]) for i in (1,2,3))
 if e=="wren":
  m=WR.match(v); c=(int(m[1]),int(m[2]),int(m[3]))
  return (c,1,()) if m[4] is None else (c,0,tuple((1,int(x)) if (x.isdigit() and NR.match(x)) else (0,x) for x in m[4].split(".")))
 if e=="heron":
  m=HR.match(v); rl=[int(x) for x in m[2].split(".")]; rl+=[0]*(5-len(rl))
  return (int(m[1]) if m[1] else 0,tuple(rl),{".dev":0,"a":1,"b":2,"rc":3,None:4,".post":5}[m[3]],int(m[4]) if m[4] else 0)
 m=CR.match(v); return (int(m[1]) if m[1] else 0,_pk(m[2]),_pk(m[3] if m[3] is not None else "0"))
def cmpv(e,a,b):
 ka,kb=pver(e,a),pver(e,b)
 if e!="crane": return (ka>kb)-(ka<kb)
 if ka[0]!=kb[0]: return (ka[0]>kb[0])-(ka[0]<kb[0])
 pad=(_nd(""),0)
 for pa,pb in ((ka[1],kb[1]),(ka[2],kb[2])):
  n=max(len(pa),len(pb)); xa,xb=pa+[pad]*(n-len(pa)),pb+[pad]*(n-len(pb))
  if xa!=xb: return (xa>xb)-(xa<xb)
 return 0
def ckey(e,v):
 k=pver(e,v)
 if e!="crane": return k
 pad=(_nd(""),0); st=lambda p:tuple(p[:max([i+1 for i,x in enumerate(p) if x!=pad] or [0])])
 return (k[0],st(k[1]),st(k[2]))
in_rs=lambda e,v,rs:any((r["introduced"] is None or cmpv(e,v,r["introduced"])>=0) and (r["fixed"] is None or cmpv(e,v,r["fixed"])<0) for r in rs)
fbd=lambda s:7 if s>=90 else (30 if s>=70 else (90 if s>=40 else 180))

class Model:
 def __init__(s): s.day=0; s.ft=s.st=s.ot=""; s.deps={}; s.rels={}; s.yk=set(); s.advs={}; s.exps={}; s.plans={}; s.fz={}
 def rs(s,b):
  s.day=0; s.ft,s.st,s.ot=b["feed_token"],b["scanner_token"],b["ops_token"]
  s.deps={d["deployment_id"]:{"t":d["team_id"],"c":d["criticality"],"w":list(d["windows"]),"p":{},"ls":None} for d in b["deployments"]}
  s.rels,s.yk,s.advs,s.exps,s.plans,s.fz={},set(),{},{},{},{}
 def ar(s,e,p,v,d): s.day=max(s.day,d); s.rels[(e,p,ckey(e,v))]=v
 def yk_(s,e,p,v,d): s.day=max(s.day,d); s.yk.add((e,p,ckey(e,v)))
 def fz_(s,did,f,u,d): s.day=max(s.day,d); s.fz.setdefault(did,[]).append((f,u))
 def iz(s,did,d): return any(f<=d<=u for f,u in s.fz.get(did,()))
 def aa(s,aid,e,p,rs,sev,d):
  s.day=max(s.day,d); s.advs[aid]={"e":e,"p":p,"rs":rs,"s":sev,"ed":None}
  for did,dep in s.deps.items():
   if (e,p) in dep["p"] and in_rs(e,dep["p"][(e,p)],rs): s.exps[(did,aid)]={"e":e,"p":p,"v":dep["p"][(e,p)],"od":d,"fb":d+fbd(sev)}
 def sc(s,did,ps,d):
  s.day=max(s.day,d); dep=s.deps[did]; dep["p"]={(p.get("ecosystem","plain"),p["package"]):p["version"] for p in ps}; dep["ls"]=d
  for aid,adv in s.advs.items():
   k,ep=(did,aid),(adv["e"],adv["p"]); v=dep["p"].get(ep)
   if v is not None and in_rs(adv["e"],v,adv["rs"]):
    if k in s.exps: s.exps[k]["v"]=v
    else: s.exps[k]={"e":adv["e"],"p":adv["p"],"v":v,"od":d,"fb":d+fbd(adv["s"])}
   else: s.exps.pop(k,None)
 def ap(s,d,pl): s.day=max(s.day,d); s.plans[d]=pl
 def vp(s,d,sl,upgs):
  seen,sh,used=set(),set(),0
  for u in upgs:
   did,e,p,v=u.get("deployment_id"),u.get("ecosystem"),u.get("package"),u.get("version")
   if did not in s.deps or e not in ECOS: return f"unk {u}"
   dep=s.deps[did]; rk=(e,p,ckey(e,v))
   if (d%7) not in dep["w"] or s.iz(did,d) or (e,p) not in dep["p"] or rk not in s.rels or rk in s.yk or s.rels[rk]!=v or cmpv(e,v,dep["p"][(e,p)])<=0 or (did,e,p) in seen: return f"bad {u}"
   seen.add((did,e,p))
   if e=="plain": used+=1
   elif rk not in sh: sh.add(rk); used+=1
  if used>sl: return f"slots {used}>{sl}"
  for (did,aid) in s.exps:
   dep,adv=s.deps[did],s.advs[aid]; e,p=adv["e"],adv["p"]
   if (d%7) not in dep["w"] or s.iz(did,d) or (did,e,p) in seen: continue
   cur=dep["p"][(e,p)]
   for (re_,rp,rk),rv in s.rels.items():
    if re_==e and rp==p and (re_,rp,rk) not in s.yk and cmpv(e,rv,cur)>0 and not in_rs(e,rv,adv["rs"]) and used+(0 if (e!="plain" and (re_,rp,rk) in sh) else 1)<=sl: return f"missed {did}/{e}/{p}"
  return None
 def gd(s,did):
  d=s.deps[did]
  return {"deployment_id":did,"team_id":d["t"],"criticality":d["c"],"windows":list(d["w"]),"packages":[{"ecosystem":e,"package":p,"version":d["p"][(e,p)]} for (e,p) in sorted(d["p"])],"last_scan_day":d["ls"]}
 def ge(s,eco=None):
  out=[{"deployment_id":di,"advisory_id":ai,"ecosystem":e["e"],"package":e["p"],"version":e["v"],"opened_day":e["od"],"fix_by":e["fb"],"exploited":s.advs[ai]["ed"] is not None,"overdue":s.day>e["fb"]} for (di,ai),e in sorted(s.exps.items()) if not eco or e["e"]==eco]
  return {"exposures":out[:100],"has_more":len(out)>100}
 def sm(s):
  d=s.day; ov=ex=rk=0
  for (did,aid),e in s.exps.items():
   dep,adv=s.deps[did],s.advs[aid]; io,ie=d>e["fb"],adv["ed"] is not None and adv["ed"]<=d
   ov+=int(io); ex+=int(adv["ed"] is not None); rk+=dep["c"]*adv["s"]*(10 if ie else 1)*(5 if io else 1)
  return {"day":d,"open_exposures":len(s.exps),"overdue":ov,"exploited_open":ex,"risk":rk}

class Client:
 def __init__(s,b): s.b=b.rstrip("/")
 def req(s,m,p,tok=None,body=None,raw=None,ikey=None,timeout=2.0):
  h={}; d=raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
  if d is not None: h["Content-Type"]="application/json"
  if tok: h["Authorization"]=f"Bearer {tok}"
  if ikey: h["Idempotency-Key"]=ikey
  r=ur.Request(f"{s.b}{p}",data=d,headers=h,method=m)
  try:
   with ur.urlopen(r,timeout=timeout) as rp:
    b=rp.read(); t=b.decode(errors="replace")
    return rp.status,(json.loads(t) if b and "json" in rp.headers.get("Content-Type","") else (t if b else None))
  except ue.HTTPError as e:
   b=e.read()
   try: return e.code,(json.loads(b.decode()) if b else None)
   except Exception: return e.code,b.decode(errors="replace")

def eq(a,b,msg=""):
 if a!=b: raise AssertionError(f"{msg}: actual={a!r} expected={b!r}")
def err(s,b,es,ec,msg=""):
 if s!=es or not isinstance(b,dict) or b.get("error",{}).get("code")!=ec or not b["error"].get("message"): raise AssertionError(f"{msg}: actual={s}/{b!r} expected={es}/{ec}")
def do_reset(c,m,p=None):
 p=p or RST([{"team_id":"t1","token":"tok-t1"},{"team_id":"t2","token":"tok-t2"}],[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,1,2,3,4,5,6]},{"deployment_id":"d2","team_id":"t2","criticality":5,"windows":[0,1,2,3,4,5,6]}])
 eq(c.req("POST","/_test/reset",body=p,timeout=10.0)[0],204,"reset"); m.rs(p)
P=lambda c,p,t,k,b:c.req("POST",p,tok=t,ikey=k,body=b)
G=lambda c,p,t:c.req("GET",p,tok=t)
rel=lambda c,p,v,d,k,e=None,t=TF:P(c,"/releases",t,k,{**({"ecosystem":e} if e else {}),"package":p,"version":v,"day":d})
adv=lambda c,i,p,rs,s,l,d,k,e=None:P(c,"/advisories",TF,k,{**({"ecosystem":e} if e else {}),"advisory_id":i,"package":p,"ranges":rs,"severity":s,"likelihood":l,"day":d})
scn=lambda c,d,ps,dy,k,t=TS:P(c,f"/deployments/{d}/scans",t,k,{"day":dy,"packages":ps})

def t_s1_inherited(c):
 eq(c.req("GET","/health")[0],200); do_reset(c,Model())
 err(*G(c,"/summary",None),401,UA); err(*c.req("POST","/deployments/m/scans",tok="tok-t1",raw=b"{"),403,FB)
 err(*c.req("POST","/deployments/m/scans",tok=TS,ikey="k1",raw=b"{"),404,NF); err(*G(c,"/deployments/d2","tok-t1"),404,NF)
 s,b=rel(c,LZ,"1.0.0",1,"r1"); eq(s,201); eq(b["release"]["ecosystem"],"plain")
 eq(rel(c,LZ,"2.0.0",5,"r2")[0],201); err(*rel(c,LZ,"2.1.0",4,"r3"),409,ST); eq(rel(c,LZ,"1.0.0",1,"r1"),(s,b)); err(*rel(c,LZ,"3.0.0",5,"r1"),409,IKR)
 eq(P(c,"/tokens",TO,"tk1",{"role":"feed","token":"tf2","day":6}),(200,{"token":{"role":"feed","day":6}}))
 err(*rel(c,LZ,"3.0.0",6,"r4"),401,UA); eq(rel(c,LZ,"1.0.0",1,"r1",t="tf2"),(s,b))
 s,doc=c.req("GET","/_test/export",tok=TO,timeout=10.0); eq(s,200); do_reset(c,Model())
 err(*c.req("POST","/_test/import",body={"b":1},timeout=10.0),422,VF); eq(c.req("POST","/_test/import",body=doc,timeout=10.0)[0],204); eq(rel(c,LZ,"1.0.0",1,"r1",t="tf2"),(201,b))

def t_ecosystems_versions(c):
 m=Model(); do_reset(c,m)
 err(*rel(c,LZ,"1.0.0",0,"be",e="npm"),422,VF); err(*rel(c,LZ,"1."+"0"*63,0,"bl",e="crane"),422,VF)
 for i,(e,v) in enumerate([("wren","1.0.0+a"),("heron","2.0"),("crane","1.0-0"),("crane","1.01-02")]): eq(rel(c,LZ,v,0,f"e{i}",e=e)[0],201); m.ar(e,LZ,v,0)
 for e,v,k in [("wren","1.0.0+b","dw"),("heron","0!2.0.0","dh"),("crane","1.0","dc1"),("crane","1.1-2","dc2")]: err(*rel(c,LZ,v,0,k,e=e),409,AR)
 err(*adv(c,"Ab",LZ,RG("1.0.0-1","1.0.0-alpha"),50,1,0,"ab",e="wren"),422,VF)
 for aid,e,rs,sev,k in [("Aw","wren",RG("1.0.0-alpha","1.0.0-1"),50,"aw"),("Ah","heron",RG("2.0a1","2.0"),80,"ah"),("Ac","crane",RG("1.0~rc1","1.0"),70,"ac")]: eq(adv(c,aid,LZ,rs,sev,1,0,k,e=e)[0],201); m.aa(aid,e,LZ,rs,sev,0)
 for e,v,k in [("heron","2.0rc1","rh2"),("crane","1.0~rc1","rc2")]: eq(rel(c,LZ,v,0,k,e=e)[0],201); m.ar(e,LZ,v,0)
 sp=[PV(LZ,"1.0~rc1","crane"),PV(LZ,"2.0rc1","heron")]; eq(scn(c,"d1",sp,1,"s1"),(200,{"deployment":(m.sc("d1",sp,1) or m.gd("d1"))}))
 eq(G(c,"/exposures?ecosystem=heron",TO),(200,m.ge(eco="heron"))); err(*G(c,"/exposures?ecosystem=bad",TO),422,VF)

def t_yanks_freezes_slots(c):
 m=Model(); do_reset(c,m)
 for i,(e,p,v) in enumerate([("heron",LZ,"1.0"),("heron",LZ,"2.0"),("heron",LZ,"3.0"),("plain","p1","1.0.0"),("plain","p1","2.0.0")]): eq(rel(c,p,v,0,f"r{i}",e=e)[0],201); m.ar(e,p,v,0)
 eq(adv(c,"A1",LZ,RG("1.0","2.0"),90,1,0,"a1",e="heron")[0],201); m.aa("A1","heron",LZ,RG("1.0","2.0"),90,0)
 eq(adv(c,"A2","p1",RG("1.0.0","2.0.0"),50,1,0,"a2")[0],201); m.aa("A2","plain","p1",RG("1.0.0","2.0.0"),50,0)
 for d in ("d1","d2"): sp=[PV(LZ,"1.0","heron"),PV("p1","1.0.0")]; eq(scn(c,d,sp,1,f"s{d}")[0],200); m.sc(d,sp,1)
 Y=lambda v,k,t=TF:P(c,"/yanks",t,k,{"ecosystem":"heron","package":LZ,"version":v,"day":2})
 err(*Y("2.0","yf",TO),403,FB); err(*Y("9.0","yu"),409,UR); eq(Y("2.0.0","y1"),(200,{"yank":{"ecosystem":"heron","package":LZ,"version":"2.0","day":2}})); m.yk_("heron",LZ,"2.0",2); err(*Y("2.0","y2"),409,AY)
 F=lambda d,f,u,k,t=TO:P(c,"/freezes",t,k,{"deployment_id":d,"from":f,"until":u,"day":2})
 err(*F("d2",3,4,"f4","tok-t1"),404,NF); err(*F("d1",1,2,"fb"),422,VF); eq(F("d2",3,4,"f1","tok-t2")[0],201); m.fz_("d2",3,4,2)
 for dy,sl,k in [(3,2,"p3"),(5,1,"p5")]:
  s,b=P(c,"/plans",TO,k,{"day":dy,"slots":sl}); eq(s,201); er=m.vp(dy,sl,b["plan"]["upgrades"])
  if er: raise AssertionError(er)
  m.ap(dy,b["plan"])
 assert len([u for u in b["plan"]["upgrades"] if u["ecosystem"]=="heron"])==2

def t_dashboard(c):
 s,h=c.req("GET","/dashboard"); eq(s,200)
 req_ids=("dashboard-token","dashboard-open","dashboard-refresh","dashboard-error","summary-day","summary-open-exposures","summary-overdue","summary-exploited-open","summary-risk","exposures-ecosystem","exposures")
 if not isinstance(h,str) or re.search(r"https?://",h) or any(tid not in h for tid in req_ids): raise AssertionError("bad dash")
 from playwright.sync_api import expect, sync_playwright
 m=Model(); do_reset(c,m); eq(rel(c,LZ,"1.0",0,"dr",e="heron")[0],201); eq(adv(c,"Ad",LZ,RG("1.0","2.0"),90,1,0,"da",e="heron")[0],201); eq(scn(c,"d1",[PV(LZ,"1.0","heron")],1,"ds")[0],200)
 with sync_playwright() as pw:
  br=pw.chromium.launch(args=["--no-sandbox","--no-zygote","--single-process","--disable-dev-shm-usage","--disable-gpu"]); pg=br.new_page()
  pg.goto(f"{c.b}/dashboard"); t=pg.get_by_test_id
  assert not t("summary-day").is_visible()
  t("dashboard-token").fill("bad"); t("dashboard-open").click(); t("dashboard-error").wait_for()
  assert not t("summary-day").is_visible()
  t("dashboard-token").fill(TO); t("dashboard-open").click(); t("summary-day").wait_for()
  eq(t("summary-open-exposures").inner_text().strip(),"1"); eq(t("exposure-d1/Ad-package").inner_text().strip(),"heron libz")
  rows=t("exposures").locator(":scope > tr")
  def filter_to(ecosystem,count):
   t("exposures-ecosystem").select_option(ecosystem)
   expect(rows).to_have_count(count)
   expect(t("summary-open-exposures")).to_be_visible()
  filter_to("wren",0); filter_to("heron",1); br.close()

def t_differential(c,seed=20261218,steps=20):
 rng,m=random.Random(seed),Model(); do_reset(c,m,RST([{"team_id":"t0","token":"tk0"}],[{"deployment_id":f"d{i}","team_id":"t0","criticality":rng.randint(1,5),"windows":[0,1,2,3,4,5,6]} for i in range(4)]))
 pl={"plain":["0.1.0","1.0.0","2.0.0"],"wren":["1.0.0-a","1.0.0-1","1.0.0"],"heron":["1.0a1","1.0","2.0"],"crane":["1.0~rc1","1.0","1.0+a"]}
 day=ai=kc=0
 for st in range(steps):
  if rng.random()<0.4: day+=rng.randint(1,3)
  op=rng.choices(["rel","adv","scan","yank","frz","plan"],[24,18,28,7,7,16])[0]; kc+=1; ik=f"s2-{kc}"
  if op=="rel":
   e=rng.choice(ECOS); v=rng.choice(pl[e]); s,b=rel(c,e,v,day,ik,e=e)
   if (e,e,ckey(e,v)) in m.rels: err(s,b,409,AR)
   else: eq(s,201); m.ar(e,e,v,day)
  elif op=="adv":
   ai+=1; e=rng.choice(ECOS); v1,v2=sorted(rng.sample(pl[e],2),key=ft.cmp_to_key(lambda a,b:cmpv(e,a,b)))
   sev=rng.choice([30,75,95]); eq(adv(c,f"A{ai}",e,RG(v1,v2),sev,100,day,ik,e=e)[0],201); m.aa(f"A{ai}",e,e,RG(v1,v2),sev,day)
  elif op=="scan" and m.rels:
   did=rng.choice(list(m.deps)); be={}
   for (e,p,_),rv in m.rels.items(): be.setdefault((e,p),[]).append(rv)
   sp=[PV(p,rng.choice(be[(e,p)]),e) for (e,p) in rng.sample(list(be),rng.randint(0,len(be)))]
   eq(scn(c,did,sp,day,ik),(200,{"deployment":(m.sc(did,sp,day) or m.gd(did))}))
  elif op=="yank" and m.rels:
   (e,p,ck),rv=rng.choice(list(m.rels.items())); s,b=P(c,"/yanks",TF,ik,{"ecosystem":e,"package":p,"version":rv,"day":day})
   if (e,p,ck) in m.yk: err(s,b,409,AY)
   else: eq(s,200); m.yk_(e,p,rv,day)
  elif op=="frz": did=rng.choice(list(m.deps)); eq(P(c,"/freezes",TO,ik,{"deployment_id":did,"from":day,"until":day+2,"day":day})[0],201); m.fz_(did,day,day+2,day)
  elif op=="plan":
   sl=rng.randint(0,3); s,b=P(c,"/plans",TO,ik,{"day":day,"slots":sl})
   if day in m.plans: err(s,b,409,AP)
   else:
    eq(s,201); er=m.vp(day,sl,b["plan"]["upgrades"])
    if er: raise AssertionError(f"st{st}:{er}")
    m.ap(day,b["plan"])
 eq(G(c,"/summary",TO),(200,m.sm()),"final")

def t_concurrency(c):
 do_reset(c,Model())
 with cf.ThreadPoolExecutor(max_workers=25) as p:
  if any(s!=201 for s in p.map(lambda i:rel(c,f"p{i%5}",f"1.{i}.0",1,f"c{i}",e="wren")[0],range(50))): raise AssertionError("conc")

def main():
 c=Client(os.environ.get("BASE_URL","http://localhost:8080")); dl=time.monotonic()+60.0
 while time.monotonic()<dl:
  try:
   if c.req("GET","/health")[0]==200: break
  except Exception: pass
  time.sleep(0.25)
 else: raise RuntimeError("unhealthy")
 for fn in (t_s1_inherited,t_ecosystems_versions,t_yanks_freezes_slots,t_dashboard,t_differential,t_concurrency): fn(c); print("PASS",fn.__name__)
 print("ALL STAGE 2 PASS")

if __name__=="__main__": main()
