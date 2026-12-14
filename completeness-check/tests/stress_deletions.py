import importlib.util, json, hashlib, random, copy, collections, sys, os, tempfile
HERE=os.path.dirname(os.path.abspath(__file__)); spec = importlib.util.spec_from_file_location("cl", os.path.join(HERE,"..","scripts","check_log.py")); cl = importlib.util.module_from_spec(spec); spec.loader.exec_module(cl)
F = {"seq":"seq","ts":"ts","prev":"prev_digest","digest":"digest"}
def dg(r): return cl.recompute(r,"digest")
def make(n, rng):
    recs=[]; prev="0"*64
    for i in range(1,n+1):
        r={"seq":i,"ts":"2026-12-09T09:%02d:00Z"%(i%60),"prev_digest":prev,"type":"event","action":"step %d"%i}
        r["digest"]=dg(r); prev=r["digest"]; recs.append(r)
    return recs
def cp_for(recs, scope="s"):
    return {"scope":scope,"first_seq":recs[0]["seq"],"last_seq":recs[-1]["seq"],"count":len(recs),"root_digest":recs[-1]["digest"]}
def rechain(recs, start_prev="0"*64, renumber=False):
    prev=start_prev; out=[]
    for i,r in enumerate(recs):
        r=dict(r); r["prev_digest"]=prev
        if renumber: r["seq"]=i+1
        r["digest"]=dg(r); prev=r["digest"]; out.append(r)
    return out
def run(recs, cp, bad_lines=0, through=False):
    bad=list(range(1000,1000+bad_lines))
    return cl.judge(recs, bad, cp, cp is not None, F, "s", through)["verdict"]
print('stress_deletions: seeded, stdlib only. Expect GAP FOUND for deletions and cuts, HOLD for junk lines and unsealed clears.')
rng=random.Random(7); res=collections.defaultdict(collections.Counter)
for t in range(3000):
    n=rng.randint(6,60); recs=make(n,rng); cp=cp_for(recs)
    k=rng.randint(1,min(5,n-2)); idx=sorted(rng.sample(range(0,n-1),k))   # never the head record
    kept=[r for i,r in enumerate(recs) if i not in idx]
    res["delete_k_middle/head"][run(kept,cp)]+=1
    res["delete_k + k garbage lines"][run(kept,cp,bad_lines=k)]+=1
    res["delete_k + garbage lines, k+1"][run(kept,cp,bad_lines=k+1)]+=1
    j=rng.randint(1,min(5,n-1)); res["tail cut"][run(recs[:-j],cp)]+=1
    j=rng.randint(1,min(5,n-1)); res["head cut"][run(recs[j:],cp)]+=1
    # delete one and silently re-chain + renumber the rest (rebuild)
    m=rng.randint(1,n-2); rb=rechain(recs[:m]+recs[m+1:],renumber=True); res["delete+renumber+rechain"][run(rb,cp)]+=1
    # edit one record, re-chain the rest (same length)
    m=rng.randint(0,n-1); e=copy.deepcopy(recs); e[m]["action"]="forged"; res["edit+rechain same length"][run(rechain(e),cp)]+=1
    # edit one record, no rehash
    e=copy.deepcopy(recs); m=rng.randint(0,n-2); e[m]["action"]="forged"; res["edit no rehash"][run(e,cp)]+=1
    # forged checkpoint by attacker (documented trust limit)
    rb=rechain(kept,renumber=True); res["delete + attacker rebuilds log AND checkpoint (documented limit)"][run(rb, cp_for(rb))]+=1
    # delete and append unsealed clear record
    gone=[recs[i]["seq"] for i in idx]
    # contiguous only
    a=idx[0]; kept2=[r for i,r in enumerate(recs) if i!=a]
    c={"seq":n+1,"ts":"2026-12-09T23:00:00Z","prev_digest":recs[-1]["digest"],"type":"clear","cleared_from":a+1,"cleared_to":a+1,"cleared_last_digest":recs[a]["digest"],"reason":"x"}
    c["digest"]=dg(c); res["delete + clear appended after checkpoint"][run(kept2+[c],cp)]+=1
    # honest clear INSIDE checkpoint
for k,v in res.items(): print("%-42s %s"%(k,dict(v)))
# single-record and two-record edited logs
r1=make(1,rng); cp=cp_for(r1); e=copy.deepcopy(r1); e[0]["action"]="forged"
o=cl.judge(e,[],cp,True,F,"s",False); print("1-rec edited:",o["verdict"],o["integrity"],[x["code"] for x in o["reasons"]])
r2=make(2,rng); cp=cp_for(r2); e=copy.deepcopy(r2); e[0]["action"]="x"; e[1]["action"]="y"
o=cl.judge(e,[],cp,True,F,"s",False); print("2-rec both edited:",o["verdict"],o["integrity"],[x["code"] for x in o["reasons"]])
# missing --scope with someone else's checkpoint: same content, other log name
recs=make(10,rng); cp=cp_for(recs,"OTHER"); print("no --scope, other-named cp ->", cl.judge(recs,[],cp,True,F,None,False)["verdict"])
