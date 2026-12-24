"""Can the shipped `rsia serve` read back a run that a custom host prepared with the release?"""
import json, os, re, signal, sqlite3, subprocess, sys, urllib.request, urllib.error
binary, db, ns = sys.argv[1:4]
c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
runs = [json.loads(b) for (b,) in c.execute("SELECT body FROM objects WHERE id LIKE 'run-snapshot-v3-%'")]
c.close()
runs = [r for r in runs if r["profile_id"] == "default" and r.get("release_id")]
e = {"PATH": os.environ["PATH"], "HOME": "/root", "RSIA_HTTP_TOKEN": "review-agent-token-0123456789", "RSIA_HOST_TOKEN": "review-host-token-0123456789"}
p = subprocess.Popen([binary, "serve", "--bind", "127.0.0.1:0", "--data", db, "--namespace", ns], stderr=subprocess.PIPE, text=True, env=e)
for line in p.stderr:
    m = re.search(r"listening on (\S+)", line)
    if m: break
o = urllib.request.build_opener(urllib.request.ProxyHandler({}))
for r in runs[:2]:
    for who in ("host", "agent"):
        q = urllib.request.Request(f"http://{m.group(1)}/v1/host/snapshot", method="POST", data=json.dumps({"run_id": r["run_id"]}).encode(),
            headers={"content-type": "application/json", "authorization": f"Bearer review-{who}-token-0123456789"})
        try:
            with o.open(q, timeout=60) as a: t = a.read().decode(); print("snapshot", r["host_surface_id"], who, a.status, "release", json.loads(t).get("release_id"), "body present:", "NEWMARK9C2E" in t)
        except urllib.error.HTTPError as x: print("snapshot", r["host_surface_id"], who, x.code, x.read().decode()[:200])
p.send_signal(signal.SIGTERM); p.wait(40)
