"""Ask the shipped rsia for a prepare, as an operator would: mcp (stdio), then serve (HTTP).
usage: ask_rsia.py RSIA_BINARY DATABASE NAMESPACE LABEL"""
import json, os, re, signal, sqlite3, subprocess, sys, threading, time, urllib.request, urllib.error
binary, db, ns, label = sys.argv[1:5]
env = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/root")}

def rows(sql, *a):
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try: return c.execute(sql, a).fetchall()
    finally: c.close()

def mcp():
    p = subprocess.Popen([binary, "mcp", "--data", db, "--namespace", ns], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    def send(m): p.stdin.write(json.dumps(m) + "\n"); p.stdin.flush()
    def recv(i):
        while True:
            line = p.stdout.readline()
            if not line: return {"closed": True}
            m = json.loads(line)
            if m.get("id") == i: return m
    send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18",
          "capabilities": {}, "clientInfo": {"name": "review", "version": "1"}}})
    recv(1)
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "evo_prepare",
          "arguments": {"request_key": f"mcp-{label}", "goal": "cleanup probe goal", "capabilities": []}}})
    print(f"[{label}] mcp evo_prepare ->", json.dumps(recv(2))[:1500])
    p.stdin.close()
    try: p.wait(20)
    except subprocess.TimeoutExpired: p.kill()
    print(f"[{label}] mcp exit {p.returncode} stderr:", p.stderr.read().strip()[-600:] or "(empty)")

def serve():
    e = dict(env, RSIA_HTTP_TOKEN="review-agent-token-0123456789", RSIA_HOST_TOKEN="review-host-token-0123456789")
    p = subprocess.Popen([binary, "serve", "--bind", "127.0.0.1:0", "--data", db, "--namespace", ns],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=e)
    log, addr = [], None
    for line in p.stderr:
        log.append(line.strip())
        m = re.search(r"listening on (\S+)", line)
        if m: addr = m.group(1); break
    t = threading.Thread(target=lambda: log.extend(l.strip() for l in p.stderr), daemon=True); t.start()
    if addr:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(f"http://{addr}/v1/tools/prepare", method="POST",
            data=json.dumps({"request_key": f"http-{label}", "goal": "cleanup probe goal", "capabilities": []}).encode(),
            headers={"content-type": "application/json", "authorization": "Bearer review-agent-token-0123456789"})
        try:
            with opener.open(req, timeout=60) as r: print(f"[{label}] POST /v1/tools/prepare -> {r.status}", r.read().decode()[:1500])
        except urllib.error.HTTPError as x: print(f"[{label}] POST /v1/tools/prepare -> {x.code}", x.read().decode()[:1500])
        try:
            with opener.open(urllib.request.Request(f"http://{addr}/v1/health", headers={"authorization": "Bearer review-host-token-0123456789"}), timeout=20) as r: print(f"[{label}] GET /v1/health -> {r.status}", r.read().decode()[:700])
        except urllib.error.HTTPError as x: print(f"[{label}] GET /v1/health -> {x.code}", x.read().decode()[:700])
    p.send_signal(signal.SIGTERM); p.wait(40); t.join(5)
    print(f"[{label}] serve exit {p.returncode} stderr:", " | ".join(log)[-900:])

mcp(); serve()
for (i, body) in rows("SELECT id, body FROM objects WHERE id LIKE '%run-snapshot%' OR id LIKE '%run-application%'"):
    b = json.loads(body)
    if b.get("host_surface_id", "").startswith("rsia-"):
        print(f"[{label}] stored run {b['host_surface_id']} profile_id={b['profile_id']} release_id={b.get('release_id')} environment_digest={b['environment_digest']}")
