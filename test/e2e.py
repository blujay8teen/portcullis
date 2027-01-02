#!/usr/bin/env python3
"""Runs the real container the way Unraid does and attacks it from two countries.

Usage: test/e2e.py IMAGE GEO_DIR
GEO_DIR holds country.mmdb and asn.mmdb. Needs Docker and nothing else.
"""
import json, os, re, shutil, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request
from http.cookiejar import CookieJar

IMAGE, GEO = sys.argv[1], sys.argv[2]
HARDENED = "--read-only --cap-drop=ALL --cap-add=CHOWN --cap-add=DAC_OVERRIDE --cap-add=SETUID --cap-add=SETGID --security-opt=no-new-privileges:true".split()
# Address ranges that really belong to these countries.
NETS = {"au": ("1.128.0", "AU"), "us": ("12.0.0", "US")}
failures = 0


def sh(*args, check=True):
    p = subprocess.run(args, capture_output=True, text=True)
    if check and p.returncode:
        raise SystemExit(f"{' '.join(args)}\n{p.stdout}{p.stderr}")
    return p.stdout.strip()


def ok(name, cond, extra=""):
    global failures
    failures += not cond
    print(("ok    " if cond else "FAIL  ") + name + ("" if cond else f"  {extra}"), flush=True)


def cleanup():
    ids = sh("docker", "ps", "-aq", "--filter", "label=portcullis-e2e").split()
    if ids:
        sh("docker", "rm", "-f", *ids)
    for n in ["pce2e-au", "pce2e-us", "pce2e-apps"]:
        sh("docker", "network", "rm", n, check=False)


def run(name, *args, net="pce2e-apps"):
    return sh("docker", "run", "-d", "--label", "portcullis-e2e", "--name", f"pce2e-{name}", "--network", net, *args)


class Admin:
    def __init__(self, base):
        self.base = base
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        self.open = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(CookieJar())).open

    def __call__(self, method, path, body=None):
        r = urllib.request.Request(self.base + path, method=method, data=json.dumps(body).encode() if body is not None else None, headers={"Content-Type": "application/json"})
        try:
            return json.load(self.open(r, timeout=30))
        except urllib.error.HTTPError as e:
            raise SystemExit(f"{method} {path}: {e.code} {e.read().decode()}")


APP = """
import http.server, socketserver, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        b = ('app saw ' + str(s.headers.get('X-Forwarded-For'))).encode()
        s.send_response(200); s.send_header('Content-Length', str(len(b))); s.end_headers(); s.wfile.write(b)
    def do_POST(s):
        s.rfile.read(int(s.headers.get('Content-Length') or 0)); s.send_response(401); s.send_header('Content-Length', '0'); s.end_headers()
    def log_message(s, *a): pass
class Echo(socketserver.BaseRequestHandler):
    def handle(s): s.request.sendall(b'game server')
class UEcho(socketserver.BaseRequestHandler):
    def handle(s): s.request[1].sendto(b'game server', s.client_address)
socketserver.ThreadingTCPServer.allow_reuse_address = True
threading.Thread(target=socketserver.ThreadingTCPServer(('', 7777), Echo).serve_forever).start()
threading.Thread(target=socketserver.ThreadingUDPServer(('', 7777), UEcho).serve_forever).start()
http.server.ThreadingHTTPServer(('', 9000), H).serve_forever()
"""


def main():
    data = tempfile.mkdtemp()
    os.mkdir(f"{data}/geo")
    for f in ("country.mmdb", "asn.mmdb"):
        shutil.copy(f"{GEO}/{f}", f"{data}/geo/{f}")
    open(f"{data}/geo/source", "w").write("dbip")
    pebble = tempfile.mkdtemp()
    os.chmod(pebble, 0o755)
    json.dump({"pebble": {"listenAddress": "0.0.0.0:14000", "managementListenAddress": "0.0.0.0:15000", "certificate": "test/certs/localhost/cert.pem",
                          "privateKey": "test/certs/localhost/key.pem", "httpPort": 8080, "tlsPort": 8443}}, open(f"{pebble}/config.json", "w"))
    sh("docker", "network", "create", "pce2e-apps")
    for n, (p, _) in NETS.items():
        sh("docker", "network", "create", "--subnet", f"{p}.0/24", f"pce2e-{n}")

    run("app", "--network-alias", "app", "python:3-alpine", "python", "-u", "-c", APP)
    run("dns", "--network-alias", "dns", "ghcr.io/letsencrypt/pebble-challtestsrv", "-defaultIPv6", "", "-defaultIPv4", "127.0.0.1")
    run("ca", "--network-alias", "localhost.ca", "-v", f"{pebble}/config.json:/config.json:ro", "-e", "PEBBLE_VA_NOSLEEP=1", "ghcr.io/letsencrypt/pebble", "-config", "/config.json", "-dnsserver", "dns:8053")
    time.sleep(1)
    sh("docker", "cp", "pce2e-ca:/test/certs/pebble.minica.pem", f"{data}/pebble-ca.pem")
    ca_ip = json.loads(sh("docker", "inspect", "pce2e-ca"))[0]["NetworkSettings"]["Networks"]["pce2e-apps"]["IPAddress"]

    # This script reaches the admin page through Docker's own address, which is
    # refused unless it is allowed by name.
    gateways = ",".join(json.loads(sh("docker", "network", "inspect", f"pce2e-{n}"))[0]["IPAM"]["Config"][0].get("Gateway") or f"{NETS[n][0]}.1" for n in ["apps", *NETS])
    run("main", *HARDENED, "-p", "127.0.0.1:18181:8181", "-v", f"{data}:/data", "--add-host", f"pebble:{ca_ip}",
        "-e", f"ADMIN_ALLOW={gateways}", "-e", "ACME_CA=https://pebble:14000/dir", "-e", "ACME_CA_ROOT=/data/pebble-ca.pem", IMAGE)
    for n in NETS:
        sh("docker", "network", "connect", f"pce2e-{n}", "pce2e-main")
    info = json.loads(sh("docker", "inspect", "pce2e-main"))[0]
    ip = {n: v["IPAddress"] for n, v in info["NetworkSettings"]["Networks"].items()}
    # The certificate authority must find the proxy, whatever name it looks up.
    sh("docker", "exec", "pce2e-app", "python", "-c", f"import urllib.request as u; u.urlopen(u.Request('http://dns:8055/set-default-ipv4', data=b'{{\"ip\":\"{ip['pce2e-apps']}\"}}'))")

    for _ in range(50):
        m = re.search(r"Setup code: (\S+)", sh("docker", "logs", "pce2e-main", check=False))
        if m:
            break
        time.sleep(0.2)
    else:
        raise SystemExit(sh("docker", "logs", "pce2e-main"))
    api = Admin("https://127.0.0.1:18181/api")
    api("POST", "/setup", {"token": m[1], "username": "admin", "password": "purple tractor moon"})
    ok("runs as user 99:100", os.stat(f"{data}/portcullis.db").st_uid == 99 and "Uid:\t99\t99\t99\t99" in open(f"/proc/{info['State']['Pid']}/status").read())
    caps = re.search(r"CapEff:\s+(\w+)", open(f"/proc/{info['State']['Pid']}/status").read())[1]
    ok("keeps no privileges after starting", int(caps, 16) == 0, caps)

    def client(net, *curl):
        """Runs curl from a country. Returns (status, body, own address)."""
        name = f"pce2e-c-{net}"
        if name not in started:
            sh("docker", "run", "-d", "--label", "portcullis-e2e", "--name", name, "--network", f"pce2e-{net}", "--entrypoint", "sleep", "curlimages/curl", "3600")
            started.add(name)
        to = ip[f"pce2e-{net}"]
        out = subprocess.run(["docker", "exec", name, "curl", "-sk", "-m", "5", "--connect-to", f"::{to}:", "-w", "\n%{http_code}", *curl], capture_output=True, text=True).stdout
        body, _, code = out.rpartition("\n")
        return int(code or 0), body

    started = set()
    sec = {"geo_mode": "inherit", "waf": "block", "rate_mode": "inherit", "security_headers": True, "block_exploits": True, "login_guard": True, "login_paths": ["/login"]}
    api("POST", "/hosts", {"enabled": True, "domains": ["app.example.com"], "upstream": {"scheme": "http", "host": "app", "port": 9000},
                           "tls": {"mode": "auto", "challenge": "http", "force_https": True, "hsts": True}, "security": sec, "monitor": True})
    # The strictest geofilter is on before the certificate is requested, to
    # prove that it doesn't get in the way.
    api("PUT", "/settings", {"geo": {"mode": "allow", "countries": ["AU"], "block_unknown": True, "blocked_asns": []}, "ban": {"enabled": True, "window_minutes": 10, "ban_minutes": 60, "escalate": True, "login_failures": 3, "probes": 5, "waf_hits": 5, "rate_hits": 200}})
    for _ in range(60):
        certs = api("GET", "/live")["certs"]
        if certs and certs[0]["state"] == "valid":
            break
        time.sleep(0.5)
    ok("certificate issued with the geofilter on", certs and certs[0]["state"] == "valid", certs)

    u = "https://app.example.com:8443"
    code, body = client("au", u + "/")
    ok("Australia gets in and the app sees the real address", code == 200 and body.startswith("app saw 1.128.0."), (code, body))
    ok("the United States is refused", client("us", u + "/")[0] == 0)
    ok("the United States is refused over http too", client("us", "http://app.example.com:8080/")[0] == 0)
    ok("a forwarded-for header changes nothing", client("us", "-H", "X-Forwarded-For: 1.128.0.9", u + "/")[0] == 0)
    ok("http moves to https", client("au", "http://app.example.com:8080/")[0] == 308)
    ok("an unknown site gets no answer", client("au", "https://other.example.com:8443/")[0] == 0)
    ok("an attack is refused", client("au", u + "/?q=<script>alert(1)</script>")[0] == 403)
    ok("the admin page refuses the internet", client("au", "https://app.example.com:8181/")[0] == 403)
    ok("other sites can't use the certificate check to get in", client("us", "http://app.example.com:8080/.well-known/acme-challenge/made-up")[0] == 0)

    s = {"enabled": True, "name": "Game", "protocol": "both", "listen_port": 7000, "target_host": "app", "target_port": 7777, "geo_mode": "inherit", "max_conns": 50, "max_conns_per_ip": 5, "idle_seconds": 30, "monitor": True}
    api("POST", "/streams", s)
    nc = lambda net, *a: subprocess.run(["docker", "exec", f"pce2e-c-{net}", "sh", "-c", f"echo hi | nc -w 2 {' '.join(a)} {ip['pce2e-' + net]} 7000"], capture_output=True, text=True).stdout
    ok("game port open to Australia (TCP)", nc("au") == "game server", nc("au"))
    ok("game port open to Australia (UDP)", nc("au", "-u") == "game server")
    ok("game port closed to the United States (TCP)", nc("us") == "")
    ok("game port closed to the United States (UDP)", nc("us", "-u") == "")
    low = dict(s, name="Low", listen_port=443, protocol="tcp")
    api("POST", "/streams", low)
    ok("ports below 1024 work without root", all(x["listening"] for x in api("GET", "/live")["streams"].values()))

    codes = [client("au", "-X", "POST", "-d", "a=b", u + "/login")[0] for _ in range(4)]
    ok("three wrong passwords, then banned", codes == [401, 401, 401, 0], codes)
    ok("banned from the game port as well", nc("au") == "")
    ban = api("GET", "/bans")[0]
    api("DELETE", f"/bans/{ban['id']}")
    ok("lifting the ban lets them back in", client("au", u + "/")[0] == 200)

    # Traffic that Docker hides behind its own address must not count as local.
    gw = json.loads(sh("docker", "network", "inspect", "pce2e-apps"))[0]["IPAM"]["Config"][0]["Gateway"]
    r = api("GET", f"/lookup?ip={gw}")
    ok("Docker's own address is treated as a stranger", r["kind"] == "gateway" and r["results"][0]["reason"] == "hidden_address", r)

    t = time.time()
    sh("docker", "restart", "pce2e-main")
    ok("stops cleanly", time.time() - t < 9, time.time() - t)
    time.sleep(1.5)
    ok("everything is back after a restart", client("au", u + "/")[0] == 200 and client("us", u + "/")[0] == 0)
    time.sleep(1.5)
    log = api("GET", "/log?action=blocked")
    ok("the log names the country and network", any(e["country"] == "US" and e["reason"] == "country" and e["network"] for e in log))
    ok("refused game connections are logged", {e["kind"] for e in log if e["target"].startswith("stream") and e["reason"] == "country"} == {"tcp", "udp"})
    ok("the health check passes", sh("docker", "exec", "pce2e-main", "/portcullis", "healthcheck", check=False) == "")
    noise = [l for l in sh("docker", "logs", "pce2e-main").splitlines() if "level=ERROR" in l or "panic" in l]
    ok("no errors in the container log", not noise, noise[:3])
    mem = sh("docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", "pce2e-main")
    print("memory in use:", mem)


cleanup()
try:
    main()
finally:
    if not os.environ.get("KEEP"):
        cleanup()
print("FAILED" if failures else "All checks passed")
sys.exit(bool(failures))
