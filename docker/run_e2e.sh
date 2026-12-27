#!/usr/bin/env bash
set -euo pipefail

echo "=== [1/4] Running Julia Multi-Service Unit Tests, Behavior Regressions & Latency Benchmark ==="
MLBAN_BENCH=1 julia --project=/tmp/mlban-test-env /app/test/runtests.jl

echo "=== [2/4] Starting Nginx & fail2ban (mlban-http, mlban-ssh, mlban-smtp, mlban-ftp, mlban-vpn) ==="
rm -f /var/log/nginx/access.log /var/log/auth.log /var/log/mail.log /var/log/vsftpd.log /var/log/openvpn.log /tmp/mlban.sock /tmp/mlban_e2e.sqlite /tmp/mlban_e2e_feed.txt /tmp/mlban_webhooks.jsonl
touch /var/log/nginx/access.log /var/log/auth.log /var/log/mail.log /var/log/vsftpd.log /var/log/openvpn.log
printf "# E2E Threat Intel Feed\n203.0.113.250/32 ; known-e2e-bot\n" > /tmp/mlban_e2e_feed.txt

python3 - <<'PY' &
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(ln).decode("utf-8", errors="replace")
        if self.path == "/v1/watchers/login":
            req = json.loads(body)
            if req.get("machine_id") == "e2e-watcher" and req.get("password") == "e2e-password":
                resp = json.dumps({"code": 200, "token": "e2e-jwt-token", "expire": "2099-01-01T00:00:00Z"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
            else:
                self.send_response(401)
                self.end_headers()
            return
        with open("/tmp/mlban_webhooks.jsonl", "a", encoding="utf-8") as fh:
            fh.write(body + "\n")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *args):
        pass
http.server.HTTPServer(("127.0.0.1", 19109), H).serve_forever()
PY
WEBHOOK_PID=$!

nginx
fail2ban-server -b -s /var/run/fail2ban/fail2ban.sock -p /var/run/fail2ban/fail2ban.pid -x

for _ in $(seq 1 30); do
    if fail2ban-client ping >/dev/null 2>&1; then
        break
    fi
    sleep 0.2
done
fail2ban-client status mlban-http
fail2ban-client status mlban-ssh
fail2ban-client status mlban-smtp
fail2ban-client status mlban-ftp
fail2ban-client status mlban-vpn

echo "=== [3/4] Starting MLBan Multi-Service Daemon & Verifying Zero-JIT CLI ==="
/app/bin/mlband --config /app/docker/mlban.docker.toml >/tmp/mlband.log 2>&1 &
DAEMON_PID=$!
trap 'kill ${DAEMON_PID} ${WEBHOOK_PID} 2>/dev/null || true; fail2ban-client stop 2>/dev/null || true; nginx -s stop 2>/dev/null || true' EXIT

for _ in $(seq 1 120); do
    if [[ -S /tmp/mlban.sock ]]; then
        break
    fi
    sleep 0.25
done
[[ -S /tmp/mlban.sock ]] || { echo "Daemon socket failed to appear"; cat /tmp/mlband.log; exit 1; }

/app/bin/mlban ping
/app/bin/mlban status

echo "=== [4/4] Live Multi-Service (HTTP + SSH + SMTP) Traffic, Dedup & Bantime Expiration ==="
python3 - <<'PY'
import datetime, json, re, subprocess, time, urllib.request

def wait_until(fn, timeout=10.0, interval=0.15, msg="condition timed out"):
    deadline = time.monotonic() + timeout
    while True:
        val = fn()
        if val:
            return val
        if time.monotonic() >= deadline:
            raise AssertionError(f"Timeout ({timeout}s): {msg}\nDaemon log:\n" + open("/tmp/mlband.log").read())
        time.sleep(interval)

def hit_http(ip, path, ua="Mozilla/5.0 (Linux) Chrome/120"):
    req = urllib.request.Request(
        f"http://127.0.0.1:8080{path}",
        headers={"X-Forwarded-For": ip, "User-Agent": ua},
    )
    try:
        with urllib.request.urlopen(req, timeout=2) as r:
            r.read()
    except urllib.error.HTTPError:
        pass

def append_lines(path, lines):
    with open(path, "a", encoding="utf-8") as fh:
        for ln in lines:
            fh.write(ln + "\n")
        fh.flush()

def iso_now(offset_sec=0):
    dt = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=offset_sec)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

def mlban(*args):
    out = subprocess.check_output(["/app/bin/mlban", *args], text=True)
    return json.loads(out)

def f2b_banned_ips(jail):
    out = subprocess.check_output(["fail2ban-client", "status", jail], text=True)
    m = re.search(r"Banned IP list:\s*(.*)", out)
    if not m:
        return []
    return [tok for tok in m.group(1).strip().split() if tok]

# 1. Warmup all 3 services simultaneously with benign traffic (H3: zero false positives!)
paths = ["/", "/api/items"]
for round_idx in range(14):
    for ip_i in range(1, 21):
        hit_http(f"198.51.100.{ip_i}", paths[round_idx % 2])
    time.sleep(0.03)

ssh_warm = []
smtp_warm = []
ftp_warm = []
vpn_warm = []
for ip_i in range(1, 13):
    for k in range(6):
        ts = iso_now(-30 + k * 2)
        ssh_warm.append(f"{ts} srv sshd[100]: Accepted publickey for dev{ip_i} from 198.51.101.{ip_i} port {50000+k} ssh2")
        smtp_warm.append(f"{ts} mx dovecot[200]: imap-login: Login: user=<u{ip_i}@example.com>, method=PLAIN, rip=198.51.102.{ip_i}, lip=10.0.0.1")
        ftp_warm.append(f'{ts} ftp vsftpd[250]: [user{ip_i}] OK LOGIN: Client "::ffff:198.51.103.{ip_i}"')
        vpn_warm.append(f"{ts} vpn kernel: wireguard: wg0: Receiving handshake initiation from peer {ip_i} (198.51.104.{ip_i}:51820)")
append_lines("/var/log/auth.log", ssh_warm)
append_lines("/var/log/mail.log", smtp_warm)
append_lines("/var/log/vsftpd.log", ftp_warm)
append_lines("/var/log/openvpn.log", vpn_warm)

wait_until(
    lambda: all(mlban("status")["services"][s]["engine_mode"] != "warming_up" for s in ("http", "ssh", "smtp", "ftp", "vpn")),
    timeout=10.0,
    msg="Not all 5 services finished warmup",
)

st = mlban("status")
print("After multi-service warmup:", json.dumps(st, indent=2))
assert st["total_bans"] == 0 and st["active_bans"] == 0, f"Benign warmup caused false positives: {st}"
for jail in ("mlban-http", "mlban-ssh", "mlban-smtp", "mlban-ftp", "mlban-vpn"):
    assert f2b_banned_ips(jail) == [], f"Unexpected ban in {jail} after warmup"

# 2. Launch 5 protocol-specific attacks from 5 distinct IPs:
#    - HTTP L7 404 cache-busting flood: 203.0.113.66 -> mlban-http
#    - SSH password spraying:           203.0.113.67 -> mlban-ssh
#    - SMTP SASL + 550 harvesting:      203.0.113.68 -> mlban-smtp
#    - FTP password spraying:           203.0.113.69 -> mlban-ftp
#    - VPN WireGuard MAC1 flood:        203.0.113.70 -> mlban-vpn
http_atk = "203.0.113.66"
ssh_atk  = "203.0.113.67"
smtp_atk = "203.0.113.68"
ftp_atk  = "203.0.113.69"
vpn_atk  = "203.0.113.70"

for i in range(60):
    hit_http(http_atk, f"/missing?rnd={i}&payload={'a'*40}", ua="")

ts_now = iso_now()
append_lines("/var/log/auth.log", [
    f"{ts_now} srv sshd[300]: Failed password for invalid user {u} from {ssh_atk} port {41000+i} ssh2"
    for i, u in enumerate(["root", "admin", "git", "postgres", "deploy", "ubuntu", "oracle", "backup"])
])
append_lines("/var/log/mail.log", [
    f"{ts_now} mx postfix/smtpd[400]: warning: bot[{smtp_atk}]: SASL LOGIN authentication failed: UGFzcw==, sasl_username={a}@example.com"
    if i % 2 == 0 else
    f"{ts_now} mx postfix/smtpd[400]: NOQUEUE: reject: RCPT from bot[{smtp_atk}]: 550 5.1.1 <{a}@example.com>: User unknown; to=<{a}@example.com>"
    for i, a in enumerate(["info", "admin", "ceo", "sales", "hr", "billing", "support", "it"])
])
append_lines("/var/log/vsftpd.log", [
    f'{ts_now} ftp vsftpd[500]: [{u}] FAIL LOGIN: Client "::ffff:{ftp_atk}"'
    for u in ["root", "admin", "ftp", "anonymous", "backup", "deploy", "www", "test"]
])
append_lines("/var/log/openvpn.log", [
    f"{ts_now} vpn kernel: wireguard: wg0: Packet has invalid MAC1 from {vpn_atk}:{42000+i}"
    for i in range(10)
])

wait_until(lambda: http_atk in f2b_banned_ips("mlban-http"), timeout=8.0, msg="HTTP attacker not in mlban-http")
wait_until(lambda: ssh_atk  in f2b_banned_ips("mlban-ssh"),  timeout=8.0, msg="SSH attacker not in mlban-ssh")
wait_until(lambda: smtp_atk in f2b_banned_ips("mlban-smtp"), timeout=8.0, msg="SMTP attacker not in mlban-smtp")
wait_until(lambda: ftp_atk  in f2b_banned_ips("mlban-ftp"),  timeout=8.0, msg="FTP attacker not in mlban-ftp")
wait_until(lambda: vpn_atk  in f2b_banned_ips("mlban-vpn"),  timeout=8.0, msg="VPN attacker not in mlban-vpn")

# Verify strict jail isolation: each attacker is ONLY in its own service's jail!
assert f2b_banned_ips("mlban-http") == [http_atk]
assert f2b_banned_ips("mlban-ssh")  == [ssh_atk]
assert f2b_banned_ips("mlban-smtp") == [smtp_atk]
assert f2b_banned_ips("mlban-ftp")  == [ftp_atk]
assert f2b_banned_ips("mlban-vpn")  == [vpn_atk]
print("Confirmed all 5 protocol attackers isolated in mlban-http, mlban-ssh, mlban-smtp, mlban-ftp, and mlban-vpn!")

# 2b. Verify `mlban explain <IP>` (human-readable & JSON) + Threat Intel instant ban + Webhook delivery
exp_json = mlban("explain", ftp_atk, "--service", "ftp", "--json")
assert exp_json["ok"] and exp_json["ip"] == ftp_atk
assert exp_json["services"]["ftp"]["actuator"]["currently_banned"] is True
assert len(exp_json["services"]["ftp"]["history"]["decisions"]) >= 1
exp_txt = subprocess.check_output(["/app/bin/mlban", "explain", ftp_atk, "--service", "ftp"], text=True)
assert "MLBan Forensic Explain:" in exp_txt and "Service: FTP" in exp_txt

ti_ip = "203.0.113.250"
append_lines("/var/log/vsftpd.log", [f'{iso_now()} ftp vsftpd[501]: [root] FAIL LOGIN: Client "{ti_ip}"'])
wait_until(lambda: ti_ip in f2b_banned_ips("mlban-ftp"), timeout=15.0, msg="Threat Intel IP not banned on first bad FTP event")

cs_res = mlban("crowdsec-status")
assert cs_res["ok"] is True and cs_res["services"]["http"]["lapi"]["ok"] is True, f"crowdsec-status failed: {cs_res}"

alert_res = mlban("alert-test")
assert alert_res["ok"] is True
wait_until(
    lambda: open("/tmp/mlban_webhooks.jsonl").read().count("\n") >= 3 if __import__("os").path.exists("/tmp/mlban_webhooks.jsonl") else False,
    timeout=6.0,
    msg="Expected webhook alerts not received",
)
print("Confirmed `mlban explain`, Threat Intel instant ban, and live Webhook alerts OK!")

# 3. H2 exact dedup on SSH unban via CLI (`mlban unban 203.0.113.67 --service ssh`)
ub_ssh = mlban("unban", ssh_atk, "--service", "ssh")
print("CLI SSH unban:", ub_ssh)
assert ub_ssh["ok"] and ub_ssh["feedback_recorded"] == 1
wait_until(lambda: ssh_atk not in f2b_banned_ips("mlban-ssh"), timeout=5.0, msg="SSH attacker still in mlban-ssh")
time.sleep(0.4)
st_after_ub = mlban("status")
assert st_after_ub["services"]["ssh"]["feedback_fp"] == 1
assert st_after_ub["services"]["http"]["feedback_fp"] == 0
assert st_after_ub["services"]["smtp"]["feedback_fp"] == 0

# 4. Manual direct `fail2ban-client set mlban-smtp unbanip` before bantime=5s expires -> SMTP feedback_fp == 1
hook_ip = "203.0.113.77"
mlban("ban", hook_ip, "--service", "smtp")
wait_until(lambda: hook_ip in f2b_banned_ips("mlban-smtp"), timeout=5.0, msg=f"{hook_ip} not in mlban-smtp")
subprocess.check_call(["fail2ban-client", "set", "mlban-smtp", "unbanip", hook_ip])
wait_until(lambda: mlban("status")["services"]["smtp"]["feedback_fp"] == 1, timeout=5.0, msg="mlban-hook[service=smtp] did not record FP")

# 5. H1 natural fail2ban bantime=5s expiration across mlban-http & mlban-smtp must NOT create false positives!
expire_ip = "203.0.113.88"
mlban("ban", expire_ip, "--service", "http")
wait_until(lambda: expire_ip in f2b_banned_ips("mlban-http"), timeout=5.0, msg=f"{expire_ip} not in mlban-http")
print("Waiting for natural fail2ban bantime=5s expiration...")
wait_until(lambda: expire_ip not in f2b_banned_ips("mlban-http") and http_atk not in f2b_banned_ips("mlban-http"), timeout=12.0, msg="mlban-http bans did not expire")
wait_until(lambda: smtp_atk not in f2b_banned_ips("mlban-smtp"), timeout=12.0, msg="mlban-smtp ban did not expire")
time.sleep(0.5)

st_final = mlban("status")
print("Final multi-service status after natural expirations:", json.dumps(st_final, indent=2))
assert st_final["services"]["http"]["feedback_fp"] == 0, f"H1 HTTP expiry poisoned FP: {st_final}"
assert st_final["services"]["ssh"]["feedback_fp"] == 1,  f"H1 SSH FP mismatch: {st_final}"
assert st_final["services"]["smtp"]["feedback_fp"] == 1, f"H1 SMTP expiry poisoned FP: {st_final}"

# 6. Adversarial evasion check: diluted HTTP 404 scan padded with 3x benign 200 GET / + real Chrome UA
diluted_ip = "203.0.113.199"
for i in range(30):
    hit_http(diluted_ip, f"/missing_probe_{i}", ua="Mozilla/5.0 (Linux) Chrome/120")
    for _ in range(3):
        hit_http(diluted_ip, "/", ua="Mozilla/5.0 (Linux) Chrome/120")
wait_until(lambda: diluted_ip in f2b_banned_ips("mlban-http"), timeout=10.0, msg="Diluted HTTP attacker not banned in mlban-http")
st_ev = mlban("status")
assert sum(st_ev["services"]["http"]["bans_by_member"].values()) >= 2
print("Confirmed diluted HTTP adversarial attacker banned; bans_by_member:", st_ev["services"]["http"]["bans_by_member"])

# 7. Prometheus.jl HTTP exporter (/healthz & /metrics), CLI `mlban metrics --raw`, and textfile .prom
with urllib.request.urlopen("http://127.0.0.1:9108/healthz", timeout=3) as r:
    assert r.status == 200 and json.loads(r.read().decode())["ok"] is True
with urllib.request.urlopen("http://127.0.0.1:9108/metrics", timeout=3) as r:
    assert r.status == 200
    prom_txt = r.read().decode("utf-8")
for required in (
    "mlban_up 1",
    'mlban_lines_processed_total{service="http"}',
    'mlban_lines_processed_total{service="ssh"}',
    'mlban_lines_processed_total{service="smtp"}',
    "mlban_evaluation_duration_seconds_bucket",
    "mlban_sys_free_memory_bytes",
    "process_resident_memory_bytes",
    "julia_gc_",
):
    assert required in prom_txt, f"Missing Prometheus metric '{required}' in /metrics"

raw_cli = subprocess.check_output(["/app/bin/mlban", "metrics", "--raw"], text=True)
assert "mlban_up 1" in raw_cli
print("Confirmed Prometheus /metrics, /healthz, and `mlban metrics --raw` OK!")

# 8. Embedded Web UI v1.0.0 Dashboard, OpenAPI 3.1, Analytics, Audit Chain & Read-Only 403 guard
with urllib.request.urlopen("http://127.0.0.1:9180/", timeout=10) as r:
    html = r.read().decode("utf-8")
    assert r.status == 200 and "MLBan v1.0.0" in html
    for cid in ("ts-chart", "member-donut", "geo-chart", "score-hist"):
        assert cid in html, f"Missing dashboard chart {cid}"
with urllib.request.urlopen("http://127.0.0.1:9180/api/v1/openapi.json", timeout=15) as r:
    oa = json.loads(r.read().decode("utf-8"))
    assert r.status == 200 and oa["openapi"] == "3.1.0"
with urllib.request.urlopen("http://127.0.0.1:9180/api/v1/analytics?window=86400", timeout=15) as r:
    an = json.loads(r.read().decode("utf-8"))
    assert r.status == 200 and an["ok"] is True and len(an["score_histogram"]) == 6
with urllib.request.urlopen("http://127.0.0.1:9180/api/v1/overview", timeout=10) as r:
    ov = json.loads(r.read().decode("utf-8"))
    assert ov["ok"] is True and ov["webui_allow_actions"] is False and "vpn" in ov["services"]
with urllib.request.urlopen(f"http://127.0.0.1:9180/api/v1/explain?ip={vpn_atk}&service=vpn", timeout=10) as r:
    ex = json.loads(r.read().decode("utf-8"))
    assert ex["ok"] is True and ex["ip"] == vpn_atk
try:
    req_post = urllib.request.Request(
        "http://127.0.0.1:9180/api/v1/actions/ban",
        data=b'{"ip":"203.0.113.1","service":"vpn"}',
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    urllib.request.urlopen(req_post, timeout=10)
    raise AssertionError("Expected 403 on read-only Web UI action")
except urllib.error.HTTPError as e:
    assert e.code == 403

# 9. Verify Enterprise CLI commands (`audit-verify`, `tenants`, `plugins`)
av = mlban("audit-verify")
assert av["ok"] is True, f"audit-verify failed: {av}"
tn = mlban("tenants")
assert tn["ok"] is True and any(t["id"] == "default" for t in tn["tenants"])
pl = mlban("plugins")
assert pl["ok"] is True
print("Confirmed Web UI v1.0.0 (4 charts), OpenAPI 3.1, Analytics, Audit Chain, Tenants & Plugins OK!")

print("ALL MULTI-SERVICE (HTTP + SSH + SMTP + FTP + VPN) v1.0.0 DOCKER E2E CHECKS PASSED!")
PY
