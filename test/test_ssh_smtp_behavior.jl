using Test
using Dates
using Sockets
using JSON3
using MLBan.Types
using MLBan.Config
using MLBan.Features
using MLBan.HybridEngine
using MLBan.Daemon

@testset "SSH & SMTP Attack Detection, Office-NAT Protection, JournalTailer & Multi-Service Isolation" begin
    ssh_win_cfg = WindowsConfig(30.0, 300.0, 900.0, 1800.0, 1.0, 256)
    ssh_ml_cfg  = MLConfig(0.88f0, 5, 20, 64, 128, 0.01f0, 15, 60, 2.5f0, 5.0f0, 0.04f0)

    function feed_svc!(store, det, ev, min_reqs)
        ingest!(store, ev, min_reqs) || return nothing
        fv = extract_features(store, ev.ip, ev.timestamp)
        fv === nothing && return nothing
        return evaluate_ip!(det, ev.ip, fv, ev.timestamp)
    end

    # ------------------------------------------------------------------
    # 1. SSH: Low-and-Slow Password Spraying + Pre-Auth Scanner vs Office NAT Developer
    # ------------------------------------------------------------------
    @testset "SSH: Slow password spraying & preauth flood banned; developer with 1 typo spared" begin
        store = SlidingWindowStore(ssh_win_cfg; service=:ssh)
        det   = HybridDetector(ssh_ml_cfg; service=:ssh)
        t0    = 1_700_000_000.0

        # Warmup: 15 benign developer IPs logging in cleanly over 5 minutes
        for ip_i in 1:15
            for k in 1:6
                ev = SSHEvent("198.51.100.$ip_i", t0 + k * 20.0 + ip_i, :accepted, hash("dev$ip_i"), true, false, Int32(50000 + k))
                feed_svc!(store, det, ev, ssh_ml_cfg.min_requests_to_score)
            end
        end
        @test engine_mode(det) === :cold_start

        # Office NAT developer: 5 valid logins + 1 mistyped password -> MUST NOT be banned
        office_bans = 0
        for k in 1:6
            kind = (k == 3) ? :auth_fail : :accepted
            ev = SSHEvent("198.51.100.250", t0 + 200.0 + k * 10.0, kind, hash("jean"), true, false, Int32(51000 + k))
            dec = feed_svc!(store, det, ev, ssh_ml_cfg.min_requests_to_score)
            if dec !== nothing && dec.action === :ban
                office_bans += 1
            end
        end
        @test office_bans == 0

        # Slow Password Sprayer: 1 attempt every 25 seconds across 8 distinct usernames (evades simple burst limits!)
        spray_users = ["root", "admin", "git", "postgres", "deploy", "ubuntu", "oracle", "backup"]
        spray_dec = nothing
        for (k, u) in enumerate(spray_users)
            is_r = u in ("root", "admin")
            kind = is_r ? :auth_fail : :invalid_user
            ev = SSHEvent("203.0.113.111", t0 + 300.0 + k * 25.0, kind, hash(u), true, is_r, Int32(40000 + k))
            dec = feed_svc!(store, det, ev, ssh_ml_cfg.min_requests_to_score)
            if dec !== nothing && dec.action === :ban
                spray_dec = dec
            end
        end
        @test spray_dec !== nothing
        @test spray_dec.service === :ssh
        @test spray_dec.action === :ban

        # Pre-auth MaxStartups scanner: rapid [preauth] disconnects without auth
        preauth_banned = false
        for k in 1:8
            ev = SSHEvent("203.0.113.112", t0 + 500.0 + k * 0.5, :preauth_disconnect, UInt64(0), false, false, Int32(35000 + k))
            dec = feed_svc!(store, det, ev, ssh_ml_cfg.min_requests_to_score)
            if dec !== nothing && dec.action === :ban
                preauth_banned = true
            end
        end
        @test preauth_banned
    end

    # ------------------------------------------------------------------
    # 2. SMTP: SASL Credential Stuffing & Directory Harvesting vs Office Mail Gateway
    # ------------------------------------------------------------------
    @testset "SMTP: SASL stuffing & 550 directory harvesting banned; office mail NAT spared" begin
        store = SlidingWindowStore(ssh_win_cfg; service=:smtp)
        det   = HybridDetector(ssh_ml_cfg; service=:smtp)
        t0    = 1_700_000_000.0

        # Warmup: 15 benign mail clients authenticating & sending mail via Postfix + Dovecot
        for ip_i in 1:15
            for k in 1:6
                dm = iseven(k) ? :postfix : :dovecot
                ev = SMTPEvent("198.51.101.$ip_i", t0 + k * 18.0 + ip_i, dm, :auth_ok, hash("user$ip_i@example.com"), true)
                feed_svc!(store, det, ev, ssh_ml_cfg.min_requests_to_score)
            end
        end
        @test engine_mode(det) === :cold_start

        # Legitimate office NAT: 6 valid IMAP/SMTP logins + 1 stale phone auth error -> 0 bans
        office_mail_bans = 0
        for k in 1:7
            kind = (k == 4) ? :sasl_fail : :auth_ok
            ev = SMTPEvent("198.51.101.240", t0 + 200.0 + k * 8.0, :dovecot, kind, hash("emp$k@example.com"), true)
            dec = feed_svc!(store, det, ev, ssh_ml_cfg.min_requests_to_score)
            if dec !== nothing && dec.action === :ban
                office_mail_bans += 1
            end
        end
        @test office_mail_bans == 0

        # Cross-protocol SASL Password Sprayer + 550 Directory Harvester (Postfix + Dovecot)
        accts = ["info@example.com", "admin@example.com", "ceo@example.com", "sales@example.com", "hr@example.com", "billing@example.com", "support@example.com"]
        smtp_dec = nothing
        for (k, a) in enumerate(accts)
            dm   = isodd(k) ? :postfix : :dovecot
            kind = (k % 3 == 0) ? :rcpt_reject_5xx : :sasl_fail
            ev = SMTPEvent("203.0.113.150", t0 + 300.0 + k * 20.0, dm, kind, hash(a), true)
            dec = feed_svc!(store, det, ev, ssh_ml_cfg.min_requests_to_score)
            if dec !== nothing && dec.action === :ban
                smtp_dec = dec
            end
        end
        @test smtp_dec !== nothing
        @test smtp_dec.service === :smtp
        @test smtp_dec.action === :ban
    end

    # ------------------------------------------------------------------
    # 3. JournalTailer Streaming + Multi-Service Jail & SQLite Isolation
    # ------------------------------------------------------------------
    @testset "JournalTailer streaming & multi-service (http + ssh + smtp) isolation" begin
        tmpdir = mktempdir()
        try
            http_log = joinpath(tmpdir, "access.log")
            smtp_log = joinpath(tmpdir, "mail.log")
            journal_emitter = joinpath(tmpdir, "mock_journalctl.py")
            touch(http_log)
            touch(smtp_log)

            # Python script simulating `journalctl -f -o short-iso -u ssh.service`
            write(journal_emitter, """
import datetime, sys, time

now = datetime.datetime.now(datetime.timezone.utc)
# 1. Emit benign SSH logins to finish warmup (10 IPs x 6 accepted logins)
for ip_i in range(1, 11):
    for k in range(6):
        ts = (now - datetime.timedelta(seconds=60 - k * 5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        sys.stdout.write(f"{ts} host sshd[100]: Accepted publickey for dev{ip_i} from 198.51.100.{ip_i} port {50000+k} ssh2\\n")
sys.stdout.flush()
time.sleep(0.3)

# 2. Emit SSH password spray attack from 203.0.113.222
users = ["root", "admin", "git", "postgres", "oracle", "ubuntu", "test"]
for k, u in enumerate(users):
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sys.stdout.write(f"{ts} host sshd[200]: Failed password for invalid user {u} from 203.0.113.222 port {41000+k} ssh2\\n")
sys.stdout.flush()

# Stay alive like `journalctl -f` until killed by stop_daemon!
while True:
    time.sleep(1.0)
""")

            f2b_calls = Vector{Vector{String}}()
            f2b_lock = ReentrantLock()
            runner = function (args::Vector{String})
                lock(f2b_lock) do
                    push!(f2b_calls, args)
                end
                return (true, "1")
            end

            wl = [CIDRRange("127.0.0.1/8")]
            sc_http = ServiceConfig(
                :http, true, [http_log], String[], String[], :combined, 30, false,
                WindowsConfig(10.0, 60.0, 300.0, 600.0, 0.1, 256),
                MLConfig(0.88f0, 6, 20, 32, 64, 0.01f0, 10, 60, 2.5f0, 3.0f0, 0.05f0),
                ActuatorConfig(:fail2ban, "mlban-http", 30, 0.98f0, 300.0, 3600.0, wl, 3600.0),
            )
            sc_ssh = ServiceConfig(
                :ssh, true, String[], String[], ["python3", "-u", journal_emitter], :syslog_ssh, 30, true,
                WindowsConfig(30.0, 300.0, 900.0, 1800.0, 0.1, 256),
                MLConfig(0.88f0, 5, 20, 32, 64, 0.01f0, 8, 60, 2.5f0, 5.0f0, 0.04f0),
                ActuatorConfig(:fail2ban, "mlban-ssh", 20, 0.98f0, 300.0, 3600.0, wl, 3600.0),
            )
            sc_smtp = ServiceConfig(
                :smtp, true, [smtp_log], String[], String[], :syslog_smtp, 30, false,
                WindowsConfig(30.0, 300.0, 900.0, 1800.0, 0.1, 256),
                MLConfig(0.88f0, 5, 20, 32, 64, 0.01f0, 8, 60, 2.5f0, 5.0f0, 0.04f0),
                ActuatorConfig(:fail2ban, "mlban-smtp", 20, 0.98f0, 300.0, 3600.0, wl, 3600.0),
            )

            sock_path = joinpath(tmpdir, "multi.sock")
            cfg = MLBanConfig(
                Dict(:http => sc_http, :ssh => sc_ssh, :smtp => sc_smtp),
                DaemonConfig(sock_path, joinpath(tmpdir, "multi.sqlite"), joinpath(tmpdir, "models"), 10.0),
            )

            d = MLBanDaemon(cfg; cmd_runner=runner)
            start_daemon!(d)
            try
                # Wait for JournalTailer to train SSH pipeline and ban 203.0.113.222 in `mlban-ssh`
                wait_until(
                    () -> lock(f2b_lock) do
                        any(c -> c == ["fail2ban-client", "set", "mlban-ssh", "banip", "203.0.113.222"], f2b_calls)
                    end;
                    timeout=8.0,
                    msg="JournalTailer SSH attacker 203.0.113.222 was not banned in mlban-ssh",
                )

                # Feed SMTP warmup + SASL attack into mail.log and verify it routes ONLY to `mlban-smtp`
                now_iso = Dates.format(now(UTC), "yyyy-mm-ddTHH:MM:SS") * "Z"
                open(smtp_log, "a") do io
                    for ip_i in 1:10
                        for k in 1:6
                            println(io, "$now_iso mx dovecot[10]: imap-login: Login: user=<u$ip_i@example.com>, method=PLAIN, rip=198.51.105.$ip_i, lip=10.0.0.1")
                        end
                    end
                    flush(io)
                end
                wait_until(
                    () -> handle_control_command!(d, Dict{String,Any}("cmd" => "status"))["services"]["smtp"]["engine_mode"] == "cold_start";
                    timeout=6.0,
                    msg="SMTP pipeline did not finish warmup",
                )

                open(smtp_log, "a") do io
                    for (k, acct) in enumerate(["a@x.com", "b@x.com", "c@x.com", "d@x.com", "e@x.com", "f@x.com", "g@x.com"])
                        println(io, "$now_iso mx postfix/smtpd[20]: warning: bot[203.0.113.233]: SASL LOGIN authentication failed: UGFzcw==, sasl_username=$acct")
                    end
                    flush(io)
                end
                wait_until(
                    () -> lock(f2b_lock) do
                        any(c -> c == ["fail2ban-client", "set", "mlban-smtp", "banip", "203.0.113.233"], f2b_calls)
                    end;
                    timeout=6.0,
                    msg="SMTP attacker 203.0.113.233 was not banned in mlban-smtp",
                )

                st = handle_control_command!(d, Dict{String,Any}("cmd" => "status"))
                @test st["services"]["ssh"]["total_bans"] == 1
                @test st["services"]["smtp"]["total_bans"] == 1
                @test st["services"]["http"]["total_bans"] == 0

                # Service-less `unban 203.0.113.222` automatically finds `ssh` and unbans ONLY in `mlban-ssh`!
                ub = handle_control_command!(d, Dict{String,Any}("cmd" => "unban", "ip" => "203.0.113.222"))
                @test ub["ok"]
                @test ub["services"] == ["ssh"]
                @test ub["feedback_recorded"] == 1
                st2 = handle_control_command!(d, Dict{String,Any}("cmd" => "status"))
                @test st2["services"]["ssh"]["feedback_fp"] == 1
                @test st2["services"]["smtp"]["feedback_fp"] == 0
            finally
                stop_daemon!(d)
            end
        finally
            rm(tmpdir; recursive=true, force=true)
        end
    end
end
