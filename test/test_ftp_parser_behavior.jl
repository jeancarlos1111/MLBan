using Test
using MLBan.Types
using MLBan.Config
using MLBan.Parser
using MLBan.Features
using MLBan.HybridEngine
using MLBan.Daemon

@testset "FTP Multi-Daemon Parser & Detection Behavior" begin
    # 1. vsftpd native format + IPv4-mapped IPv6 normalization
    ev1, ig1 = parse_service_line("""Sun Dec 13 09:15:46 2026 [pid 1234] [alice] OK LOGIN: Client "::ffff:198.51.100.10\""""; format=:syslog_ftp)
    @test !ig1 && ev1 isa FTPEvent
    @test ev1.daemon === :vsftpd
    @test ev1.kind === :login_ok
    @test ev1.ip == "198.51.100.10"
    @test ev1.has_user && !ev1.is_priv_or_anon

    ev2, ig2 = parse_service_line("""Sun Dec 13 09:15:47 2026 [pid 1235] [admin] FAIL LOGIN: Client "::ffff:203.0.113.42\""""; format=:syslog_ftp)
    @test !ig2 && ev2 isa FTPEvent
    @test ev2.kind === :auth_fail
    @test ev2.ip == "203.0.113.42"
    @test ev2.is_priv_or_anon

    ev3, _ = parse_service_line("""Sun Dec 13 09:15:48 2026 [pid 1236] [anonymous] FAIL LOGIN: Client "203.0.113.42\""""; format=:vsftpd)
    @test ev3 isa FTPEvent && ev3.kind === :invalid_user && ev3.is_priv_or_anon

    ev4, _ = parse_service_line("""2026-12-13T09:15:49Z ftp vsftpd[1237]: [bob] FTP response: Client "203.0.113.42", "550 Permission denied.\""""; format=:syslog_ftp)
    @test ev4 isa FTPEvent && ev4.kind === :proto_abuse

    ev5, _ = parse_service_line("""2026-12-13T09:15:50Z ftp vsftpd[1238]: FTP response: Client "203.0.113.42", "421 Timeout.\""""; format=:syslog_ftp)
    @test ev5 isa FTPEvent && ev5.kind === :timeout

    # Benign CONNECT line is ignored
    ev_ign, ig_conn = parse_service_line("""Sun Dec 13 09:15:45 2026 [pid 1234] CONNECT: Client "198.51.100.10\""""; format=:syslog_ftp)
    @test ev_ign === nothing && ig_conn

    # 2. ProFTPD syslog format
    ev_p1, _ = parse_service_line("2026-12-13T09:16:00Z srv proftpd[400]: srv (client[198.51.100.20]) - USER deploy: Login successful."; format=:syslog_ftp)
    @test ev_p1 isa FTPEvent && ev_p1.daemon === :proftpd && ev_p1.kind === :login_ok && ev_p1.ip == "198.51.100.20"

    ev_p2, _ = parse_service_line("2026-12-13T09:16:01Z srv proftpd[401]: srv (bot[203.0.113.50]) - USER root (Login failed): Incorrect password"; format=:syslog_ftp)
    @test ev_p2 isa FTPEvent && ev_p2.daemon === :proftpd && ev_p2.kind === :auth_fail && ev_p2.is_priv_or_anon

    ev_p3, _ = parse_service_line("2026-12-13T09:16:02Z srv proftpd[402]: srv (bot[203.0.113.50]) - USER ghost: no such user found from 203.0.113.50 [203.0.113.50] to 10.0.0.1:21"; format=:syslog_ftp)
    @test ev_p3 isa FTPEvent && ev_p3.daemon === :proftpd && ev_p3.kind === :invalid_user

    ev_p4, _ = parse_service_line("2026-12-13T09:16:03Z srv proftpd[403]: srv (bot[203.0.113.50]) - Maximum login attempts (3) exceeded, connection refused"; format=:syslog_ftp)
    @test ev_p4 isa FTPEvent && ev_p4.daemon === :proftpd && ev_p4.kind === :proto_abuse

    # 3. Pure-FTPd syslog format
    ev_u1, _ = parse_service_line("2026-12-13T09:17:00Z srv pure-ftpd[500]: (alice@198.51.100.30) [INFO] alice is now logged in"; format=:syslog_ftp)
    @test ev_u1 isa FTPEvent && ev_u1.daemon === :pureftpd && ev_u1.kind === :login_ok && ev_u1.ip == "198.51.100.30"

    ev_u2, _ = parse_service_line("2026-12-13T09:17:01Z srv pure-ftpd[501]: (?@203.0.113.60) [WARNING] Authentication failed for user [admin]"; format=:syslog_ftp)
    @test ev_u2 isa FTPEvent && ev_u2.daemon === :pureftpd && ev_u2.kind === :auth_fail && ev_u2.is_priv_or_anon

    ev_u3, _ = parse_service_line("2026-12-13T09:17:02Z srv pure-ftpd[502]: (?@203.0.113.60) [INFO] Logout."; format=:syslog_ftp)
    @test ev_u3 isa FTPEvent && ev_u3.daemon === :pureftpd && ev_u3.kind === :preauth_disconnect

    # 4. Feature extraction + end-to-end FTP detection & Office-NAT guard
    sc_base = default_service_config(:ftp; enabled=true)
    sc = ServiceConfig(
        :ftp, true, String[], String[], String[], :syslog_ftp, 50, true,
        WindowsConfig(30.0, 300.0, 900.0, 1800.0, 0.0, 256),
        MLConfig(0.88f0, 5, 40, 64, 128, 0.01f0, 12, 60, 2.5f0, 5.0f0, 0.04f0),
        sc_base.actuator,
    )
    cfg = MLBanConfig(Dict(:ftp => sc), DaemonConfig("/tmp/mlban_ftp_test.sock", ":memory:", "/tmp/mlban_ftp_models", 30.0))
    d = MLBanDaemon(cfg)
    try
        # Warmup with benign logins across 15 IPs
        for ip_i in 1:15
            for k in 1:6
                sec = lpad(string(10 + k), 2, '0')
                ln = """2026-12-13T09:20:$(sec)Z ftp vsftpd[100]: [user$(ip_i)] OK LOGIN: Client "::ffff:198.51.104.$(ip_i)\""""
                dec = process_log_line!(d, :ftp, ln)
                @test dec === nothing || dec.action === :allow
            end
        end
        @test engine_mode(d.pipelines[:ftp].engine) === :cold_start

        # FTP password spraying attacker -> must ban (dry_ban in dry_run mode)
        banned = false
        for (i, u) in enumerate(("root", "admin", "ftp", "anonymous", "backup", "deploy", "www", "oracle"))
            sec = lpad(string(30 + i), 2, '0')
            ln = """2026-12-13T09:20:$(sec)Z ftp vsftpd[200]: [$(u)] FAIL LOGIN: Client "::ffff:203.0.113.90\""""
            dec = process_log_line!(d, :ftp, ln)
            if dec !== nothing && dec.action in (:ban, :dry_ban)
                banned = true
            end
        end
        @test banned

        # Office-NAT user with 5 valid logins + 1 mistyped password -> must NOT ban
        nat_ip = "198.51.104.200"
        for k in 1:5
            sec = lpad(string(10 + k), 2, '0')
            dec = process_log_line!(d, :ftp, """2026-12-13T09:21:$(sec)Z ftp vsftpd[300]: [alice] OK LOGIN: Client "$(nat_ip)\"""")
            @test dec === nothing || dec.action === :allow
        end
        dec_typo = process_log_line!(d, :ftp, """2026-12-13T09:21:20Z ftp vsftpd[301]: [alice] FAIL LOGIN: Client "$(nat_ip)\"""")
        @test dec_typo === nothing || dec_typo.action === :allow
    finally
        Storage.close_store!(d.storage)
    end
end
