using Test
using Sockets
using MLBan.Types
using MLBan.Config
using MLBan.Storage

@testset "CIDR, Multi-Service Config Loading & SQLite Storage" begin
    # 1. CIDR edge cases (IPv4 /0, /32 and IPv6 /0, /48, /128)
    v4_all = CIDRRange("0.0.0.0/0")
    v4_one = CIDRRange("203.0.113.5/32")
    v6_all = CIDRRange("::/0")
    v6_net = CIDRRange("2001:db8:abcd::/48")
    v6_one = CIDRRange("2001:db8::1/128")

    @test ip_in_cidr(ip"198.51.100.7", v4_all)
    @test !ip_in_cidr(ip"2001:db8::1", v4_all)
    @test ip_in_cidr(ip"203.0.113.5", v4_one)
    @test !ip_in_cidr(ip"203.0.113.6", v4_one)
    @test ip_in_cidr(ip"2001:db8::1", v6_all)
    @test !ip_in_cidr(ip"127.0.0.1", v6_all)
    @test ip_in_cidr(ip"2001:db8:abcd:1234::99", v6_net)
    @test !ip_in_cidr(ip"2001:db8:ffff::1", v6_net)
    @test ip_in_cidr(ip"2001:db8::1", v6_one)
    @test !ip_in_cidr(ip"2001:db8::2", v6_one)

    @test_throws ArgumentError CIDRRange("192.168.1.0/33")
    @test_throws ArgumentError CIDRRange("2001:db8::/129")
    @test_throws ArgumentError CIDRRange("not-an-ip/24")

    # 2. Multi-service Config loading from repository TOML + custom overrides + validation errors
    repo_cfg = load_config(joinpath(@__DIR__, "..", "config", "mlban.toml"))
    @test enabled_services(repo_cfg) == [:http, :ssh, :smtp]
    @test repo_cfg.services[:http].actuator.mode === :dry_run
    @test repo_cfg.services[:http].actuator.jail_name == "mlban-http"
    @test repo_cfg.services[:ssh].actuator.jail_name == "mlban-ssh"
    @test repo_cfg.services[:smtp].actuator.jail_name == "mlban-smtp"
    @test repo_cfg.services[:ssh].windows.medium_window_sec == 300.0
    @test repo_cfg.services[:http].actuator.fail2ban_bantime_sec == 3600.0

    tmpdir = mktempdir()
    try
        custom_path = joinpath(tmpdir, "custom.toml")
        write(custom_path, """
        [defaults.actuator]
        mode = "fail2ban"
        fail2ban_bantime_sec = 600.0
        whitelist = ["10.0.0.0/8", "2001:db8::/32"]

        [services.http]
        enabled = false
        paths = ["/tmp/a.log"]

        [services.ssh]
        enabled = true
        paths = []
        journal_units = ["ssh.service"]
        format = "syslog_ssh"

        [services.ssh.ml]
        ban_threshold = 0.85

        [services.ssh.actuator]
        jail_name = "custom_ssh"
        max_bans_per_minute = 10
        """)
        c = load_config(custom_path)
        @test enabled_services(c) == [:ssh]
        @test c.services[:ssh].journal_units == ["ssh.service"]
        @test c.services[:ssh].ml.ban_threshold == 0.85f0
        @test c.services[:ssh].actuator.mode === :fail2ban
        @test c.services[:ssh].actuator.jail_name == "custom_ssh"
        @test c.services[:ssh].actuator.fail2ban_bantime_sec == 600.0
        @test length(c.services[:ssh].actuator.whitelist) == 2

        bad_no_svc = joinpath(tmpdir, "bad_no_svc.toml")
        write(bad_no_svc, "[daemon]\nsocket_path = \"/tmp/x.sock\"\n")
        @test_throws ArgumentError load_config(bad_no_svc)

        bad_unknown_svc = joinpath(tmpdir, "bad_unknown.toml")
        write(bad_unknown_svc, "[services.rdp]\nenabled = true\npaths = [\"/tmp/rdp.log\"]\n")
        @test_throws ArgumentError load_config(bad_unknown_svc)

        ftp_cfg_path = joinpath(tmpdir, "ftp_v02.toml")
        write(ftp_cfg_path, """
        [services.ftp]
        enabled = true
        paths = ["/tmp/vsftpd.log"]
        format = "syslog_ftp"

        [geoip]
        enabled = true
        country_db_path = "/tmp/country.mmdb"

        [intel]
        enabled = true
        mode = "hybrid"
        high_risk_countries = ["KP"]

        [alerts]
        enabled = true
        events = ["ban", "poison_guard"]

        [alerts.telegram]
        enabled = true
        bot_token = "tok"
        chat_id = "123"

        [[alerts.webhooks]]
        name = "slack-ops"
        url = "https://hooks.slack.test/abc"
        format = "slack"
        """)
        c_v02 = load_config(ftp_cfg_path)
        @test enabled_services(c_v02) == [:ftp]
        @test c_v02.services[:ftp].actuator.jail_name == "mlban-ftp"
        @test c_v02.geoip.enabled && c_v02.geoip.country_db_path == "/tmp/country.mmdb"
        @test c_v02.intel.enabled && c_v02.intel.mode === :hybrid && ("KP" in c_v02.intel.high_risk_countries)
        @test c_v02.alerts.enabled && c_v02.alerts.telegram.enabled && length(c_v02.alerts.webhooks) == 1
        @test c_v02.alerts.webhooks[1].format === :slack

        bad_all_disabled = joinpath(tmpdir, "bad_disabled.toml")
        write(bad_all_disabled, "[services.http]\nenabled = false\npaths = [\"/tmp/a.log\"]\n")
        @test_throws ArgumentError load_config(bad_all_disabled)

        bad_no_src = joinpath(tmpdir, "bad_no_src.toml")
        write(bad_no_src, "[services.ssh]\nenabled = true\npaths = []\njournal_units = []\n")
        @test_throws ArgumentError load_config(bad_no_src)

        bad_mode = joinpath(tmpdir, "bad_mode.toml")
        write(bad_mode, "[services.http]\npaths = [\"/tmp/a.log\"]\n[services.http.actuator]\nmode = \"iptables\"\n")
        @test_throws ArgumentError load_config(bad_mode)

        bad_bt = joinpath(tmpdir, "bad_bt.toml")
        write(bad_bt, "[services.http]\npaths = [\"/tmp/a.log\"]\n[services.http.actuator]\nfail2ban_bantime_sec = 0.0\n")
        @test_throws ArgumentError load_config(bad_bt)
    finally
        rm(tmpdir; recursive=true, force=true)
    end

    # 3. SQLite Storage: multi-service isolation of decisions, last_ban_timestamp, feedback & model_runs
    store = open_store(":memory:")
    try
        fv = ntuple(i -> Float32(i), NUM_FEATURES)
        t_base = 1_700_000_000.0

        @test last_ban_timestamp(store, :http, "203.0.113.10") === nothing

        record_decision!(store, Decision(:http, "203.0.113.10", t_base + 10.0, 0.93f0, NaN32, 0.93f0, 0.92f0, :circuit_break, "cb", fv))
        @test last_ban_timestamp(store, :http, "203.0.113.10") === nothing

        did1 = record_decision!(store, Decision(:http, "203.0.113.10", t_base + 20.0, 0.96f0, NaN32, 0.96f0, 0.92f0, :ban, "flood", fv))
        @test did1 > 0
        @test last_ban_timestamp(store, :http, "203.0.113.10") == t_base + 20.0
        @test last_ban_timestamp(store, :ssh, "203.0.113.10") === nothing

        record_decision!(store, Decision(:ssh, "203.0.113.10", t_base + 25.0, 0.97f0, NaN32, 0.97f0, 0.90f0, :ban, "spray", fv))
        @test sort(services_with_decisions(store, "203.0.113.10")) == [:http, :ssh]

        @test record_feedback_for_ip!(store, :http, "198.51.100.99", 0, "admin_unban"; now_ts=t_base + 30.0) == 0
        @test record_feedback_for_ip!(store, :http, "198.51.100.99", 0, "admin_unban"; fallback_fv=fv, now_ts=t_base + 30.0) == 1
        @test record_feedback_for_ip!(store, :http, "203.0.113.10", 0, "fail2ban_unban"; now_ts=t_base + 40.0) == 2
        @test record_feedback_for_ip!(store, :http, "203.0.113.10", 1, "admin_ban"; max_decisions=1, now_ts=t_base + 50.0) == 1
        @test record_feedback_for_ip!(store, :ssh, "203.0.113.10", 0, "admin_unban"; now_ts=t_base + 55.0) == 1

        # Expired row > 90 days old
        record_feedback!(store, :http, "203.0.113.50", fv, 1, "admin_ban"; now_ts=t_base - 120.0 * 86400.0)

        rows_http = fetch_feedback_rows(store, :http; max_age_days=90.0, now_ts=t_base + 100.0)
        rows_ssh  = fetch_feedback_rows(store, :ssh; max_age_days=90.0, now_ts=t_base + 100.0)
        @test length(rows_http) == 4
        @test length(rows_ssh) == 1
        @test feedback_counts(store; service=:http) == (tp=2, fp=3)
        @test feedback_counts(store; service=:ssh) == (tp=0, fp=1)
        @test feedback_counts(store) == (tp=2, fp=4)

        m = ModelMetrics(:ssh, t_base + 60.0, :hybrid, 100, 10, 10, 0.5f0, 0.95f0)
        record_model_run!(store, m, "/tmp/hybrid_ssh.jls")
        rec_ssh = fetch_recent_decisions(store; service=:ssh, limit=5)
        @test length(rec_ssh) == 1
        @test rec_ssh[1]["service"] == "ssh"
    finally
        close_store!(store)
    end
end
