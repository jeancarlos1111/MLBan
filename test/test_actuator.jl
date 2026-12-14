using Test
using Dates
using Sockets
using JSON3
using MLBan.Types
using MLBan.Config
using MLBan.Actuator
using MLBan.Daemon

@testset "Actuator Safeguards, Unban Dedup/Expiry, Socket Errors & Daemon Persistence" begin
    # 1. Whitelist (IPv4 + IPv6), Immunity, Circuit Breaker with mocked fail2ban runner
    invoked = Vector{Vector{String}}()
    mock_runner = args -> (push!(invoked, args); (true, "1"))

    act_cfg = ActuatorConfig(
        :fail2ban,
        "mlban-http",
        2,
        0.98f0,
        300.0,
        3600.0,
        [CIDRRange("127.0.0.1/8"), CIDRRange("10.0.0.0/8"), CIDRRange("::1/128"), CIDRRange("2001:db8:cafe::/48")],
        3600.0,
    )
    act = BanActuator(act_cfg; cmd_runner=mock_runner)
    dummy_fv = ntuple(_ -> 0.0f0, NUM_FEATURES)
    t0 = time()

    @test is_whitelisted(act, "127.0.0.1")
    @test is_whitelisted(act, "10.20.30.40")
    @test is_whitelisted(act, "::1")
    @test is_whitelisted(act, "2001:db8:cafe::42")
    @test !is_whitelisted(act, "203.0.113.1")
    @test !is_whitelisted(act, "2001:db8:dead::1")

    d_wl = execute_ban!(act, Decision(:http, "10.1.2.3", t0, 0.99f0, NaN32, 0.99f0, 0.92f0, :ban, "test", dummy_fv))
    d_wl6 = execute_ban!(act, Decision(:http, "2001:db8:cafe::99", t0, 0.99f0, NaN32, 0.99f0, 0.92f0, :ban, "test", dummy_fv))
    @test d_wl.action === :whitelisted
    @test d_wl6.action === :whitelisted
    @test isempty(invoked)

    d1 = execute_ban!(act, Decision(:http, "203.0.113.1", t0, 0.95f0, NaN32, 0.95f0, 0.92f0, :ban, "flood", dummy_fv))
    d2 = execute_ban!(act, Decision(:http, "203.0.113.2", t0 + 1, 0.95f0, NaN32, 0.95f0, 0.92f0, :ban, "flood", dummy_fv))
    @test d1.action === :ban
    @test d2.action === :ban
    @test length(invoked) == 2

    d3 = execute_ban!(act, Decision(:http, "203.0.113.3", t0 + 2, 0.94f0, NaN32, 0.94f0, 0.92f0, :ban, "flood", dummy_fv))
    @test d3.action === :circuit_break
    @test length(invoked) == 2

    d4 = execute_ban!(act, Decision(:http, "203.0.113.4", t0 + 3, 0.99f0, NaN32, 0.99f0, 0.92f0, :ban, "extreme", dummy_fv))
    @test d4.action === :ban
    @test length(invoked) == 3

    ok, _ = execute_unban!(act, "203.0.113.1"; now_ts=t0 + 4)
    @test ok
    @test consume_pending_unban!(act, "203.0.113.1", t0 + 5)
    @test !consume_pending_unban!(act, "203.0.113.1", t0 + 5)
    d_imm = execute_ban!(act, Decision(:http, "203.0.113.1", t0 + 5, 0.99f0, NaN32, 0.99f0, 0.92f0, :ban, "retry", dummy_fv))
    @test d_imm.action === :immune

    # 2. H1 & H2: Deterministic dedup (unban -> synchronous hook notify-unban) & bantime expiration detection
    tmpdir_h = mktempdir()
    try
        h_log = joinpath(tmpdir_h, "h.log")
        touch(h_log)
        sc_h = ServiceConfig(
            :http, true, [h_log], String[], String[], :combined, 50, false,
            WindowsConfig(10.0, 60.0, 300.0, 600.0, 0.1, 256),
            MLConfig(0.88f0, 8, 20, 32, 64, 0.01f0, 20, 60, 2.5f0, 3.0f0, 0.05f0),
            ActuatorConfig(:fail2ban, "mlban-http", 30, 0.98f0, 300.0, 3600.0, [CIDRRange("127.0.0.1/8")], 60.0),
        )
        h_cfg = MLBanConfig(
            Dict(:http => sc_h),
            DaemonConfig(joinpath(tmpdir_h, "h.sock"), joinpath(tmpdir_h, "h.sqlite"), joinpath(tmpdir_h, "models"), 10.0),
        )

        d_ref = Ref{Any}(nothing)
        hook_responses = Dict{String,Any}[]
        hook_runner = function (args::Vector{String})
            if length(args) >= 5 && args[4] == "unbanip" && d_ref[] !== nothing
                r = handle_control_command!(d_ref[], Dict{String,Any}("cmd" => "notify-unban", "service" => "http", "ip" => args[5]))
                push!(hook_responses, r)
            end
            return (true, "1")
        end

        hd = MLBanDaemon(h_cfg; cmd_runner=hook_runner)
        d_ref[] = hd
        try
            t_ban = time()
            @test handle_control_command!(hd, Dict{String,Any}("cmd" => "ban", "service" => "http", "ip" => "203.0.113.10", "now_ts" => t_ban))["ok"]
            ub = handle_control_command!(hd, Dict{String,Any}("cmd" => "unban", "service" => "http", "ip" => "203.0.113.10", "now_ts" => t_ban + 2.0))
            @test ub["ok"]
            @test ub["feedback_recorded"] == 1
            @test length(hook_responses) == 1
            @test hook_responses[1]["message"] == "dedup_pending_unban"
            @test hook_responses[1]["feedback_recorded"] == 0
            @test handle_control_command!(hd, Dict{String,Any}("cmd" => "status"))["feedback_fp"] == 1

            @test handle_control_command!(hd, Dict{String,Any}("cmd" => "ban", "service" => "http", "ip" => "203.0.113.11", "now_ts" => t_ban))["ok"]
            exp_resp = handle_control_command!(hd, Dict{String,Any}("cmd" => "notify-unban", "service" => "http", "ip" => "203.0.113.11", "now_ts" => t_ban + 60.0))
            @test exp_resp["ok"]
            @test exp_resp["message"] == "ban_expired_ignored"
            @test exp_resp["feedback_recorded"] == 0
            @test handle_control_command!(hd, Dict{String,Any}("cmd" => "status"))["feedback_fp"] == 1

            @test handle_control_command!(hd, Dict{String,Any}("cmd" => "ban", "service" => "http", "ip" => "203.0.113.12", "now_ts" => t_ban))["ok"]
            man_resp = handle_control_command!(hd, Dict{String,Any}("cmd" => "notify-unban", "service" => "http", "ip" => "203.0.113.12", "now_ts" => t_ban + 5.0))
            @test man_resp["ok"]
            @test man_resp["feedback_recorded"] == 1
            @test handle_control_command!(hd, Dict{String,Any}("cmd" => "status"))["feedback_fp"] == 2
        finally
            stop_daemon!(hd)
        end
    finally
        rm(tmpdir_h; recursive=true, force=true)
    end

    # 3. Full in-process Daemon + Unix Socket E2E (dry-run), socket errors & restart persistence
    tmpdir = mktempdir()
    log_path = joinpath(tmpdir, "access.log")
    sock_path = joinpath(tmpdir, "mlban.sock")
    db_path = joinpath(tmpdir, "mlban.sqlite")
    model_dir = joinpath(tmpdir, "models")
    touch(log_path)

    sc_dry = ServiceConfig(
        :http, true, [log_path], String[], String[], :combined, 30, false,
        WindowsConfig(10.0, 60.0, 300.0, 600.0, 0.05, 256),
        MLConfig(0.88f0, 8, 20, 32, 64, 0.01f0, 20, 60, 2.5f0, 3.0f0, 0.05f0),
        ActuatorConfig(:dry_run, "mlban-http", 30, 0.98f0, 300.0, 3600.0, [CIDRRange("127.0.0.1/8")], 3600.0),
    )
    cfg = MLBanConfig(Dict(:http => sc_dry), DaemonConfig(sock_path, db_path, model_dir, 10.0))

    function send_raw_sock(raw_line::AbstractString)
        s = connect(sock_path)
        try
            write(s, raw_line * "\n")
            flush(s)
            return JSON3.read(readline(s), Dict{String,Any})
        finally
            close(s)
        end
    end

    send_sock(payload::Dict) = send_raw_sock(JSON3.write(payload))

    daemon = MLBanDaemon(cfg)
    start_daemon!(daemon)

    try
        @test send_sock(Dict("cmd" => "ping"))["pong"] == true

        @test send_raw_sock("{not-valid-json")["ok"] == false
        @test send_sock(Dict("cmd" => "nonexistent_cmd"))["ok"] == false
        @test send_sock(Dict("cmd" => "unban"))["ok"] == false
        @test send_sock(Dict("cmd" => "ban", "service" => "http", "ip" => "not_an_ip"))["ok"] == false
        @test send_sock(Dict("cmd" => "ban", "service" => "ftp", "ip" => "203.0.113.1"))["ok"] == false
        @test send_sock(Dict("cmd" => "notify-unban", "service" => "http", "ip" => "1.2.3.4;rm"))["ok"] == false

        base_dt = now(UTC) - Second(25)
        open(log_path, "a") do io
            for ip_i in 1:10
                for k in 1:12
                    println(io, make_combined_line("198.51.100.$ip_i", base_dt + Second(k)))
                end
            end
            flush(io)
        end

        wait_until(
            () -> send_sock(Dict("cmd" => "status"))["services"]["http"]["engine_mode"] != "warming_up";
            timeout=6.0,
            msg="daemon did not exit warming_up after normal traffic",
        )
        st_warm = send_sock(Dict("cmd" => "status"))
        @test st_warm["services"]["http"]["engine_mode"] == "cold_start"
        @test st_warm["total_dry_bans"] == 0

        atk_dt = now(UTC)
        open(log_path, "a") do io
            for k in 1:40
                println(io, make_combined_line(
                    "203.0.113.88",
                    atk_dt;
                    method="POST",
                    target="/missing?rnd=$k&pad=aaaaaaaaaaaaaaaaaaaa",
                    status=404,
                    bytes=0,
                    ua="-",
                    rt=6.5,
                ))
            end
            flush(io)
        end

        wait_until(
            () -> any(
                d -> d["ip"] == "203.0.113.88" && d["action"] == "dry_ban" && d["service"] == "http",
                send_sock(Dict("cmd" => "recent", "limit" => 10))["decisions"],
            );
            timeout=6.0,
            msg="attacker 203.0.113.88 was not dry_banned",
        )

        ub = send_sock(Dict("cmd" => "unban", "ip" => "203.0.113.88"))
        @test ub["ok"] == true
        @test ub["feedback_recorded"] == 1
        rt_resp = send_sock(Dict("cmd" => "retrain"))
        @test rt_resp["ok"] == true

        st_before_restart = send_sock(Dict("cmd" => "status"))
        @test st_before_restart["feedback_fp"] == 1
    finally
        stop_daemon!(daemon)
    end

    daemon2 = MLBanDaemon(cfg)
    start_daemon!(daemon2)
    try
        st_after_restart = send_sock(Dict("cmd" => "status"))
        @test st_after_restart["services"]["http"]["engine_mode"] != "warming_up"
        @test st_after_restart["feedback_fp"] == 1
    finally
        stop_daemon!(daemon2)
        rm(tmpdir; recursive=true, force=true)
    end
end
