using Test
using Dates
using JSON3
using MLBan.Types
using MLBan.Config
using MLBan.Daemon
using MLBan.CLI
using MLBan.Storage
using MLBan.HybridEngine

@testset "Forensic `mlban explain <IP>` & v0.2.0 CLI Commands" begin
    # 1. CLI arg parsing for new v0.2.0 commands
    _, p_exp = parse_cli_args(["explain", "203.0.113.55"])
    @test p_exp["cmd"] == "explain" && p_exp["ip"] == "203.0.113.55" && p_exp["service"] == "all"
    @test !haskey(p_exp, "json")

    _, p_exp_j = parse_cli_args(["explain", "203.0.113.55", "--service", "ftp", "--json"])
    @test p_exp_j["service"] == "ftp" && p_exp_j["json"] == true

    @test_throws ArgumentError parse_cli_args(["explain"])
    @test_throws ArgumentError parse_cli_args(["status", "--json"])

    _, p_rel = parse_cli_args(["intel-reload"])
    @test p_rel["cmd"] == "intel-reload"

    _, p_at = parse_cli_args(["alert-test"])
    @test p_at["cmd"] == "alert-test"

    # 2. End-to-end explain over Unix socket: read-only guarantee + live & historical data
    tmpdir = mktempdir()
    try
        sock_path = joinpath(tmpdir, "explain.sock")
        sc_ssh = default_service_config(:ssh; enabled=true)
        sc = ServiceConfig(
            :ssh, true, String[], String[], String[], :syslog_ssh, 50, true,
            WindowsConfig(30.0, 300.0, 900.0, 1800.0, 0.0, 256),
            MLConfig(0.88f0, 5, 40, 64, 128, 0.01f0, 10, 60, 2.5f0, 5.0f0, 0.04f0),
            sc_ssh.actuator,
        )
        cfg = MLBanConfig(Dict(:ssh => sc), DaemonConfig(sock_path, ":memory:", joinpath(tmpdir, "models"), 30.0))
        d = MLBanDaemon(cfg)
        start_daemon!(d)
        try
            # Warmup SSH using current UTC timestamps so GC doesn't evict them
            base_dt = now(UTC) - Second(30)
            for ip_i in 1:12
                for k in 1:5
                    ts_s = Dates.format(base_dt + Second(k), "yyyy-mm-ddTHH:MM:SS") * "Z"
                    process_log_line!(d, :ssh, "$(ts_s) srv sshd[10]: Accepted publickey for dev$(ip_i) from 198.51.100.$(ip_i) port $(50000+k) ssh2")
                end
            end
            @test engine_mode(d.pipelines[:ssh].engine) === :cold_start

            # Trigger SSH ban for attacker
            atk_ip = "203.0.113.77"
            for (i, u) in enumerate(("root", "admin", "git", "deploy", "backup", "postgres"))
                ts_s = Dates.format(base_dt + Second(10 + i), "yyyy-mm-ddTHH:MM:SS") * "Z"
                process_log_line!(d, :ssh, "$(ts_s) srv sshd[20]: Failed password for invalid user $(u) from $(atk_ip) port $(40000+i) ssh2")
            end
            # Wait for async anti-oracle ban jitter (default 0.35s) to record ban + SQLite decision
            sleep(0.55)

            buf_before = normal_buffer_stats(d.pipelines[:ssh].engine).size
            bans_before = copy(d.pipelines[:ssh].engine.bans_by_member)

            # Call explain via CLI (`--json` and human-readable)
            io_json = IOBuffer()
            rc_j = run_cli(["--socket", sock_path, "explain", atk_ip, "--service", "ssh", "--json"]; io=io_json, err_io=devnull)
            @test rc_j == 0
            resp = JSON3.read(String(take!(io_json)), Dict{String,Any})
            @test resp["ok"] == true
            @test resp["ip"] == atk_ip
            @test resp["subnet"] == "203.0.113.0/24"
            ssh_rep = resp["services"]["ssh"]
            @test ssh_rep["actuator"]["currently_banned"] == true
            @test ssh_rep["live_evaluation"] !== nothing
            @test ssh_rep["live_evaluation"]["would_action"] == "ban"
            @test length(ssh_rep["live_evaluation"]["features"]) == NUM_FEATURES
            @test length(ssh_rep["history"]["decisions"]) >= 1

            # Verify explain is 100% side-effect free
            @test normal_buffer_stats(d.pipelines[:ssh].engine).size == buf_before
            @test d.pipelines[:ssh].engine.bans_by_member == bans_before

            # Human-readable output
            io_txt = IOBuffer()
            rc_t = run_cli(["--socket", sock_path, "explain", atk_ip, "--service", "ssh"]; io=io_txt, err_io=devnull)
            @test rc_t == 0
            txt = String(take!(io_txt))
            @test occursin("MLBan Forensic Explain: $(atk_ip)", txt)
            @test occursin("Service: SSH", txt)
            @test occursin("Live Eval", txt)
            @test occursin("History", txt)
        finally
            stop_daemon!(d)
        end
    finally
        rm(tmpdir; recursive=true, force=true)
    end
end
