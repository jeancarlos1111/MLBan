using Test
using JSON3
using MLBan.Types
using MLBan.Config
using MLBan.Daemon
using MLBan.CLI

@testset "Pure-Julia CLI Argument Parsing & Live Unix Socket Execution" begin
    # 1. parse_cli_args coverage
    s1, p1 = parse_cli_args(["ping"]; default_socket="/tmp/a.sock")
    @test s1 == "/tmp/a.sock"
    @test p1 == Dict("cmd" => "ping")

    s2, p2 = parse_cli_args(["--socket", "/run/x.sock", "status", "--service", "ssh"])
    @test s2 == "/run/x.sock"
    @test p2["cmd"] == "status" && p2["service"] == "ssh"

    s3, p3 = parse_cli_args(["recent", "15", "-S", "smtp", "-s", "/tmp/b.sock"])
    @test s3 == "/tmp/b.sock"
    @test p3["cmd"] == "recent" && p3["limit"] == 15 && p3["service"] == "smtp"

    s4, p4 = parse_cli_args(["unban", "203.0.113.5", "--service=http"]; default_socket="/tmp/c.sock")
    @test p4["cmd"] == "unban" && p4["ip"] == "203.0.113.5" && p4["service"] == "http"

    s5, p5 = parse_cli_args(["notify-unban", "203.0.113.5", "--service", "smtp"]; default_socket="/tmp/c.sock")
    @test p5["cmd"] == "notify-unban" && p5["ip"] == "203.0.113.5" && p5["service"] == "smtp"

    s6, p6 = parse_cli_args(["ban", "203.0.113.6", "-S", "ssh"]; default_socket="/tmp/c.sock")
    @test p6["cmd"] == "ban" && p6["ip"] == "203.0.113.6" && p6["service"] == "ssh"

    s7, p7 = parse_cli_args(["retrain", "--service", "http", "--force"]; default_socket="/tmp/c.sock")
    @test p7["cmd"] == "retrain" && p7["service"] == "http" && p7["force"] == true

    @test_throws ArgumentError parse_cli_args(["status", "--force"])

    @test_throws ArgumentError parse_cli_args(String[])
    @test_throws ArgumentError parse_cli_args(["unknown"])
    @test_throws ArgumentError parse_cli_args(["ban", "203.0.113.6"])          # missing --service
    @test_throws ArgumentError parse_cli_args(["notify-unban", "203.0.113.6"]) # missing --service
    @test_throws ArgumentError parse_cli_args(["unban"])                       # missing IP
    @test_throws ArgumentError parse_cli_args(["recent", "notanumber"])
    @test_throws ArgumentError parse_cli_args(["--bogus", "ping"])

    # 2. Live run_cli against running MLBanDaemon Unix socket
    tmpdir = mktempdir()
    try
        sock_path = joinpath(tmpdir, "cli.sock")
        log_path = joinpath(tmpdir, "access.log")
        touch(log_path)
        sc = ServiceConfig(
            :http, true, [log_path], String[], String[], :combined, 50, true,
            WindowsConfig(10.0, 60.0, 300.0, 600.0, 0.5, 256),
            MLConfig(0.90f0, 10, 20, 32, 64, 0.01f0, 20, 60, 2.5f0, 3.0f0, 0.05f0),
            ActuatorConfig(:dry_run, "mlban-http", 30, 0.98f0, 300.0, 3600.0, [CIDRRange("127.0.0.1/8")], 3600.0),
        )
        cfg = MLBanConfig(Dict(:http => sc), DaemonConfig(sock_path, joinpath(tmpdir, "cli.sqlite"), joinpath(tmpdir, "m"), 10.0))
        d = MLBanDaemon(cfg)
        start_daemon!(d)
        try
            buf = IOBuffer()
            err = IOBuffer()
            rc = run_cli(["--socket", sock_path, "ping"]; io=buf, err_io=err)
            @test rc == 0
            resp = JSON3.read(String(take!(buf)), Dict{String,Any})
            @test resp["ok"] == true && resp["pong"] == true

            rc2 = run_cli(["--socket", sock_path, "ban", "203.0.113.44", "--service", "http"]; io=buf, err_io=err)
            @test rc2 == 0
            resp2 = JSON3.read(String(take!(buf)), Dict{String,Any})
            @test resp2["ok"] == true && resp2["ip"] == "203.0.113.44"

            rc3 = run_cli(["--socket", sock_path, "unban", "203.0.113.44", "--service", "http"]; io=buf, err_io=err)
            @test rc3 == 0
            resp3 = JSON3.read(String(take!(buf)), Dict{String,Any})
            @test resp3["ok"] == true && resp3["feedback_recorded"] == 1

            # Transport error when socket does not exist -> exit code 2
            rc_err = run_cli(["--socket", joinpath(tmpdir, "missing.sock"), "ping"]; io=buf, err_io=err)
            @test rc_err == 2

            # Help -> exit code 0
            rc_help = run_cli(["--help"]; io=buf, err_io=err)
            @test rc_help == 0
        finally
            stop_daemon!(d)
        end
    finally
        rm(tmpdir; recursive=true, force=true)
    end
end
