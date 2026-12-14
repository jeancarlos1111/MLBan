using Test
using Dates
using Sockets
using JSON3
using MLBan.Types
using MLBan.Config
using MLBan.Metrics
using MLBan.Daemon
using MLBan.CLI

function _http_get_raw(port::Int, path::AbstractString; method::AbstractString="GET")::Tuple{Int,String}
    sock = connect(ip"127.0.0.1", port)
    try
        write(sock, "$(method) $(path) HTTP/1.1\r\nHost: 127.0.0.1:$(port)\r\nConnection: close\r\n\r\n")
        flush(sock)
        raw = read(sock, String)
        parts = split(raw, "\r\n\r\n"; limit=2)
        hdrs = parts[1]
        body = length(parts) == 2 ? parts[2] : ""
        first_line = first(split(hdrs, "\r\n"))
        code = parse(Int, split(first_line)[2])
        return (code, body)
    finally
        try
            close(sock)
        catch
        end
    end
end

@testset "Prometheus.jl Monitoring, System Metrics & HTTP Exporter (M1–M4)" begin
    tmpdir = mktempdir()
    try
        sock_path = joinpath(tmpdir, "metrics.sock")
        db_path = joinpath(tmpdir, "metrics.sqlite")
        model_dir = joinpath(tmpdir, "models")
        log_path = joinpath(tmpdir, "access.log")
        prom_path = joinpath(tmpdir, "mlban.prom")
        touch(log_path)

        sc = ServiceConfig(
            :http, true, [log_path], String[], String[], :combined, 50, true,
            WindowsConfig(10.0, 60.0, 300.0, 600.0, 0.1, 256),
            MLConfig(0.90f0, 5, 20, 32, 64, 0.01f0, 10, 60, 2.5f0, 3.0f0, 0.05f0),
            ActuatorConfig(:dry_run, "mlban-http", 30, 0.98f0, 300.0, 3600.0, [CIDRRange("127.0.0.1/8")], 3600.0),
        )
        mcfg = MetricsConfig(true, "127.0.0.1", 0, prom_path, true, true) # port=0 -> OS ephemeral port
        cfg = MLBanConfig(Dict(:http => sc), DaemonConfig(sock_path, db_path, model_dir, 1.0), mcfg)

        d = MLBanDaemon(cfg)
        start_daemon!(d)
        try
            port = d.metrics.bound_port
            @test port > 0

            # Process some valid & invalid HTTP lines + manual ban/unban
            dt = DateTime(2026, 12, 13, 12, 0, 0)
            for i in 1:12
                line = make_combined_line("198.51.100.$(mod1(i, 4))", dt + Second(i))
                process_log_line!(d, :http, line)
            end
            process_log_line!(d, :http, "malformed garbage line")
            handle_control_command!(d, Dict{String,Any}("cmd" => "ban", "service" => "http", "ip" => "203.0.113.55"))
            handle_control_command!(d, Dict{String,Any}("cmd" => "unban", "service" => "http", "ip" => "203.0.113.55"))

            # M3: Live HTTP /healthz, /metrics, 404, 405
            code_hz, body_hz = _http_get_raw(port, "/healthz")
            @test code_hz == 200
            @test JSON3.read(body_hz, Dict{String,Any})["ok"] == true

            code_404, _ = _http_get_raw(port, "/does-not-exist")
            @test code_404 == 404

            code_405, _ = _http_get_raw(port, "/metrics"; method="POST")
            @test code_405 == 405

            code_m, body_m = _http_get_raw(port, "/metrics")
            @test code_m == 200

            # M1: Verify Prometheus exposition contains system, runtime, ML, anti-poisoning & actuator metrics
            @test occursin("mlban_up 1", body_m)
            @test occursin("mlban_uptime_seconds", body_m)
            @test occursin("mlban_sys_total_memory_bytes", body_m)
            @test occursin("mlban_sys_free_memory_bytes", body_m)
            @test occursin("mlban_sys_loadavg_1m", body_m)
            @test occursin("mlban_sqlite_size_bytes", body_m)
            @test occursin("mlban_lines_processed_total{service=\"http\"} 12", body_m)
            @test occursin("mlban_parse_errors_total{service=\"http\"} 1", body_m)
            @test occursin("mlban_evaluation_duration_seconds_bucket", body_m)
            @test occursin("mlban_anomaly_score_bucket", body_m)
            @test occursin("mlban_ensemble_bans_total{service=\"http\",member=\"manual\"} 1", body_m)
            @test occursin("mlban_unbans_total{service=\"http\",source=\"admin\"} 1", body_m)
            @test occursin("mlban_normal_buffer_samples", body_m)
            # Runtime collectors (Linux Docker has both ProcessCollector & GCCollector)
            @test occursin("julia_gc_", body_m) || occursin("process_", body_m)

            # M4: CLI `mlban metrics --raw` & textfile exporter
            s_cli, p_cli = parse_cli_args(["--socket", sock_path, "metrics", "--raw"])
            @test s_cli == sock_path && p_cli["cmd"] == "metrics" && p_cli["raw"] == true
            @test_throws ArgumentError parse_cli_args(["status", "--raw"])

            out_buf = IOBuffer()
            err_buf = IOBuffer()
            rc = run_cli(["--socket", sock_path, "metrics", "--raw"]; io=out_buf, err_io=err_buf)
            @test rc == 0
            cli_prom = String(take!(out_buf))
            @test occursin("mlban_lines_processed_total{service=\"http\"} 12", cli_prom)

            # Wait for GC tick to flush textfile atomically
            wait_until(() -> isfile(prom_path) && filesize(prom_path) > 100; timeout=5.0, msg="textfile .prom not written")
            @test occursin("mlban_up 1", read(prom_path, String))

            # M2: Registry isolation — a second daemon instance has independent zero counters
            d2 = MLBanDaemon(MLBanConfig(Dict(:http => sc), DaemonConfig(joinpath(tmpdir, "s2.sock"), ":memory:", joinpath(tmpdir, "m2"), 10.0)))
            try
                resp2 = handle_control_command!(d2, Dict{String,Any}("cmd" => "metrics"))
                @test resp2["ok"] == true
                @test occursin("mlban_lines_processed_total{service=\"http\"} 0", resp2["body"])
            finally
                stop_daemon!(d2)
            end
        finally
            stop_daemon!(d)
        end
    finally
        rm(tmpdir; recursive=true, force=true)
    end
end
