# Precompilation execution workload for PackageCompiler.jl
# Exercises BOTH daemon (HTTP/SSH/SMTP parsing, IsolationForest, EvoTrees, SQLite, ControlSocket)
# and CLI (`MLBan.run_cli` over a real Unix Domain Socket) so zero JIT occurs at runtime.

using Dates
using Random
using Sockets
using MLBan

tmpdir = mktempdir()
try
    sock_path = joinpath(tmpdir, "pc.sock")
    db_path = joinpath(tmpdir, "pc.sqlite")
    model_dir = joinpath(tmpdir, "models")
    prom_path = joinpath(tmpdir, "mlban.prom")
    log_http = joinpath(tmpdir, "access.log")
    log_ssh  = joinpath(tmpdir, "auth.log")
    log_smtp = joinpath(tmpdir, "mail.log")
    log_ftp  = joinpath(tmpdir, "vsftpd.log")
    touch(log_http); touch(log_ssh); touch(log_smtp); touch(log_ftp)

    def = MLBan.default_config()
    svcs = Dict{Symbol,MLBan.ServiceConfig}(
        :http => MLBan.ServiceConfig(:http, true, [log_http], String[], String[], :auto, 50, false, def.services[:http].windows, def.services[:http].ml, def.services[:http].actuator),
        :ssh  => MLBan.ServiceConfig(:ssh,  true, [log_ssh],  String[], String[], :syslog_ssh, 50, false, def.services[:ssh].windows, def.services[:ssh].ml, def.services[:ssh].actuator),
        :smtp => MLBan.ServiceConfig(:smtp, true, [log_smtp], String[], String[], :syslog_smtp, 50, false, def.services[:smtp].windows, def.services[:smtp].ml, def.services[:smtp].actuator),
        :ftp  => MLBan.ServiceConfig(:ftp,  true, [log_ftp],  String[], String[], :syslog_ftp, 50, false, def.services[:ftp].windows, def.services[:ftp].ml, def.services[:ftp].actuator),
    )
    mcfg = MLBan.Config.MetricsConfig(true, "127.0.0.1", 19108, prom_path, true, true)
    cfg = MLBan.MLBanConfig(svcs, MLBan.Config.DaemonConfig(sock_path, db_path, model_dir, 30.0), mcfg)

    # 1. Exercise TOML config loader
    MLBan.load_config(joinpath(@__DIR__, "..", "config", "mlban.toml"))

    # 2. Exercise daemon + real Unix socket + Prometheus HTTP + all CLI commands
    d = MLBan.MLBanDaemon(cfg)
    MLBan.start_daemon!(d)
    try
        for cmd_args in (
            ["--socket", sock_path, "ping"],
            ["--socket", sock_path, "status"],
            ["--socket", sock_path, "status", "--service", "ssh"],
            ["--socket", sock_path, "recent", "5"],
            ["--socket", sock_path, "explain", "203.0.113.10"],
            ["--socket", sock_path, "explain", "203.0.113.10", "--json"],
            ["--socket", sock_path, "ban", "203.0.113.10", "--service", "http"],
            ["--socket", sock_path, "unban", "203.0.113.10", "--service", "http"],
            ["--socket", sock_path, "notify-unban", "203.0.113.10", "--service", "http"],
            ["--socket", sock_path, "retrain", "--service", "http"],
            ["--socket", sock_path, "intel-reload"],
            ["--socket", sock_path, "alert-test"],
            ["--socket", sock_path, "crowdsec-status"],
            ["--socket", sock_path, "metrics"],
            ["--socket", sock_path, "metrics", "--raw"],
        )
            MLBan.run_cli(cmd_args; io=devnull, err_io=devnull)
        end

        for path in ("/healthz", "/metrics")
            try
                s = connect("127.0.0.1", 19108)
                write(s, "GET $path HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                flush(s)
                read(s, String)
                close(s)
            catch
            end
        end

        # 3. Exercise HTTP/SSH/SMTP log ingestion + HybridEngine + EvoTrees training & inference
        ts_clf = Dates.format(now(UTC), "dd/uuu/yyyy:HH:MM:SS") * " +0000"
        ts_iso = Dates.format(now(UTC), "yyyy-mm-ddTHH:MM:SS") * "Z"
        for i in 1:20
            MLBan.process_log_line!(d, :http, """198.51.100.1 - - [$ts_clf] "GET /page/$i HTTP/1.1" 200 2048 "-" "Mozilla/5.0" 0.015""")
            MLBan.process_log_line!(d, :ssh,  """$ts_iso srv sshd[10]: Accepted publickey for dev from 198.51.100.2 port $(50000+i) ssh2""")
            MLBan.process_log_line!(d, :smtp, """$ts_iso mx dovecot[20]: imap-login: Login: user=<u@example.com>, method=PLAIN, rip=198.51.100.3, lip=10.0.0.1""")
            MLBan.process_log_line!(d, :ftp,  """$ts_iso ftp vsftpd[30]: [alice] OK LOGIN: Client "::ffff:198.51.100.4\"""" )
        end

        rng = MersenneTwister(1)
        normal = [ntuple(_ -> Float32(0.1 + 0.1 * rand(rng)), MLBan.Types.NUM_FEATURES) for _ in 1:40]
        fb = Tuple{MLBan.Types.FeatureVector,Int,Bool,Float64}[]
        for _ in 1:25
            push!(fb, (ntuple(_ -> Float32(0.1 * rand(rng)), MLBan.Types.NUM_FEATURES), 0, true, 1.0))
            push!(fb, (ntuple(_ -> Float32(0.9 + 0.1 * rand(rng)), MLBan.Types.NUM_FEATURES), 1, false, 1.0))
        end
        det = MLBan.HybridEngine.HybridDetector(MLBan.Config.MLConfig(0.9f0, 5, 20, 32, 64, 0.01f0, 20, 60, 2.5f0, 3.0f0, 0.05f0); service=:http)
        MLBan.HybridEngine.fit_cold_start!(det, normal)
        MLBan.HybridEngine.retrain_hybrid!(det, fb; extra_normal=normal)
        MLBan.HybridEngine.evaluate_ip!(det, "203.0.113.99", normal[1], time())
    finally
        MLBan.stop_daemon!(d)
    end
finally
    rm(tmpdir; recursive=true, force=true)
end
