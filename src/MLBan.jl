module MLBan

using PrecompileTools

include("Types.jl")
include("GeoIP.jl")
include("ThreatIntel.jl")
include("Alerts.jl")
include("CrowdSec.jl")
include("Config.jl")
include("Tailer.jl")
include("Parser.jl")
include("Features.jl")
include("SubnetAggregator.jl")
include("Models/TrainingBuffer.jl")
include("Models/IsolationForest.jl")
include("Models/SupervisedModel.jl")
include("Models/SequenceModel.jl")
include("Models/RobustDetector.jl")
include("Models/SubnetDetector.jl")
include("Models/HybridEngine.jl")
include("Storage.jl")
include("Actuator.jl")
include("ControlSocket.jl")
include("Metrics.jl")
include("Cluster.jl")
include("Audit.jl")
include("Plugins.jl")
include("RestAPI.jl")
include("WebUI.jl")
include("Daemon.jl")
include("CLI.jl")

using .Types
using .GeoIP
using .ThreatIntel
using .Alerts
using .CrowdSec
using .Config
using .Tailer
using .Parser
using .Features
using .SubnetAggregator
using .TrainingBuffer
using .IsolationForest
using .SupervisedModel
using .SequenceModel
using .RobustDetector
using .SubnetDetector
using .HybridEngine
using .Storage
using .Actuator
using .ControlSocket
using .Metrics
using .Cluster
using .Audit
using .Plugins
using .RestAPI
using .WebUI
using .Daemon
using .CLI

export Types, GeoIP, ThreatIntel, Alerts, CrowdSec, Config, Tailer, Parser, Features, SubnetAggregator, TrainingBuffer,
       IsolationForest, SupervisedModel, SequenceModel, RobustDetector, SubnetDetector, HybridEngine, Storage, Actuator,
       ControlSocket, Metrics, Cluster, Audit, Plugins, RestAPI, WebUI, Daemon, CLI,
       MLBanConfig, ServiceConfig, CrowdSecConfig, ClusterConfig, WebUIConfig,
       TenantConfig, APIKeyConfig, EnterpriseConfig, PluginsConfig,
       load_config, default_config, default_service_config, enabled_services,
       ServicePipeline, MLBanDaemon, start_daemon!, stop_daemon!, process_log_line!,
       run_cli, run_daemon

function _default_config_path()::String
    env_cfg = get(ENV, "MLBAN_CONFIG", "")
    !isempty(env_cfg) && return env_cfg
    isfile("/etc/mlban/mlban.toml") && return "/etc/mlban/mlban.toml"
    rel_cfg = joinpath(dirname(Sys.BINDIR), "config", "mlban.toml")
    isfile(rel_cfg) && return rel_cfg
    return joinpath(@__DIR__, "..", "config", "mlban.toml")
end

"""
Pure-Julia daemon entrypoint (`mlband`). Blocks until SIGINT/SIGTERM.
"""
function run_daemon(args::AbstractVector{<:AbstractString}=ARGS)::Int
    cfg_path = _default_config_path()
    i = 1
    while i <= length(args)
        tok = String(args[i])
        if (tok == "-c" || tok == "--config") && i < length(args)
            cfg_path = String(args[i + 1])
            i += 2
        elseif startswith(tok, "--config=")
            cfg_path = String(SubString(tok, 10))
            i += 1
        elseif !startswith(tok, "-") && i == 1
            cfg_path = tok
            i += 1
        else
            i += 1
        end
    end

    cfg = load_config(cfg_path)
    daemon = MLBanDaemon(cfg)
    start_daemon!(daemon)
    try
        while daemon.running[]
            sleep(0.5)
        end
    catch e
        if !(e isa InterruptException)
            rethrow(e)
        end
    finally
        stop_daemon!(daemon)
    end
    return 0
end

"""
Entrypoint for `PackageCompiler.create_app` CLI executable (`bin/mlban`).
Also dispatches to daemon mode if first arg is `--daemon`.
"""
function julia_main()::Cint
    if !isempty(ARGS) && ARGS[1] == "--daemon"
        return Cint(run_daemon(ARGS[2:end]))
    end
    return Cint(run_cli(ARGS))
end

"""
Entrypoint for `PackageCompiler.create_app` daemon executable (`bin/mlband`).
"""
function julia_main_daemon()::Cint
    return Cint(run_daemon(ARGS))
end

@setup_workload begin
    using JSON3
    http_line = """203.0.113.10 - - [12/Dec/2026:21:45:59 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0" 0.012"""
    ssh_line  = """2026-12-13T09:15:46Z host sshd[100]: Failed password for invalid user admin from 203.0.113.20 port 44122 ssh2"""
    smtp_line = """2026-12-13T09:15:46Z host postfix/smtpd[200]: warning: unknown[203.0.113.30]: SASL LOGIN authentication failed: UGFzc3dvcmQ6"""
    ftp_line  = """Sun Dec 13 09:15:46 2026 [pid 300] [admin] FAIL LOGIN: Client "::ffff:203.0.113.40\""""
    vpn_line  = """2026-12-13T09:15:46Z host kernel: [1234.56] wireguard: wg0: Invalid handshake initiation from 203.0.113.50:51820"""
    def = default_config()
    @compile_workload begin
        e_http, _ = parse_service_line(http_line; format=:combined)
        e_ssh, _  = parse_service_line(ssh_line; format=:syslog_ssh)
        e_smtp, _ = parse_service_line(smtp_line; format=:syslog_smtp)
        e_ftp, _  = parse_service_line(ftp_line; format=:syslog_ftp)
        e_vpn, _  = parse_service_line(vpn_line; format=:syslog_vpn)

        if e_http !== nothing
            st_h = SlidingWindowStore(def.services[:http].windows; service=:http)
            for i in 1:16
                eh = LogEntry(e_http.ip, e_http.timestamp + i * 0.2, e_http.method, e_http.path, e_http.query_length, e_http.status, e_http.bytes_sent, e_http.request_time_ms, e_http.user_agent_hash, e_http.has_user_agent)
                ingest!(st_h, eh, 15)
            end
            fv = extract_features(st_h, e_http.ip, e_http.timestamp + 4.0)
            if fv !== nothing
                if_m = fit_isolation_forest([fv for _ in 1:16]; service=:http, n_trees=16, sample_size=16)
                anomaly_score(if_m, fv)
            end
        end

        if e_ssh !== nothing
            st_s = SlidingWindowStore(def.services[:ssh].windows; service=:ssh)
            for i in 1:6
                es = SSHEvent(e_ssh.ip, e_ssh.timestamp + i * 5.0, e_ssh.kind, e_ssh.user_hash, e_ssh.has_user, e_ssh.is_root, e_ssh.src_port)
                ingest!(st_s, es, 5)
            end
            extract_features(st_s, e_ssh.ip, e_ssh.timestamp + 35.0)
        end

        if e_smtp !== nothing
            st_m = SlidingWindowStore(def.services[:smtp].windows; service=:smtp)
            for i in 1:6
                em = SMTPEvent(e_smtp.ip, e_smtp.timestamp + i * 5.0, e_smtp.daemon, e_smtp.kind, e_smtp.account_hash, e_smtp.has_account)
                ingest!(st_m, em, 5)
            end
            extract_features(st_m, e_smtp.ip, e_smtp.timestamp + 35.0)
        end

        if e_ftp !== nothing
            st_f = SlidingWindowStore(def.services[:ftp].windows; service=:ftp)
            for i in 1:6
                ef = FTPEvent(e_ftp.ip, e_ftp.timestamp + i * 5.0, e_ftp.daemon, e_ftp.kind, e_ftp.user_hash, e_ftp.has_user, e_ftp.is_priv_or_anon, e_ftp.src_port)
                ingest!(st_f, ef, 5)
            end
            extract_features(st_f, e_ftp.ip, e_ftp.timestamp + 35.0)
        end

        if e_vpn !== nothing
            st_v = SlidingWindowStore(def.services[:vpn].windows; service=:vpn)
            for i in 1:6
                ev = VPNEvent(e_vpn.ip, e_vpn.timestamp + i * 5.0, e_vpn.engine, e_vpn.kind, e_vpn.peer_hash, e_vpn.has_peer, e_vpn.src_port, e_vpn.is_tcp)
                ingest!(st_v, ev, 5)
            end
            extract_features(st_v, e_vpn.ip, e_vpn.timestamp + 35.0)
            sbuf = zeros(Float32, Types.SEQ_DIM, 16)
            sl = extract_event_sequence!(sbuf, st_v, e_vpn.ip, e_vpn.timestamp + 35.0, 16)
            if sl >= 4
                s_neg = [zeros(Float32, Types.SEQ_DIM, 8) for _ in 1:4]
                s_pos = SequenceModel.synthetic_attack_sequences(:vpn, 8; n_per_pattern=2)
                s_all = vcat(s_neg, s_pos)
                s_lbl = vcat(zeros(Float32, length(s_neg)), ones(Float32, length(s_pos)))
                s_wts = ones(Float32, length(s_all))
                sm = SequenceModel.fit_sequence_model(s_all, s_lbl, s_wts; arch=:gru, hidden_dim=8, max_seq_len=16, epochs=2)
                sc = SequenceModel.SequenceScratch(8, 16)
                SequenceModel.predict_sequence_prob!(sm, sbuf, sl, sc)
            end
        end

        # Precompile ControlSocket JSON + CLI arg parsing + multi-service command dispatch
        req = JSON3.read("""{"cmd":"ping"}""", Dict{String,Any})
        JSON3.write(Dict{String,Any}("ok" => true, "pong" => true, "req" => req))
        JSON3.pretty(devnull, Dict{String,Any}("ok" => true, "pong" => true))
        CLI.parse_cli_args(["status", "--service", "ssh"])
        CLI.parse_cli_args(["explain", "203.0.113.1", "--service", "vpn"])
        CLI.parse_cli_args(["unban", "203.0.113.1", "--service", "ssh"])
        CLI.parse_cli_args(["notify-unban", "203.0.113.1", "--service", "smtp"])
        CLI.parse_cli_args(["intel-reload"])
        CLI.parse_cli_args(["alert-test"])
        CLI.parse_cli_args(["crowdsec-status"])
        CLI.parse_cli_args(["cluster-status"])
        CLI.parse_cli_args(["tenants"])
        CLI.parse_cli_args(["plugins"])
        CLI.parse_cli_args(["audit-verify"])
        RestAPI.build_openapi_spec()

        pc_svcs = Dict{Symbol,ServiceConfig}()
        for s in (:http, :ssh, :smtp, :ftp, :vpn)
            sc = def.services[s]
            pc_svcs[s] = ServiceConfig(s, true, String[], String[], String[], sc.format, 100, true, sc.windows, sc.ml, sc.actuator)
        end
        pc_cfg = MLBanConfig(pc_svcs, DaemonConfig("/tmp/mlban_pc.sock", ":memory:", "/tmp/mlban_pc_models", 30.0))
        d = MLBanDaemon(pc_cfg)
        handle_control_command!(d, Dict{String,Any}("cmd" => "ping"))
        handle_control_command!(d, Dict{String,Any}("cmd" => "status"))
        handle_control_command!(d, Dict{String,Any}("cmd" => "cluster-status"))
        handle_control_command!(d, Dict{String,Any}("cmd" => "recent", "limit" => 5))
        handle_control_command!(d, Dict{String,Any}("cmd" => "explain", "ip" => "203.0.113.1"))
        handle_control_command!(d, Dict{String,Any}("cmd" => "ban", "service" => "ssh", "ip" => "203.0.113.1"))
        handle_control_command!(d, Dict{String,Any}("cmd" => "unban", "service" => "ssh", "ip" => "203.0.113.1"))
        handle_control_command!(d, Dict{String,Any}("cmd" => "notify-unban", "service" => "ssh", "ip" => "203.0.113.1"))
        Storage.close_store!(d.storage)
    end
end

end # module MLBan
