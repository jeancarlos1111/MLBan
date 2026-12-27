module CLI

using Sockets
using JSON3

export parse_cli_args, send_socket_cmd, format_explain_report, run_cli

const DEFAULT_SOCKET_FALLBACK = "/tmp/mlban.sock"

function _usage_text()::String
    return """
    Usage: mlban [--socket PATH] <command> [args] [--service http|ssh|smtp|ftp|vpn|all] [--tenant ID]

    Commands:
      ping                              Check daemon liveness
      status [--service S] [--tenant T] Show global and per-service metrics
      recent [N] [--service S]          List last N ban/dry_ban decisions (default 20)
      explain <IP> [--service S] [--json]
                                        Forensic breakdown of IP (GeoIP, Threat Intel, features, scores, history)
      unban <IP> [--service S] [--global]
                                        Unban IP + grant immunity + record FP feedback
      notify-unban <IP> --service S     Internal hook invoked by fail2ban actionunban
      ban <IP> --service S [--global]   Manually ban IP + record TP feedback
      retrain [--service S] [--force]   Trigger hot-swap retraining (--force bypasses poison guard & resets anchor)
      intel-reload                      Reload GeoIP MMDB files and Threat Intel feeds
      alert-test                        Send a test alert to configured Telegram/Webhook channels
      crowdsec-status [--service S]     Verify CrowdSec LAPI connectivity, JWT auth & per-service remediation
      cluster-status                    Show multi-host cluster role, sync state, and connected nodes
      tenants                           List configured and persisted tenants
      plugins                           List community plugins and status
      plugins-reload                    Reload community plugins from disk
      audit-verify                      Verify enterprise SHA-256 audit log hash chain
      audit-recent [N] [--tenant T]     List last N immutable audit records
      metrics [--raw]                   Dump Prometheus metrics via Unix socket (--raw prints plain exposition text)
    """
end

"""
Parse CLI arguments into `(socket_path::String, payload::Dict{String,Any})`.
Throws `ArgumentError` on invalid or missing flags.
"""
function parse_cli_args(
    args::AbstractVector{<:AbstractString};
    default_socket::AbstractString=get(ENV, "MLBAN_SOCKET", DEFAULT_SOCKET_FALLBACK),
)::Tuple{String,Dict{String,Any}}
    sock_path = String(default_socket)
    service::Union{String,Nothing} = nothing
    tenant::Union{String,Nothing} = nothing
    force = false
    raw_out = false
    json_out = false
    global_flag = false
    positionals = String[]

    i = 1
    n = length(args)
    while i <= n
        tok = String(args[i])
        if tok == "-s" || tok == "--socket"
            i < n || throw(ArgumentError("Missing value for $tok"))
            sock_path = String(args[i + 1])
            i += 2
        elseif startswith(tok, "--socket=")
            sock_path = String(SubString(tok, 10))
            i += 1
        elseif tok == "-S" || tok == "--service"
            i < n || throw(ArgumentError("Missing value for $tok"))
            service = String(args[i + 1])
            i += 2
        elseif startswith(tok, "--service=")
            service = String(SubString(tok, 11))
            i += 1
        elseif tok == "-T" || tok == "--tenant"
            i < n || throw(ArgumentError("Missing value for $tok"))
            tenant = String(args[i + 1])
            i += 2
        elseif startswith(tok, "--tenant=")
            tenant = String(SubString(tok, 10))
            i += 1
        elseif tok == "-f" || tok == "--force"
            force = true
            i += 1
        elseif tok == "--raw"
            raw_out = true
            i += 1
        elseif tok == "--json"
            json_out = true
            i += 1
        elseif tok == "--global"
            global_flag = true
            i += 1
        elseif tok == "-h" || tok == "--help"
            throw(ArgumentError("help"))
        elseif startswith(tok, "-")
            throw(ArgumentError("Unknown option: $tok"))
        else
            push!(positionals, tok)
            i += 1
        end
    end

    isempty(positionals) && throw(ArgumentError("Missing command"))
    cmd = lowercase(positionals[1])
    if force && cmd != "retrain"
        throw(ArgumentError("'--force' is only supported with 'retrain'"))
    end
    if raw_out && cmd != "metrics"
        throw(ArgumentError("'--raw' is only supported with 'metrics'"))
    end
    if json_out && cmd != "explain"
        throw(ArgumentError("'--json' is only supported with 'explain'"))
    end
    if global_flag && !(cmd == "ban" || cmd == "unban")
        throw(ArgumentError("'--global' is only supported with 'ban' or 'unban'"))
    end
    payload = Dict{String,Any}("cmd" => cmd)

    if cmd == "ping" || cmd == "intel-reload" || cmd == "alert-test" || cmd == "cluster-status" ||
       cmd == "tenants" || cmd == "plugins" || cmd == "plugins-reload" || cmd == "audit-verify"
        return (sock_path, payload)
    elseif cmd == "audit-recent"
        lim = if length(positionals) >= 2
            v = tryparse(Int, positionals[2])
            v === nothing && throw(ArgumentError("Invalid limit for 'audit-recent': $(positionals[2])"))
            v
        else
            20
        end
        payload["limit"] = lim
        tenant !== nothing && (payload["tenant"] = tenant)
        return (sock_path, payload)
    elseif cmd == "metrics"
        raw_out && (payload["raw"] = true)
        return (sock_path, payload)
    elseif cmd == "status" || cmd == "crowdsec-status"
        payload["service"] = something(service, "all")
        tenant !== nothing && (payload["tenant"] = tenant)
        return (sock_path, payload)
    elseif cmd == "retrain"
        payload["service"] = something(service, "all")
        if force
            payload["force"] = true
        end
        return (sock_path, payload)
    elseif cmd == "recent"
        lim = if length(positionals) >= 2
            v = tryparse(Int, positionals[2])
            v === nothing && throw(ArgumentError("Invalid limit for 'recent': $(positionals[2])"))
            v
        else
            20
        end
        payload["limit"] = lim
        payload["service"] = something(service, "all")
        return (sock_path, payload)
    elseif cmd == "explain"
        length(positionals) >= 2 || throw(ArgumentError("'explain' requires an <IP> argument"))
        payload["ip"] = positionals[2]
        payload["service"] = something(service, "all")
        json_out && (payload["json"] = true)
        return (sock_path, payload)
    elseif cmd == "unban"
        length(positionals) >= 2 || throw(ArgumentError("'unban' requires an <IP> argument"))
        payload["ip"] = positionals[2]
        payload["service"] = something(service, "all")
        global_flag && (payload["global"] = true)
        return (sock_path, payload)
    elseif cmd == "notify-unban" || cmd == "ban"
        length(positionals) >= 2 || throw(ArgumentError("'$cmd' requires an <IP> argument"))
        (service === nothing || isempty(strip(service))) && throw(ArgumentError("'$cmd' requires --service <http|ssh|smtp|ftp|vpn>"))
        payload["ip"] = positionals[2]
        payload["service"] = service
        tenant !== nothing && (payload["tenant"] = tenant)
        global_flag && (payload["global"] = true)
        return (sock_path, payload)
    else
        throw(ArgumentError("Unknown command: $cmd"))
    end
end

"""
Send a JSON command to the MLBan daemon over Unix Domain Socket and return parsed Dict.
"""
function send_socket_cmd(sock_path::AbstractString, payload::Dict{String,Any}; timeout_sec::Float64=10.0)::Dict{String,Any}
    body = JSON3.write(payload) * "\n"
    sock = connect(sock_path)
    try
        timed_out = Ref(false)
        done = Ref(false)
        @async begin
            sleep(timeout_sec)
            if !done[]
                timed_out[] = true
                try
                    close(sock)
                catch
                end
            end
        end
        # Base.PipeEndpoint writes directly via libuv; avoid redundant flush() racing with peer close()
        write(sock, body)
        line = readline(sock)
        done[] = true
        if timed_out[]
            return Dict{String,Any}("ok" => false, "error" => "timed out")
        end
        isempty(strip(line)) && return Dict{String,Any}("ok" => false, "error" => "empty response")
        return JSON3.read(line, Dict{String,Any})
    finally
        try
            close(sock)
        catch
        end
    end
end

"""
Render a concise human-readable forensic report for `mlban explain <IP>`.
"""
function format_explain_report(resp::AbstractDict)::String
    io = IOBuffer()
    ip = get(resp, "ip", "?")
    subnet = get(resp, "subnet", "")
    println(io, "=== MLBan Forensic Explain: $(ip) (subnet: $(isempty(subnet) ? "-" : subnet)) ===")

    intel = get(resp, "intel", Dict{String,Any}())
    country = get(intel, "country", "")
    asn = get(intel, "asn", 0)
    as_org = get(intel, "as_org", "")
    feeds = get(intel, "feeds", Any[])
    pmode = get(intel, "policy_mode", "disabled")
    boost = get(intel, "score_boost", 0.0)
    fban = get(intel, "force_ban", false)
    geo_s = isempty(country) ? "-" : country
    asn_s = asn > 0 ? "AS$(asn)" * (isempty(as_org) ? "" : " ($(as_org))") : "-"
    feeds_s = isempty(feeds) ? "none" : join(string.(feeds), ", ")
    println(io, "GeoIP / Intel : country=$(geo_s) | asn=$(asn_s) | feeds=$(feeds_s) | mode=$(pmode) | boost=$(boost) | force_ban=$(fban)")

    svcs = get(resp, "services", Dict{String,Any}())
    for svc_name in sort(collect(keys(svcs)))
        s = svcs[svc_name]
        println(io, "\n--- Service: $(uppercase(string(svc_name))) (engine=$(get(s, "engine_mode", "?"))) ---")
        act = get(s, "actuator", Dict{String,Any}())
        amode = string(get(act, "mode", "?"))
        cs_part = if amode in ("crowdsec", "both") || get(act, "crowdsec_tracked", false) == true
            " cs_type=$(get(act, "crowdsec_decision_type", "ban")) cs_tracked=$(get(act, "crowdsec_tracked", false))"
        else
            ""
        end
        println(io, "  Actuator    : jail=$(get(act, "jail_name", "?")) mode=$(amode)$(cs_part) whitelisted=$(get(act, "whitelisted", false)) banned=$(get(act, "currently_banned", false)) ($(get(act, "ban_remaining_sec", 0.0))s) immune=$(get(act, "immune", false)) ($(get(act, "immunity_remaining_sec", 0.0))s)")
        win = get(s, "window", Dict{String,Any}())
        println(io, "  Window      : events=$(get(win, "events_in_window", 0))/$(get(win, "min_requests_to_score", 0)) last_seen_ago=$(something(get(win, "last_seen_ago_sec", nothing), "-"))s")

        live = get(s, "live_evaluation", nothing)
        if live isa AbstractDict
            sc = get(live, "scores", Dict{String,Any}())
            println(io, "  Live Eval   : would=$(get(live, "would_action", "?")) member=$(get(live, "winning_member", "?")) final=$(get(sc, "final", "-")) (thr=$(get(sc, "threshold", "-"))) [if=$(get(sc, "if", "-")), sup=$(something(get(sc, "supervised", nothing), "-")), seq=$(something(get(sc, "sequence", nothing), "-")), robust=$(get(sc, "robust", "-")), subnet=$(get(sc, "subnet", "-")), boost=$(get(sc, "intel_boost", 0.0))]")
            topf = get(live, "top_features", Any[])
            if !isempty(topf)
                println(io, "  Top Signals : ", join(string.(topf), ", "))
            end
        else
            println(io, "  Live Eval   : insufficient events in active sliding window")
        end

        sub = get(s, "subnet_signals", Dict{String,Any}())
        println(io, "  Subnet      : bad_ips=$(get(sub, "bad_ips", 0))/$(get(sub, "tau_ips", 0)) bad_events=$(get(sub, "bad_events", 0))/$(get(sub, "tau_events", 0)) distinct_ips=$(get(sub, "distinct_ips", 0))")

        hist = get(s, "history", Dict{String,Any}())
        decs = get(hist, "decisions", Any[])
        println(io, "  History     : decisions=$(length(decs)) feedback_tp=$(get(hist, "feedback_tp", 0)) feedback_fp=$(get(hist, "feedback_fp", 0))")
        for d in decs[1:min(3, length(decs))]
            println(io, "    - #$(get(d, "id", "?")) action=$(get(d, "action", "?")) member=$(get(d, "member", "?")) score=$(get(d, "score_final", "-")) reason=$(get(d, "reason", ""))")
        end
    end
    return String(take!(io))
end

"""
Pure-Julia CLI entrypoint (depends ONLY on Sockets + JSON3; never loads EvoTrees/SQLite).
Returns POSIX exit code (`0` on ok, `1` on command error, `2` on transport error).
"""
function run_cli(args::AbstractVector{<:AbstractString}=ARGS; io::IO=stdout, err_io::IO=stderr)::Int
    sock_path, payload = try
        parse_cli_args(args)
    catch e
        msg = e isa ArgumentError ? e.msg : sprint(showerror, e)
        if msg == "help"
            println(io, _usage_text())
            return 0
        end
        println(err_io, "Error: ", msg)
        println(err_io, _usage_text())
        return 1
    end

    resp = try
        send_socket_cmd(sock_path, payload)
    catch e
        println(err_io, JSON3.write(Dict("ok" => false, "error" => sprint(showerror, e))))
        return 2
    end

    if get(payload, "cmd", "") == "metrics" && get(payload, "raw", false) == true && get(resp, "ok", false) == true
        print(io, get(resp, "body", ""))
        return 0
    end

    if get(payload, "cmd", "") == "explain" && get(payload, "json", false) != true && get(resp, "ok", false) == true
        print(io, format_explain_report(resp))
        return 0
    end

    JSON3.pretty(io, resp)
    println(io)
    return get(resp, "ok", false) == true ? 0 : 1
end

end # module CLI
