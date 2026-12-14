module CLI

using Sockets
using JSON3

export parse_cli_args, send_socket_cmd, run_cli

const DEFAULT_SOCKET_FALLBACK = "/tmp/mlban.sock"

function _usage_text()::String
    return """
    Usage: mlban [--socket PATH] <command> [args] [--service http|ssh|smtp|all]

    Commands:
      ping                              Check daemon liveness
      status [--service S]              Show global and per-service metrics
      recent [N] [--service S]          List last N ban/dry_ban decisions (default 20)
      unban <IP> [--service S]          Unban IP + grant immunity + record FP feedback
      notify-unban <IP> --service S     Internal hook invoked by fail2ban actionunban
      ban <IP> --service S              Manually ban IP + record TP feedback
      retrain [--service S] [--force]   Trigger hot-swap retraining (--force bypasses poison guard & resets anchor)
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
    force = false
    raw_out = false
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
        elseif tok == "-f" || tok == "--force"
            force = true
            i += 1
        elseif tok == "--raw"
            raw_out = true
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
    payload = Dict{String,Any}("cmd" => cmd)

    if cmd == "ping"
        return (sock_path, payload)
    elseif cmd == "metrics"
        raw_out && (payload["raw"] = true)
        return (sock_path, payload)
    elseif cmd == "status"
        payload["service"] = something(service, "all")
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
    elseif cmd == "unban"
        length(positionals) >= 2 || throw(ArgumentError("'unban' requires an <IP> argument"))
        payload["ip"] = positionals[2]
        payload["service"] = something(service, "all")
        return (sock_path, payload)
    elseif cmd == "notify-unban" || cmd == "ban"
        length(positionals) >= 2 || throw(ArgumentError("'$cmd' requires an <IP> argument"))
        (service === nothing || isempty(strip(service))) && throw(ArgumentError("'$cmd' requires --service <http|ssh|smtp>"))
        payload["ip"] = positionals[2]
        payload["service"] = service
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

    JSON3.pretty(io, resp)
    println(io)
    return get(resp, "ok", false) == true ? 0 : 1
end

end # module CLI
