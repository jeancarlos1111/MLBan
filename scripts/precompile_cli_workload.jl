# Lightweight PackageCompiler workload for the CLI-only sysimage (`build/mlban_cli_sysimage.so`).
# Exercises ONLY Sockets + JSON3 + src/CLI.jl over a temporary Unix Domain Socket (~30-45s build).

using Sockets
using JSON3

include(joinpath(@__DIR__, "..", "src", "CLI.jl"))

tmpdir = mktempdir()
try
    sock_path = joinpath(tmpdir, "cli_pc.sock")
    srv = listen(sock_path)
    running = Ref(true)
    tsk = @async begin
        while running[]
            client = try
                accept(srv)
            catch
                break
            end
            try
                line = readline(client)
                req = JSON3.read(line, Dict{String,Any})
                write(client, JSON3.write(Dict{String,Any}("ok" => true, "cmd" => get(req, "cmd", ""))) * "\n")
                flush(client)
            catch
            finally
                close(client)
            end
        end
    end

    for args in (
        ["--socket", sock_path, "ping"],
        ["--socket", sock_path, "status", "--service", "ssh"],
        ["--socket", sock_path, "recent", "10", "--service", "smtp"],
        ["--socket", sock_path, "explain", "203.0.113.10"],
        ["--socket", sock_path, "explain", "203.0.113.10", "--json"],
        ["--socket", sock_path, "ban", "203.0.113.10", "--service", "http"],
        ["--socket", sock_path, "unban", "203.0.113.10", "--service", "http"],
        ["--socket", sock_path, "notify-unban", "203.0.113.10", "--service", "ssh"],
        ["--socket", sock_path, "retrain", "--service", "all"],
        ["--socket", sock_path, "intel-reload"],
        ["--socket", sock_path, "alert-test"],
        ["--socket", sock_path, "crowdsec-status"],
    )
        CLI.run_cli(args; io=devnull, err_io=devnull)
    end

    running[] = false
    close(srv)
    try; wait(tsk); catch; end
finally
    rm(tmpdir; recursive=true, force=true)
end
