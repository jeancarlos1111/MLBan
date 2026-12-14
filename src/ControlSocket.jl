module ControlSocket

using Sockets
using JSON3
using Logging

export ControlServer, start_control_server!, stop_control_server!

mutable struct ControlServer
    socket_path::String
    server::Union{Sockets.PipeServer,Nothing}
    running::Ref{Bool}
    task::Union{Task,Nothing}
end

function ControlServer(socket_path::AbstractString)
    return ControlServer(String(socket_path), nothing, Ref(false), nothing)
end

function _handle_client(sock::IO, handler::Function)
    try
        line = readline(sock)
        isempty(strip(line)) && return
        req = try
            JSON3.read(line, Dict{String,Any})
        catch e
            write(sock, JSON3.write(Dict("ok" => false, "error" => "invalid JSON: $(sprint(showerror, e))")) * "\n")
            flush(sock)
            return
        end
        resp = try
            handler(req)
        catch e
            Dict{String,Any}("ok" => false, "error" => sprint(showerror, e))
        end
        write(sock, JSON3.write(resp) * "\n")
        flush(sock)
    catch e
        @debug "ControlSocket client error" exception=e
    finally
        try
            close(sock)
        catch
        end
    end
end

function start_control_server!(srv::ControlServer, handler::Function)
    dir = dirname(abspath(srv.socket_path))
    mkpath(dir)
    if ispath(srv.socket_path)
        rm(srv.socket_path; force=true)
    end
    srv.server = listen(srv.socket_path)
    # Restrict socket permissions to owner/group
    try
        chmod(srv.socket_path, 0o660)
    catch
    end
    srv.running[] = true
    srv.task = @async begin
        while srv.running[]
            client = try
                accept(srv.server)
            catch e
                srv.running[] && @debug "ControlSocket accept interrupted" exception=e
                break
            end
            @async _handle_client(client, handler)
        end
    end
    return srv
end

function stop_control_server!(srv::ControlServer)
    srv.running[] = false
    if srv.server !== nothing
        try
            close(srv.server)
        catch
        end
        srv.server = nothing
    end
    if ispath(srv.socket_path)
        try
            rm(srv.socket_path; force=true)
        catch
        end
    end
end

end # module ControlSocket
