module Tailer

using FileWatching

export LogTailer, tail_loop!, read_new_lines!,
       JournalTailer, journal_loop!, stop_journal_tailer!, build_journalctl_cmd

"""
Streaming log reader with rotation/truncation detection (tail -F semantics).
"""
mutable struct LogTailer
    path::String
    io::Union{IOStream,Nothing}
    inode::UInt64
    offset::Int64
    partial::String
    poll_interval_sec::Float64
    start_at_end::Bool
end

function LogTailer(path::AbstractString; poll_interval_ms::Int=100, start_at_end::Bool=true)
    t = LogTailer(String(path), nothing, UInt64(0), Int64(0), "", poll_interval_ms / 1000.0, start_at_end)
    _open_if_ready!(t; initial=true)
    return t
end

function _close_io!(t::LogTailer)
    if t.io !== nothing
        try
            close(t.io)
        catch
        end
        t.io = nothing
    end
end

function _open_if_ready!(t::LogTailer; initial::Bool=false)::Bool
    isfile(t.path) || return false
    st = stat(t.path)
    io = open(t.path, "r")
    if initial && t.start_at_end
        seekend(io)
        t.offset = position(io)
    else
        t.offset = Int64(0)
    end
    t.io = io
    t.inode = UInt64(st.inode)
    t.partial = ""
    return true
end

function _check_rotation!(t::LogTailer)
    if !isfile(t.path)
        _close_io!(t)
        return
    end
    st = stat(t.path)
    if t.io === nothing
        _open_if_ready!(t; initial=false)
        return
    end
    # Log rotated (new inode) or truncated (filesize < current offset)
    if UInt64(st.inode) != t.inode || st.size < t.offset
        _close_io!(t)
        _open_if_ready!(t; initial=false)
    end
end

"""
Non-blocking read of all newly appended complete lines since last read.
"""
function read_new_lines!(t::LogTailer)::Vector{String}
    lines = String[]
    _check_rotation!(t)
    io = t.io
    io === nothing && return lines

    seek(io, t.offset)
    if eof(io)
        return lines
    end

    chunk = read(io, String)
    t.offset = position(io)
    isempty(chunk) && return lines

    buf = isempty(t.partial) ? chunk : (t.partial * chunk)
    t.partial = ""

    start_idx = firstindex(buf)
    last_idx = lastindex(buf)
    pos = start_idx
    while pos <= last_idx
        nl = findnext('\n', buf, pos)
        if nl === nothing
            t.partial = buf[pos:last_idx]
            break
        end
        line_end = prevind(buf, nl)
        if line_end >= pos && buf[line_end] == '\r'
            line_end = prevind(buf, line_end)
        end
        if line_end >= pos
            push!(lines, String(SubString(buf, pos, line_end)))
        end
        pos = nextind(buf, nl)
    end
    return lines
end

"""
Continuously tail `t` and invoke `callback(line::String)` for each complete line
until `running[]` becomes false.
"""
function tail_loop!(t::LogTailer, callback::Function, running::Ref{Bool})
    try
        while running[]
            new_lines = read_new_lines!(t)
            for line in new_lines
                running[] || break
                callback(line)
            end
            running[] || break
            if isempty(new_lines)
                if isfile(t.path)
                    try
                        watch_file(t.path, t.poll_interval_sec)
                    catch
                        sleep(t.poll_interval_sec)
                    end
                else
                    sleep(t.poll_interval_sec)
                end
            end
        end
    finally
        _close_io!(t)
    end
end

"""
Build a `journalctl -f` command in ISO-8601 format filtering specific systemd units
and/or kernel messages (`-k`, e.g. WireGuard kernel dynamic debug logs).
"""
function build_journalctl_cmd(
    units::AbstractVector{<:AbstractString};
    kernel::Bool=false,
    start_at_end::Bool=true,
)::Vector{String}
    cmd = ["journalctl", "-f", "-o", "short-iso"]
    if kernel
        push!(cmd, "-k")
    end
    if start_at_end
        push!(cmd, "-n", "0")
    else
        push!(cmd, "--no-tail")
    end
    for u in units
        su = strip(u)
        isempty(su) || push!(cmd, "-u", su)
    end
    return cmd
end

"""
Streaming reader backed by `journalctl -f` (or an injected command in unit tests).
"""
mutable struct JournalTailer
    cmd::Vector{String}
    proc::Union{Base.Process,Nothing}
    retry_sec::Float64
end

function JournalTailer(
    units::AbstractVector{<:AbstractString};
    custom_cmd::AbstractVector{<:AbstractString}=String[],
    kernel::Bool=false,
    start_at_end::Bool=true,
    retry_sec::Float64=1.0,
)
    c = isempty(custom_cmd) ? build_journalctl_cmd(units; kernel=kernel, start_at_end=start_at_end) : String[string(x) for x in custom_cmd]
    return JournalTailer(c, nothing, retry_sec)
end

function stop_journal_tailer!(jt::JournalTailer)
    p = jt.proc
    if p !== nothing
        try
            kill(p)
        catch
        end
        try
            close(p)
        catch
        end
        jt.proc = nothing
    end
end

function journal_loop!(jt::JournalTailer, callback::Function, running::Ref{Bool})
    try
        while running[]
            proc = try
                open(Cmd(jt.cmd), "r")
            catch
                nothing
            end
            if proc === nothing
                running[] && sleep(jt.retry_sec)
                continue
            end
            jt.proc = proc
            try
                while running[] && !eof(proc)
                    line = readline(proc)
                    running[] || break
                    isempty(line) && continue
                    callback(rstrip(line, '\r'))
                end
            catch
            finally
                stop_journal_tailer!(jt)
            end
            if running[]
                sleep(jt.retry_sec)
            end
        end
    finally
        stop_journal_tailer!(jt)
    end
end

end # module Tailer
