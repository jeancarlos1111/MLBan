module Parser

using Dates
using JSON3
using Sockets
using ..Types: LogEntry, SSHEvent, SMTPEvent, FTPEvent, VPNEvent, ServiceEvent

export parse_log_line, parse_combined_line, parse_caddy_json_line,
       parse_syslog_header, parse_ssh_line, parse_smtp_line, parse_ftp_line,
       parse_ftp_result, parse_vpn_line, parse_vpn_result, parse_service_line

const MONTH_MAP = Dict{String,Int}(
    "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4,
    "May" => 5, "Jun" => 6, "Jul" => 7, "Aug" => 8,
    "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12,
)

@inline function _validate_ip(raw::AbstractString)::Union{String,Nothing}
    s = strip(raw)
    isempty(s) && return nothing
    # Postfix prefixes IPv6 addresses with `IPv6:` (e.g. `[IPv6:2001:db8::1]`)
    if startswith(s, '[') && endswith(s, ']') && ncodeunits(s) > 2
        s = SubString(s, 2, prevind(s, lastindex(s)))
    elseif startswith(s, '[')
        close_br = findfirst(']', s)
        close_br === nothing && return nothing
        s = SubString(s, 2, close_br - 1)
    end
    if ncodeunits(s) > 5 && lowercase(String(SubString(s, 1, 5))) == "ipv6:"
        s = SubString(s, 6, lastindex(s))
    elseif count(':', s) == 1
        # IPv4 with port `1.2.3.4:54321`
        colon = findfirst(':', s)
        s = SubString(s, 1, colon - 1)
    end
    parsed = try
        parse(IPAddr, s)
    catch
        nothing
    end
    parsed === nothing && return nothing
    # Normalize IPv4-mapped IPv6 addresses (e.g. `::ffff:203.0.113.5` from vsftpd) to canonical IPv4
    if parsed isa IPv6 && (parsed.host >> 32) == UInt128(0x0000ffff)
        return string(IPv4(UInt32(parsed.host & UInt128(0xffffffff))))
    end
    return string(parsed)
end

function _parse_clf_timestamp(ts_str::AbstractString)::Float64
    length(ts_str) < 20 && return time()
    try
        day = parse(Int, SubString(ts_str, 1, 2))
        mon_str = String(SubString(ts_str, 4, 6))
        month = get(MONTH_MAP, mon_str, 0)
        month == 0 && return time()
        year = parse(Int, SubString(ts_str, 8, 11))
        hour = parse(Int, SubString(ts_str, 13, 14))
        minute = parse(Int, SubString(ts_str, 16, 17))
        sec = parse(Int, SubString(ts_str, 19, 20))
        dt = DateTime(year, month, day, hour, minute, sec)
        epoch = datetime2unix(dt)
        if length(ts_str) >= 26
            tz = strip(SubString(ts_str, 21, lastindex(ts_str)))
            if length(tz) == 5 && (tz[1] == '+' || tz[1] == '-')
                sign_mult = tz[1] == '+' ? -1.0 : 1.0
                tz_h = parse(Int, SubString(tz, 2, 3))
                tz_m = parse(Int, SubString(tz, 4, 5))
                epoch += sign_mult * (tz_h * 3600.0 + tz_m * 60.0)
            end
        end
        return epoch
    catch
        return time()
    end
end

@inline function _split_target(target::AbstractString)
    q = findfirst('?', target)
    if q === nothing
        return String(target), Int32(0)
    end
    path = String(SubString(target, 1, prevind(target, q)))
    qlen = Int32(ncodeunits(target) - q)
    return path, max(Int32(0), qlen)
end

@inline function _parse_method(m::AbstractString)::Symbol
    m == "GET" && return :GET
    m == "POST" && return :POST
    m == "HEAD" && return :HEAD
    m == "PUT" && return :PUT
    m == "DELETE" && return :DELETE
    m == "OPTIONS" && return :OPTIONS
    m == "PATCH" && return :PATCH
    return :OTHER
end

"""
Fast index-scanning parser for Nginx / Apache Combined Log Format.
"""
function parse_combined_line(line::AbstractString)::Union{LogEntry,Nothing}
    isempty(line) && return nothing

    sp1 = findfirst(' ', line)
    sp1 === nothing && return nothing
    ip = _validate_ip(SubString(line, 1, prevind(line, sp1)))
    ip === nothing && return nothing

    lb = findnext('[', line, sp1)
    lb === nothing && return nothing
    rb = findnext(']', line, nextind(line, lb))
    rb === nothing && return nothing
    ts = _parse_clf_timestamp(SubString(line, nextind(line, lb), prevind(line, rb)))

    q1 = findnext('"', line, nextind(line, rb))
    q1 === nothing && return nothing
    q2 = findnext('"', line, nextind(line, q1))
    q2 === nothing && return nothing
    req_str = SubString(line, nextind(line, q1), prevind(line, q2))

    method = :OTHER
    path = "/"
    qlen = Int32(0)
    if !isempty(req_str)
        rsp1 = findfirst(' ', req_str)
        if rsp1 !== nothing
            method = _parse_method(SubString(req_str, 1, prevind(req_str, rsp1)))
            rest = SubString(req_str, nextind(req_str, rsp1), lastindex(req_str))
            rsp2 = findfirst(' ', rest)
            target = rsp2 === nothing ? rest : SubString(rest, 1, prevind(rest, rsp2))
            path, qlen = _split_target(target)
        end
    end

    after_req = strip(SubString(line, nextind(line, q2), lastindex(line)))
    isempty(after_req) && return nothing

    ssp1 = findfirst(' ', after_req)
    ssp1 === nothing && return nothing
    status_val = tryparse(Int16, SubString(after_req, 1, prevind(after_req, ssp1)))
    status_val === nothing && return nothing

    rest_after_status = lstrip(SubString(after_req, nextind(after_req, ssp1), lastindex(after_req)))
    ssp2 = findfirst(' ', rest_after_status)
    bytes_str = ssp2 === nothing ? rest_after_status : SubString(rest_after_status, 1, prevind(rest_after_status, ssp2))
    bytes_sent = bytes_str == "-" ? Int64(0) : something(tryparse(Int64, bytes_str), Int64(0))

    ua_hash = UInt64(0)
    has_ua = false
    req_time_ms = -1.0f0

    if ssp2 !== nothing
        tail_str = SubString(rest_after_status, nextind(rest_after_status, ssp2), lastindex(rest_after_status))
        rq1 = findfirst('"', tail_str)
        if rq1 !== nothing
            rq2 = findnext('"', tail_str, nextind(tail_str, rq1))
            if rq2 !== nothing
                uq1 = findnext('"', tail_str, nextind(tail_str, rq2))
                if uq1 !== nothing
                    uq2 = findnext('"', tail_str, nextind(tail_str, uq1))
                    if uq2 !== nothing
                        ua = SubString(tail_str, nextind(tail_str, uq1), prevind(tail_str, uq2))
                        if !isempty(ua) && ua != "-"
                            has_ua = true
                            ua_hash = hash(ua)
                        end
                        if uq2 < lastindex(tail_str)
                            extra = strip(SubString(tail_str, nextind(tail_str, uq2), lastindex(tail_str)))
                            if !isempty(extra)
                                tok = first(split(extra))
                                tok = startswith(tok, "rt=") ? SubString(tok, 4) : tok
                                rt = tryparse(Float32, tok)
                                if rt !== nothing && rt >= 0.0f0
                                    req_time_ms = rt * 1000.0f0
                                end
                            end
                        end
                    end
                end
            end
        end
    end

    return LogEntry(ip, ts, method, path, qlen, status_val, bytes_sent, req_time_ms, ua_hash, has_ua)
end

"""
Parser for Caddy JSON access logs and Nginx JSON access logs.
"""
function parse_caddy_json_line(line::AbstractString)::Union{LogEntry,Nothing}
    s = strip(line)
    (isempty(s) || first(s) != '{') && return nothing
    obj = try
        JSON3.read(s)
    catch
        return nothing
    end

    raw_ip = nothing
    if haskey(obj, :request) && obj[:request] isa AbstractDict
        req = obj[:request]
        raw_ip = get(req, :client_ip, get(req, :remote_ip, get(req, :remote_addr, nothing)))
    else
        raw_ip = get(obj, :remote_addr, get(obj, :client_ip, get(obj, :ip, nothing)))
    end
    raw_ip === nothing && return nothing
    ip = _validate_ip(string(raw_ip))
    ip === nothing && return nothing

    ts = Float64(get(obj, :ts, get(obj, :timestamp, time())))
    status = Int16(get(obj, :status, 200))
    bytes_sent = Int64(get(obj, :size, get(obj, :body_bytes_sent, 0)))

    dur_raw = get(obj, :duration, get(obj, :request_time, nothing))
    req_time_ms = dur_raw === nothing ? -1.0f0 : Float32(Float64(dur_raw) * 1000.0)

    method = :GET
    path = "/"
    qlen = Int32(0)
    ua_hash = UInt64(0)
    has_ua = false

    if haskey(obj, :request) && obj[:request] isa AbstractDict
        req = obj[:request]
        method = _parse_method(string(get(req, :method, "GET")))
        uri = string(get(req, :uri, "/"))
        path, qlen = _split_target(uri)
        if haskey(req, :headers) && req[:headers] isa AbstractDict
            headers = req[:headers]
            ua_val = get(headers, Symbol("User-Agent"), get(headers, Symbol("user-agent"), nothing))
            if ua_val !== nothing
                ua_str = ua_val isa AbstractVector ? (isempty(ua_val) ? "" : string(first(ua_val))) : string(ua_val)
                if !isempty(ua_str) && ua_str != "-"
                    has_ua = true
                    ua_hash = hash(ua_str)
                end
            end
        end
    else
        method = _parse_method(string(get(obj, :request_method, get(obj, :method, "GET"))))
        uri = string(get(obj, :request_uri, get(obj, :uri, "/")))
        path, qlen = _split_target(uri)
        ua_val = get(obj, :http_user_agent, get(obj, :user_agent, nothing))
        if ua_val !== nothing
            ua_str = string(ua_val)
            if !isempty(ua_str) && ua_str != "-"
                has_ua = true
                ua_hash = hash(ua_str)
            end
        end
    end

    return LogEntry(ip, ts, method, path, qlen, status, bytes_sent, req_time_ms, ua_hash, has_ua)
end

function parse_log_line(line::AbstractString; format::Symbol=:auto)::Union{LogEntry,Nothing}
    isempty(line) && return nothing
    if format === :caddy_json
        return parse_caddy_json_line(line)
    elseif format === :combined
        return parse_combined_line(line)
    else
        s = lstrip(line)
        isempty(s) && return nothing
        return first(s) == '{' ? parse_caddy_json_line(s) : parse_combined_line(s)
    end
end

# ---------------------------------------------------------------------------
# Syslog Header Parser (RFC3164 & RFC5424 / journalctl short-iso)
# ---------------------------------------------------------------------------

function _parse_iso_syslog_ts(tok::AbstractString)::Union{Float64,Nothing}
    ncodeunits(tok) < 19 && return nothing
    try
        yr = parse(Int, SubString(tok, 1, 4))
        mo = parse(Int, SubString(tok, 6, 7))
        dy = parse(Int, SubString(tok, 9, 10))
        hr = parse(Int, SubString(tok, 12, 13))
        mi = parse(Int, SubString(tok, 15, 16))
        sc = parse(Int, SubString(tok, 18, 19))
        epoch = datetime2unix(DateTime(yr, mo, dy, hr, mi, sc))

        rest = SubString(tok, 20, lastindex(tok))
        if !isempty(rest) && (rest[1] == '.' || rest[1] == ',')
            # Fractional seconds up to Z / + / -
            tz_pos = findfirst(c -> c == 'Z' || c == 'z' || c == '+' || c == '-', rest)
            frac_str = tz_pos === nothing ? SubString(rest, 2) : SubString(rest, 2, tz_pos - 1)
            if !isempty(frac_str)
                frac = tryparse(Float64, "0." * frac_str)
                frac !== nothing && (epoch += frac)
            end
            rest = tz_pos === nothing ? SubString(rest, 1, 0) : SubString(rest, tz_pos)
        end

        if !isempty(rest) && (rest[1] == '+' || rest[1] == '-')
            sign_mult = rest[1] == '+' ? -1.0 : 1.0
            tz_digits = replace(SubString(rest, 2), ":" => "")
            if ncodeunits(tz_digits) >= 4
                tz_h = parse(Int, SubString(tz_digits, 1, 2))
                tz_m = parse(Int, SubString(tz_digits, 3, 4))
                epoch += sign_mult * (tz_h * 3600.0 + tz_m * 60.0)
            elseif ncodeunits(tz_digits) == 2
                tz_h = parse(Int, tz_digits)
                epoch += sign_mult * (tz_h * 3600.0)
            end
        end
        return epoch
    catch
        return nothing
    end
end

"""
Parse a syslog line (RFC3164 `Dec 13 09:15:46 host tag[pid]: msg` or
ISO-8601 / `journalctl -o short-iso` `2026-12-13T09:15:46-04:00 host tag[pid]: msg`).
Returns `(timestamp::Float64, tag::String, message::SubString{String})` or `nothing`.
"""
function parse_syslog_header(line::AbstractString; ref_year::Int=Dates.year(Dates.now(Dates.UTC)))
    s = lstrip(line)
    ncodeunits(s) < 16 && return nothing

    ts = 0.0
    after_ts = ""

    # Detect ISO-8601 (`YYYY-MM-DD...`) vs RFC3164 (`Mon DD HH:MM:SS ...`)
    if ncodeunits(s) >= 20 && isdigit(s[1]) && isdigit(s[2]) && isdigit(s[3]) && isdigit(s[4]) && s[5] == '-'
        sp = findfirst(' ', s)
        sp === nothing && return nothing
        ts_val = _parse_iso_syslog_ts(SubString(s, 1, sp - 1))
        ts_val === nothing && return nothing
        ts = ts_val
        after_ts = lstrip(SubString(s, sp + 1))
    else
        mon_str = String(SubString(s, 1, 3))
        month = get(MONTH_MAP, mon_str, 0)
        month == 0 && return nothing
        rest1 = lstrip(SubString(s, 4))
        sp_day = findfirst(' ', rest1)
        sp_day === nothing && return nothing
        day = tryparse(Int, SubString(rest1, 1, sp_day - 1))
        day === nothing && return nothing
        rest2 = lstrip(SubString(rest1, sp_day + 1))
        ncodeunits(rest2) < 9 && return nothing
        hr = tryparse(Int, SubString(rest2, 1, 2))
        mi = tryparse(Int, SubString(rest2, 4, 5))
        sc = tryparse(Int, SubString(rest2, 7, 8))
        (hr === nothing || mi === nothing || sc === nothing) && return nothing
        ts = try
            datetime2unix(DateTime(ref_year, month, day, hr, mi, sc))
        catch
            return nothing
        end
        after_ts = lstrip(SubString(rest2, 9))
    end

    # Next token is hostname, followed by `tag[pid]: message` or `tag: message`
    sp_host = findfirst(' ', after_ts)
    sp_host === nothing && return nothing
    after_host = lstrip(SubString(after_ts, sp_host + 1))
    isempty(after_host) && return nothing

    colon = findfirst(':', after_host)
    colon === nothing && return nothing
    raw_tag = SubString(after_host, 1, prevind(after_host, colon))
    br = findfirst('[', raw_tag)
    tag = String(strip(br === nothing ? raw_tag : SubString(raw_tag, 1, prevind(raw_tag, br))))
    isempty(tag) && return nothing

    msg_start = nextind(after_host, colon)
    msg = msg_start <= lastindex(after_host) ? lstrip(SubString(after_host, msg_start)) : SubString(after_host, 1, 0)
    return (ts, tag, msg)
end

# ---------------------------------------------------------------------------
# OpenSSH (`sshd`) Parser
# ---------------------------------------------------------------------------

function _extract_from_ip_port(msg::AbstractString)::Tuple{Union{String,Nothing},Int32}
    r = findfirst(" from ", msg)
    r === nothing && return (nothing, Int32(0))
    tail = lstrip(SubString(msg, last(r) + 1))
    sp = findfirst(c -> isspace(c), tail)
    ip_tok = sp === nothing ? tail : SubString(tail, 1, prevind(tail, sp))
    ip = _validate_ip(ip_tok)
    ip === nothing && return (nothing, Int32(0))

    port = Int32(0)
    if sp !== nothing
        after_ip = lstrip(SubString(tail, sp))
        if startswith(after_ip, "port ")
            p_rest = lstrip(SubString(after_ip, 6))
            psp = findfirst(c -> !isdigit(c), p_rest)
            p_tok = psp === nothing ? p_rest : SubString(p_rest, 1, prevind(p_rest, psp))
            pval = tryparse(Int32, p_tok)
            pval !== nothing && (port = pval)
        end
    end
    return (ip, port)
end

function _extract_user_before_from(prefix_stripped::AbstractString)::Tuple{UInt64,Bool,Bool}
    r = findfirst(" from ", prefix_stripped)
    r === nothing && return (UInt64(0), false, false)
    u = strip(SubString(prefix_stripped, 1, first(r) - 1))
    if startswith(u, "invalid user ")
        u = strip(SubString(u, 14))
    end
    isempty(u) && return (UInt64(0), false, false)
    is_root = lowercase(u) in ("root", "admin", "administrator")
    return (hash(u), true, is_root)
end

"""
Parse an OpenSSH (`sshd`) syslog/journald line.
Returns `(event::Union{SSHEvent,Nothing}, ignored::Bool)`.
"""
function parse_ssh_result(line::AbstractString; ref_year::Int=Dates.year(Dates.now(Dates.UTC)))::Tuple{Union{SSHEvent,Nothing},Bool}
    hdr = parse_syslog_header(line; ref_year=ref_year)
    hdr === nothing && return (nothing, false)
    ts, tag, msg = hdr

    # Non-sshd lines in /var/log/auth.log (sudo, CRON, systemd-logind) are benign noise
    startswith(tag, "sshd") || return (nothing, true)

    # 1. Failed password / publickey / keyboard-interactive
    if startswith(msg, "Failed ")
        ip, port = _extract_from_ip_port(msg)
        ip === nothing && return (nothing, false)
        for_rng = findfirst(" for ", msg)
        uh, has_u, is_r = for_rng === nothing ? (UInt64(0), false, false) :
            _extract_user_before_from(SubString(msg, last(for_rng) + 1))
        kind = occursin("invalid user ", msg) ? :invalid_user : :auth_fail
        return (SSHEvent(ip, ts, kind, uh, has_u, is_r, port), false)
    end

    # 2. Invalid user <user> from <IP> [port <PORT>]
    if startswith(msg, "Invalid user ") || startswith(msg, "input_userauth_request: invalid user ")
        ip, port = _extract_from_ip_port(msg)
        ip === nothing && return (nothing, true)
        prefix_len = startswith(msg, "Invalid user ") ? 14 : 38
        uh, has_u, is_r = _extract_user_before_from(SubString(msg, prefix_len))
        return (SSHEvent(ip, ts, :invalid_user, uh, has_u, is_r, port), false)
    end

    # 3. Accepted publickey/password/... for <user> from <IP> port <PORT>
    if startswith(msg, "Accepted ")
        ip, port = _extract_from_ip_port(msg)
        ip === nothing && return (nothing, false)
        for_rng = findfirst(" for ", msg)
        uh, has_u, is_r = for_rng === nothing ? (UInt64(0), false, false) :
            _extract_user_before_from(SubString(msg, last(for_rng) + 1))
        return (SSHEvent(ip, ts, :accepted, uh, has_u, is_r, port), false)
    end

    # 4. Maximum authentication attempts exceeded
    if occursin("maximum authentication attempts exceeded", msg)
        ip, port = _extract_from_ip_port(msg)
        ip === nothing && return (nothing, false)
        for_rng = findfirst(" for ", msg)
        uh, has_u, is_r = for_rng === nothing ? (UInt64(0), false, false) :
            _extract_user_before_from(SubString(msg, last(for_rng) + 1))
        return (SSHEvent(ip, ts, :max_tries, uh, has_u, is_r, port), false)
    end

    # 5. Banner / pre-auth timeout
    if startswith(msg, "Did not receive identification string from ") ||
       startswith(msg, "Timeout before authentication for ") ||
       startswith(msg, "banner exchange: Connection from ")
        ip, port = if occursin(" from ", msg)
            _extract_from_ip_port("x " * msg)
        else
            for_rng = findfirst(" for ", msg)
            tail = lstrip(SubString(msg, last(for_rng) + 1))
            sp = findfirst(isspace, tail)
            tok = sp === nothing ? tail : SubString(tail, 1, prevind(tail, sp))
            (_validate_ip(tok), Int32(0))
        end
        ip === nothing && return (nothing, false)
        return (SSHEvent(ip, ts, :banner_timeout, UInt64(0), false, false, port), false)
    end

    # 6. Pre-auth disconnects (Connection closed / Disconnected / Connection reset ... [preauth])
    if endswith(msg, "[preauth]") && (startswith(msg, "Connection closed") || startswith(msg, "Disconnected from") || startswith(msg, "Connection reset"))
        # Patterns:
        # `Connection closed by authenticating user root 203.0.113.5 port 44122 [preauth]`
        # `Connection closed by invalid user test 203.0.113.5 port 44122 [preauth]`
        # `Connection closed by 203.0.113.5 port 44122 [preauth]`
        # `Disconnected from invalid user admin 203.0.113.5 port 44122 [preauth]`
        tokens = split(msg)
        ip = nothing
        port = Int32(0)
        uh = UInt64(0)
        has_u = false
        is_r = false
        p_idx = findfirst(==("port"), tokens)
        if p_idx !== nothing && p_idx >= 2
            ip = _validate_ip(tokens[p_idx - 1])
            if p_idx < length(tokens)
                pval = tryparse(Int32, tokens[p_idx + 1])
                pval !== nothing && (port = pval)
            end
            u_idx = findfirst(==("user"), tokens)
            if u_idx !== nothing && u_idx + 1 < p_idx
                u_str = tokens[u_idx + 1]
                uh = hash(u_str)
                has_u = true
                is_r = lowercase(u_str) in ("root", "admin", "administrator")
            end
        end
        ip === nothing && return (nothing, false)
        return (SSHEvent(ip, ts, :preauth_disconnect, uh, has_u, is_r, port), false)
    end

    # Other informational sshd lines (PAM session opened/closed, listening, normal disconnect)
    return (nothing, true)
end

parse_ssh_line(line::AbstractString; kwargs...) = first(parse_ssh_result(line; kwargs...))

# ---------------------------------------------------------------------------
# SMTP / Mail (Postfix + Dovecot) Parser
# ---------------------------------------------------------------------------

function _extract_postfix_bracket_ip(msg::AbstractString)::Union{String,Nothing}
    # Scan bracketed tokens `host[IP]` or `unknown[IPv6:2001:db8::1]`
    pos = firstindex(msg)
    last_i = lastindex(msg)
    while pos <= last_i
        lb = findnext('[', msg, pos)
        lb === nothing && break
        rb = findnext(']', msg, nextind(msg, lb))
        rb === nothing && break
        candidate = SubString(msg, nextind(msg, lb), prevind(msg, rb))
        ip = _validate_ip(candidate)
        ip !== nothing && return ip
        pos = nextind(msg, rb)
    end
    return nothing
end

function _extract_angle_or_kv(msg::AbstractString, key::AbstractString)::Union{String,Nothing}
    r = findfirst(key, msg)
    r === nothing && return nothing
    tail = SubString(msg, last(r) + 1)
    isempty(tail) && return nothing
    if tail[1] == '<'
        gt = findfirst('>', tail)
        gt === nothing && return nothing
        val = strip(SubString(tail, 2, prevind(tail, gt)))
        return isempty(val) ? nothing : String(val)
    else
        stop = findfirst(c -> isspace(c) || c == ',' || c == ';', tail)
        val = strip(stop === nothing ? tail : SubString(tail, 1, prevind(tail, stop)))
        return isempty(val) ? nothing : String(val)
    end
end

"""
Parse a Postfix or Dovecot syslog/journald line.
Returns `(event::Union{SMTPEvent,Nothing}, ignored::Bool)`.
"""
function parse_smtp_result(line::AbstractString; ref_year::Int=Dates.year(Dates.now(Dates.UTC)))::Tuple{Union{SMTPEvent,Nothing},Bool}
    hdr = parse_syslog_header(line; ref_year=ref_year)
    hdr === nothing && return (nothing, false)
    ts, tag, msg = hdr

    if startswith(tag, "postfix")
        # 1. SASL authentication failed
        if occursin("SASL ", msg) && occursin("authentication failed", msg)
            ip = _extract_postfix_bracket_ip(msg)
            ip === nothing && return (nothing, false)
            acct = _extract_angle_or_kv(msg, "sasl_username=")
            ah = acct === nothing ? UInt64(0) : hash(lowercase(acct))
            return (SMTPEvent(ip, ts, :postfix, :sasl_fail, ah, acct !== nothing), false)
        end

        # 2. NOQUEUE: reject: RCPT/MAIL/HELO ... 5xx or 4xx
        if startswith(msg, "NOQUEUE: reject:")
            ip = _extract_postfix_bracket_ip(msg)
            ip === nothing && return (nothing, false)
            acct = something(_extract_angle_or_kv(msg, "to="), something(_extract_angle_or_kv(msg, "from="), ""))
            has_a = !isempty(acct)
            ah = has_a ? hash(lowercase(acct)) : UInt64(0)
            # Detect 4xx vs 5xx status code after `]: `
            br_col = findfirst("]: ", msg)
            code_kind = :rcpt_reject_5xx
            if br_col !== nothing
                after_br = lstrip(SubString(msg, last(br_col) + 1))
                if !isempty(after_br) && after_br[1] == '4'
                    code_kind = :tempfail_4xx
                end
            end
            return (SMTPEvent(ip, ts, :postfix, code_kind, ah, has_a), false)
        end

        # 3. Pre-auth / mid-handshake lost connection
        if startswith(msg, "lost connection after ")
            # `lost connection after DATA/QUIT` is benign; AUTH/EHLO/HELO/CONNECT/STARTTLS/RCPT/UNKNOWN is suspicious
            if !startswith(msg, "lost connection after QUIT")
                ip = _extract_postfix_bracket_ip(msg)
                ip === nothing && return (nothing, true)
                return (SMTPEvent(ip, ts, :postfix, :lost_conn_preauth, UInt64(0), false), false)
            end
            return (nothing, true)
        end

        # 4. Protocol errors / pipelining / flood errors
        if startswith(msg, "too many errors after ") ||
           startswith(msg, "improper command pipelining ") ||
           occursin("non-SMTP command from ", msg)
            ip = _extract_postfix_bracket_ip(msg)
            ip === nothing && return (nothing, false)
            return (SMTPEvent(ip, ts, :postfix, :proto_error, UInt64(0), false), false)
        end

        # 5. Session timeout
        if startswith(msg, "timeout after ")
            ip = _extract_postfix_bracket_ip(msg)
            ip === nothing && return (nothing, true)
            return (SMTPEvent(ip, ts, :postfix, :timeout, UInt64(0), false), false)
        end

        # 6. Accepted queue assignment (`<QUEUEID>: client=host[IP]...`)
        if occursin(": client=", msg) || startswith(msg, "client=")
            ip = _extract_postfix_bracket_ip(msg)
            ip === nothing && return (nothing, true)
            acct = _extract_angle_or_kv(msg, "sasl_username=")
            ah = acct === nothing ? UInt64(0) : hash(lowercase(acct))
            return (SMTPEvent(ip, ts, :postfix, :auth_ok, ah, acct !== nothing), false)
        end

        # Other benign postfix lines (connect from, disconnect from, qmgr, cleanup)
        return (nothing, true)
    elseif startswith(tag, "dovecot")
        rip_raw = _extract_angle_or_kv(msg, "rip=")
        rip_raw === nothing && return (nothing, true)
        ip = _validate_ip(rip_raw)
        ip === nothing && return (nothing, false)

        acct = _extract_angle_or_kv(msg, "user=")
        has_a = acct !== nothing
        ah = has_a ? hash(lowercase(acct)) : UInt64(0)

        if occursin("Aborted login", msg) && (occursin("auth failed", msg) || occursin("disallowed", msg))
            return (SMTPEvent(ip, ts, :dovecot, :sasl_fail, ah, has_a), false)
        elseif occursin("Login: user=", msg)
            return (SMTPEvent(ip, ts, :dovecot, :auth_ok, ah, has_a), false)
        elseif occursin("Disconnected: Inactivity", msg)
            return (SMTPEvent(ip, ts, :dovecot, :timeout, ah, has_a), false)
        elseif occursin("Disconnected", msg) && (occursin("no auth attempts", msg) || occursin("auth process broken", msg))
            return (SMTPEvent(ip, ts, :dovecot, :lost_conn_preauth, ah, has_a), false)
        end
        return (nothing, true)
    end

    # Unrelated syslog facility in mail.log
    return (nothing, true)
end

parse_smtp_line(line::AbstractString; kwargs...) = first(parse_smtp_result(line; kwargs...))

# ---------------------------------------------------------------------------
# FTP (vsftpd native + syslog, ProFTPD, Pure-FTPd) Parser
# ---------------------------------------------------------------------------

@inline function _is_ftp_priv_or_anon(u::AbstractString)::Bool
    low = lowercase(strip(u))
    return low in ("root", "admin", "administrator", "ftp", "anonymous")
end

function _parse_vsftpd_native_header(line::AbstractString)
    # Format: `Sun Dec 13 09:15:46 2026 [pid 1234] ...`
    s = lstrip(line)
    ncodeunits(s) < 28 && return nothing
    # Skip 3-letter weekday + spaces
    sp1 = findfirst(' ', s)
    (sp1 === nothing || sp1 != 4) && return nothing
    rest0 = lstrip(SubString(s, sp1 + 1))
    ncodeunits(rest0) < 20 && return nothing

    mon_str = String(SubString(rest0, 1, 3))
    month = get(MONTH_MAP, mon_str, 0)
    month == 0 && return nothing

    rest1 = lstrip(SubString(rest0, 4))
    sp_day = findfirst(' ', rest1)
    sp_day === nothing && return nothing
    day = tryparse(Int, SubString(rest1, 1, sp_day - 1))
    day === nothing && return nothing

    rest2 = lstrip(SubString(rest1, sp_day + 1))
    ncodeunits(rest2) < 14 && return nothing
    hr = tryparse(Int, SubString(rest2, 1, 2))
    mi = tryparse(Int, SubString(rest2, 4, 5))
    sc = tryparse(Int, SubString(rest2, 7, 8))
    (hr === nothing || mi === nothing || sc === nothing) && return nothing

    rest3 = lstrip(SubString(rest2, 9))
    sp_yr = findfirst(' ', rest3)
    sp_yr === nothing && return nothing
    yr = tryparse(Int, SubString(rest3, 1, sp_yr - 1))
    (yr === nothing || yr < 1970 || yr > 2100) && return nothing

    ts = try
        datetime2unix(DateTime(yr, month, day, hr, mi, sc))
    catch
        return nothing
    end

    body = lstrip(SubString(rest3, sp_yr + 1))
    startswith(body, "[pid ") || return nothing
    rb = findfirst(']', body)
    rb === nothing && return nothing
    msg = lstrip(SubString(body, nextind(body, rb)))
    return (ts, msg)
end

function _extract_vsftpd_client_ip(msg::AbstractString)::Union{String,Nothing}
    r = findfirst("Client \"", msg)
    r === nothing && return nothing
    tail = SubString(msg, last(r) + 1)
    q = findfirst('"', tail)
    q === nothing && return nothing
    return _validate_ip(SubString(tail, 1, prevind(tail, q)))
end

function _parse_vsftpd_body(ts::Float64, msg::AbstractString)::Tuple{Union{FTPEvent,Nothing},Bool}
    # Optional leading `[username]`
    user = ""
    rest = msg
    if startswith(rest, '[')
        rb = findfirst(']', rest)
        if rb !== nothing
            cand_u = strip(SubString(rest, 2, prevind(rest, rb)))
            if !startswith(cand_u, "pid ")
                user = String(cand_u)
                rest = lstrip(SubString(rest, nextind(rest, rb)))
            end
        end
    end

    ip = _extract_vsftpd_client_ip(rest)
    ip === nothing && return (nothing, true)

    has_u = !isempty(user)
    uh = has_u ? hash(lowercase(user)) : UInt64(0)
    is_priv = has_u && _is_ftp_priv_or_anon(user)

    if startswith(rest, "OK LOGIN:")
        return (FTPEvent(ip, ts, :vsftpd, :login_ok, uh, has_u, is_priv, Int32(0)), false)
    elseif startswith(rest, "FAIL LOGIN:")
        kind = (lowercase(user) in ("anonymous", "ftp")) ? :invalid_user : :auth_fail
        return (FTPEvent(ip, ts, :vsftpd, kind, uh, has_u, is_priv, Int32(0)), false)
    elseif startswith(rest, "FTP response:")
        if occursin("\"530 ", rest)
            kind = occursin("anonymous", lowercase(rest)) ? :invalid_user : :auth_fail
            return (FTPEvent(ip, ts, :vsftpd, kind, uh, has_u, is_priv, Int32(0)), false)
        elseif occursin("\"421 ", rest)
            return (FTPEvent(ip, ts, :vsftpd, :timeout, uh, has_u, is_priv, Int32(0)), false)
        elseif occursin("\"500 ", rest) || occursin("\"502 ", rest) || occursin("\"550 ", rest) || occursin("\"553 ", rest)
            return (FTPEvent(ip, ts, :vsftpd, :proto_abuse, uh, has_u, is_priv, Int32(0)), false)
        end
        return (nothing, true)
    elseif occursin("Illegal PORT", rest) || occursin("refused", lowercase(rest))
        return (FTPEvent(ip, ts, :vsftpd, :proto_abuse, uh, has_u, is_priv, Int32(0)), false)
    elseif occursin("TLS", rest) && (occursin("fail", lowercase(rest)) || occursin("error", lowercase(rest)))
        return (FTPEvent(ip, ts, :vsftpd, :preauth_disconnect, uh, has_u, is_priv, Int32(0)), false)
    end
    return (nothing, true)
end

function _extract_proftpd_user(msg::AbstractString)::String
    r = findfirst("USER ", msg)
    r === nothing && return ""
    tail = lstrip(SubString(msg, last(r) + 1))
    stop = findfirst(c -> isspace(c) || c == ':' || c == '(' || c == ',', tail)
    u = stop === nothing ? tail : SubString(tail, 1, prevind(tail, stop))
    return String(strip(u))
end

function _parse_proftpd_body(ts::Float64, msg::AbstractString)::Tuple{Union{FTPEvent,Nothing},Bool}
    ip = _extract_postfix_bracket_ip(msg)
    ip === nothing && return (nothing, true)

    user = _extract_proftpd_user(msg)
    has_u = !isempty(user)
    uh = has_u ? hash(lowercase(user)) : UInt64(0)
    is_priv = has_u && _is_ftp_priv_or_anon(user)
    low = lowercase(msg)

    if occursin("login successful", low)
        return (FTPEvent(ip, ts, :proftpd, :login_ok, uh, has_u, is_priv, Int32(0)), false)
    elseif occursin("no such user", low) || occursin("unknown user", low) || occursin("user not allowed", low)
        return (FTPEvent(ip, ts, :proftpd, :invalid_user, uh, has_u, is_priv, Int32(0)), false)
    elseif occursin("login failed", low) || occursin("incorrect password", low) || occursin("authentication failed", low)
        return (FTPEvent(ip, ts, :proftpd, :auth_fail, uh, has_u, is_priv, Int32(0)), false)
    elseif occursin("maximum login attempts", low) || occursin("refused port", low) || occursin("invalid command", low) || occursin("permission denied", low)
        return (FTPEvent(ip, ts, :proftpd, :proto_abuse, uh, has_u, is_priv, Int32(0)), false)
    elseif occursin("timeout", low)
        return (FTPEvent(ip, ts, :proftpd, :timeout, uh, has_u, is_priv, Int32(0)), false)
    elseif occursin("tls", low) && (occursin("fail", low) || occursin("abort", low))
        return (FTPEvent(ip, ts, :proftpd, :preauth_disconnect, uh, has_u, is_priv, Int32(0)), false)
    end
    return (nothing, true)
end

function _parse_pureftpd_body(ts::Float64, msg::AbstractString)::Tuple{Union{FTPEvent,Nothing},Bool}
    # Format: `(?@203.0.113.5) [WARNING] Authentication failed for user [admin]`
    lp = findfirst('(', msg)
    lp === nothing && return (nothing, true)
    rp = findnext(')', msg, nextind(msg, lp))
    rp === nothing && return (nothing, true)
    inside = SubString(msg, nextind(msg, lp), prevind(msg, rp))
    at = findlast('@', inside)
    at === nothing && return (nothing, true)

    sess_user = String(strip(SubString(inside, 1, prevind(inside, at))))
    ip = _validate_ip(SubString(inside, nextind(inside, at)))
    ip === nothing && return (nothing, false)

    user = sess_user == "?" ? "" : sess_user
    if isempty(user)
        r = findfirst("for user [", msg)
        if r !== nothing
            tail = SubString(msg, last(r) + 1)
            rb = findfirst(']', tail)
            rb !== nothing && (user = String(strip(SubString(tail, 1, prevind(tail, rb)))))
        end
    end

    has_u = !isempty(user)
    uh = has_u ? hash(lowercase(user)) : UInt64(0)
    is_priv = has_u && _is_ftp_priv_or_anon(user)
    low = lowercase(msg)

    if occursin("is now logged in", low)
        return (FTPEvent(ip, ts, :pureftpd, :login_ok, uh, has_u, is_priv, Int32(0)), false)
    elseif occursin("can't login as anonymous", low) || occursin("sorry, anonymous", low) || occursin("unknown user", low)
        return (FTPEvent(ip, ts, :pureftpd, :invalid_user, uh, has_u, is_priv || true, Int32(0)), false)
    elseif occursin("authentication failed", low)
        return (FTPEvent(ip, ts, :pureftpd, :auth_fail, uh, has_u, is_priv, Int32(0)), false)
    elseif occursin("too many authentication failures", low) || occursin("too many connections", low) || occursin("command not implemented", low)
        return (FTPEvent(ip, ts, :pureftpd, :proto_abuse, uh, has_u, is_priv, Int32(0)), false)
    elseif occursin("timeout", low)
        return (FTPEvent(ip, ts, :pureftpd, :timeout, uh, has_u, is_priv, Int32(0)), false)
    elseif sess_user == "?" && (occursin("logout", low) || occursin("connection closed", low))
        return (FTPEvent(ip, ts, :pureftpd, :preauth_disconnect, UInt64(0), false, false, Int32(0)), false)
    end
    return (nothing, true)
end

"""
Parse an FTP log line from `vsftpd` (native `/var/log/vsftpd.log` or syslog),
`ProFTPD`, or `Pure-FTPd` (syslog / journald).
Returns `(event::Union{FTPEvent,Nothing}, ignored::Bool)`.
"""
function parse_ftp_result(line::AbstractString; ref_year::Int=Dates.year(Dates.now(Dates.UTC)))::Tuple{Union{FTPEvent,Nothing},Bool}
    # 1. Native vsftpd.log header (`Sun Dec 13 09:15:46 2026 [pid 123] ...`)
    vs_hdr = _parse_vsftpd_native_header(line)
    if vs_hdr !== nothing
        ts, msg = vs_hdr
        return _parse_vsftpd_body(ts, msg)
    end

    # 2. Syslog / journald header
    hdr = parse_syslog_header(line; ref_year=ref_year)
    hdr === nothing && return (nothing, false)
    ts, tag, msg = hdr
    ltag = lowercase(tag)

    if startswith(ltag, "vsftpd")
        return _parse_vsftpd_body(ts, msg)
    elseif startswith(ltag, "proftpd")
        return _parse_proftpd_body(ts, msg)
    elseif startswith(ltag, "pure-ftpd") || startswith(ltag, "pureftpd")
        return _parse_pureftpd_body(ts, msg)
    end
    return (nothing, true)
end

parse_ftp_line(line::AbstractString; kwargs...) = first(parse_ftp_result(line; kwargs...))

# ---------------------------------------------------------------------------
# VPN (OpenVPN + WireGuard) Parser
# ---------------------------------------------------------------------------

function _parse_ip_port_token(tok::AbstractString)::Tuple{Union{String,Nothing},Int32}
    s = strip(tok)
    isempty(s) && return (nothing, Int32(0))
    # Strip OpenVPN address family prefixes `[AF_INET]` / `[AF_INET6]`
    if startswith(s, "[AF_INET6]")
        s = SubString(s, 11)
    elseif startswith(s, "[AF_INET]")
        s = SubString(s, 10)
    end
    # Strip surrounding parentheses or trailing punctuation
    while !isempty(s) && (first(s) == '(' || first(s) == '\'' || first(s) == '"')
        s = SubString(s, nextind(s, firstindex(s)))
    end
    while !isempty(s) && (last(s) in (')', ',', ';', '.', '\'', '"'))
        s = SubString(s, firstindex(s), prevind(s, lastindex(s)))
    end
    isempty(s) && return (nothing, Int32(0))

    port = Int32(0)
    ip_part = s
    if startswith(s, '[')
        rb = findfirst(']', s)
        rb === nothing && return (nothing, Int32(0))
        ip_part = SubString(s, 2, prevind(s, rb))
        if rb < lastindex(s)
            after_rb = SubString(s, nextind(s, rb))
            if startswith(after_rb, ':')
                p = tryparse(Int32, SubString(after_rb, 2))
                p !== nothing && (0 <= p <= 65535) && (port = p)
            end
        end
    else
        # Check IPv4:port or bare IPv6
        n_col = count(':', s)
        if n_col == 1
            col = findfirst(':', s)
            ip_part = SubString(s, 1, prevind(s, col))
            p = tryparse(Int32, SubString(s, nextind(s, col)))
            p !== nothing && (0 <= p <= 65535) && (port = p)
        end
    end
    ip = _validate_ip(ip_part)
    ip === nothing && return (nothing, Int32(0))
    return (ip, port)
end

function _extract_openvpn_ip_port(msg::AbstractString)::Tuple{Union{String,Nothing},Int32,String}
    # Pattern 1: `[AF_INET]203.0.113.5:51234` or `[AF_INET6]2001:db8::1:51234`
    for marker in ("[AF_INET6]", "[AF_INET]")
        r = findfirst(marker, msg)
        if r !== nothing
            tail = SubString(msg, first(r))
            sp = findfirst(c -> isspace(c) || c == ')' || c == ',', tail)
            tok = sp === nothing ? tail : SubString(tail, 1, prevind(tail, sp))
            ip, port = _parse_ip_port_token(tok)
            ip !== nothing && return (ip, port, "")
        end
    end
    # Pattern 2: `peer_cn/203.0.113.5:51234` or leading `203.0.113.5:51234 `
    sp1 = findfirst(' ', msg)
    first_tok = sp1 === nothing ? msg : SubString(msg, 1, prevind(msg, sp1))
    sl = findlast('/', first_tok)
    if sl !== nothing
        cand_peer = String(strip(SubString(first_tok, 1, prevind(first_tok, sl))))
        ip, port = _parse_ip_port_token(SubString(first_tok, nextind(first_tok, sl)))
        ip !== nothing && return (ip, port, cand_peer)
    else
        ip, port = _parse_ip_port_token(first_tok)
        ip !== nothing && return (ip, port, "")
    end
    # Pattern 3: `SENT CONTROL [peer]: ...` or `from [AF_INET]...` or `from 1.2.3.4:port`
    r_from = findfirst(" from ", msg)
    if r_from !== nothing
        tail = lstrip(SubString(msg, last(r_from) + 1))
        sp = findfirst(c -> isspace(c), tail)
        tok = sp === nothing ? tail : SubString(tail, 1, prevind(tail, sp))
        ip, port = _parse_ip_port_token(tok)
        ip !== nothing && return (ip, port, "")
    end
    # Pattern 4: scan tokens for `ip:port`
    for tok in split(msg)
        occursin(':', tok) || continue
        ip, port = _parse_ip_port_token(tok)
        ip !== nothing && return (ip, port, "")
    end
    return (nothing, Int32(0), "")
end

function _extract_openvpn_peer(msg::AbstractString, fallback_peer::AbstractString)::String
    !isempty(fallback_peer) && return String(fallback_peer)
    for prefix in ("user '", "username '", "user \"", "username \"", "CN=", "SENT CONTROL [")
        r = findfirst(prefix, msg)
        r === nothing && continue
        tail = SubString(msg, last(r) + 1)
        end_c = if endswith(prefix, '\'')
            '\''
        elseif endswith(prefix, '"')
            '"'
        elseif endswith(prefix, '[')
            ']'
        else
            ','
        end
        stop = findfirst(c -> c == end_c || isspace(c), tail)
        u = stop === nothing ? tail : SubString(tail, 1, prevind(tail, stop))
        su = String(strip(u))
        !isempty(su) && return su
    end
    return ""
end

function _parse_openvpn_body(ts::Float64, msg::AbstractString)::Tuple{Union{VPNEvent,Nothing},Bool}
    ip, port, fallback_peer = _extract_openvpn_ip_port(msg)
    ip === nothing && return (nothing, true)

    peer = _extract_openvpn_peer(msg, fallback_peer)
    has_p = !isempty(peer)
    ph = has_p ? hash(lowercase(peer)) : UInt64(0)
    low = lowercase(msg)
    is_tcp = occursin("tcp", low)

    if occursin("peer connection initiated with", low) ||
       occursin("initialization sequence completed", low) ||
       occursin("authentication succeeded", low)
        return (VPNEvent(ip, ts, :openvpn, :session_ok, ph, has_p, port, is_tcp), false)
    elseif occursin("packet hmac authentication failed", low) ||
           occursin("tls-crypt unwrap error", low) ||
           occursin("tls-auth", low) && occursin("fail", low)
        return (VPNEvent(ip, ts, :openvpn, :mac_tls_fail, ph, has_p, port, is_tcp), false)
    elseif occursin("auth_failed", low) ||
           occursin("auth username/password verification failed", low) ||
           occursin("failed to authenticate", low) ||
           occursin("verify error:", low) ||
           occursin("tls auth error", low)
        return (VPNEvent(ip, ts, :openvpn, :auth_fail, ph, has_p, port, is_tcp), false)
    elseif occursin("tls key negotiation failed to occur", low) ||
           occursin("inactivity timeout", low)
        return (VPNEvent(ip, ts, :openvpn, :handshake_timeout, ph, has_p, port, is_tcp), false)
    elseif occursin("tls handshake failed", low) ||
           occursin("tls error:", low) ||
           occursin("openssl: error:", low)
        return (VPNEvent(ip, ts, :openvpn, :handshake_fail, ph, has_p, port, is_tcp), false)
    elseif occursin("bad packet id", low) ||
           occursin("pid_err", low) ||
           occursin("replay", low) ||
           occursin("malformed", low)
        return (VPNEvent(ip, ts, :openvpn, :proto_anomaly, ph, has_p, port, is_tcp), false)
    elseif occursin("connection reset", low) ||
           occursin("non-existing tls session", low) ||
           occursin("unknown opcode", low)
        return (VPNEvent(ip, ts, :openvpn, :preauth_drop, ph, has_p, port, is_tcp), false)
    end
    return (nothing, true)
end

function _extract_wg_peer_and_ip(msg::AbstractString)::Tuple{Union{String,Nothing},Int32,String}
    peer = ""
    r_peer = findfirst("peer ", msg)
    if r_peer !== nothing
        tail = SubString(msg, last(r_peer) + 1)
        sp = findfirst(c -> isspace(c) || c == '(' || c == ',', tail)
        pid = sp === nothing ? tail : SubString(tail, 1, prevind(tail, sp))
        !isempty(pid) && (peer = "wg_peer_" * String(strip(pid)))
    end

    # Pattern 1: `from peer <N> (ip:port)` or last `(...ip:port...)` (avoids matching inner src IP in `unallowed src IP (10.x) from peer N (remote:port)`)
    r_from = findlast(" from ", msg)
    search_region = r_from === nothing ? msg : SubString(msg, last(r_from) + 1)

    lp = findfirst('(', search_region)
    while lp !== nothing
        rp = findnext(')', search_region, nextind(search_region, lp))
        rp === nothing && break
        inside = SubString(search_region, nextind(search_region, lp), prevind(search_region, rp))
        ip, port = _parse_ip_port_token(inside)
        ip !== nothing && return (ip, port, peer)
        lp = findnext('(', search_region, nextind(search_region, rp))
    end

    # Pattern 2: `from <ip:port>`
    if r_from !== nothing
        tail = lstrip(search_region)
        sp = findfirst(c -> isspace(c), tail)
        tok = sp === nothing ? tail : SubString(tail, 1, prevind(tail, sp))
        ip, port = _parse_ip_port_token(tok)
        ip !== nothing && return (ip, port, peer)
    end

    # Pattern 3: fallback any `(...ip:port...)` in full message (e.g. `Handshake for peer 9 (ip:port) did not complete`)
    lp2 = findfirst('(', msg)
    while lp2 !== nothing
        rp2 = findnext(')', msg, nextind(msg, lp2))
        rp2 === nothing && break
        inside = SubString(msg, nextind(msg, lp2), prevind(msg, rp2))
        ip, port = _parse_ip_port_token(inside)
        ip !== nothing && return (ip, port, peer)
        lp2 = findnext('(', msg, nextind(msg, rp2))
    end
    return (nothing, Int32(0), peer)
end

function _parse_wireguard_body(ts::Float64, msg::AbstractString)::Tuple{Union{VPNEvent,Nothing},Bool}
    ip, port, peer = _extract_wg_peer_and_ip(msg)
    ip === nothing && return (nothing, true)

    has_p = !isempty(peer)
    ph = has_p ? hash(peer) : UInt64(0)
    low = lowercase(msg)

    if occursin("invalid mac1", low) || occursin("invalid cookie", low)
        return (VPNEvent(ip, ts, :wireguard, :mac_tls_fail, ph, has_p, port, false), false)
    elseif occursin("invalid handshake", low)
        return (VPNEvent(ip, ts, :wireguard, :handshake_fail, ph, has_p, port, false), false)
    elseif occursin("unallowed src ip", low) || occursin("invalid packet", low)
        return (VPNEvent(ip, ts, :wireguard, :proto_anomaly, ph, has_p, port, false), false)
    elseif occursin("did not complete after", low) || occursin("handshake for peer", low) && occursin("retrying", low)
        return (VPNEvent(ip, ts, :wireguard, :handshake_timeout, ph, has_p, port, false), false)
    elseif occursin("receiving handshake initiation from peer", low) ||
           occursin("sending handshake response to peer", low) ||
           occursin("receiving handshake response from peer", low) ||
           occursin("receiving keepalive packet from peer", low)
        return (VPNEvent(ip, ts, :wireguard, :session_ok, ph, has_p, port, false), false)
    elseif occursin("dropping handshake", low) || occursin("under load", low)
        return (VPNEvent(ip, ts, :wireguard, :preauth_drop, ph, has_p, port, false), false)
    end
    return (nothing, true)
end

function _parse_openvpn_native_header(line::AbstractString)
    s = lstrip(line)
    ncodeunits(s) < 20 && return nothing
    # Format A: `2026-12-13 09:15:46 ...` or `2026-12-13T09:15:46Z ...`
    if isdigit(s[1]) && isdigit(s[2]) && isdigit(s[3]) && isdigit(s[4]) && s[5] == '-'
        if ncodeunits(s) >= 20 && (s[11] == ' ' || s[11] == 'T')
            ts_end = s[11] == ' ' ? 19 : something(findfirst(' ', s), ncodeunits(s) + 1) - 1
            ts_str = replace(SubString(s, 1, ts_end), ' ' => 'T')
            ts = _parse_iso_syslog_ts(ts_str)
            ts === nothing && return nothing
            rest = ts_end < lastindex(s) ? lstrip(SubString(s, nextind(s, ts_end))) : SubString(s, 1, 0)
            return (ts, rest)
        end
    end
    # Format B: `Sun Dec 13 09:15:46 2026 ...`
    if ncodeunits(s) >= 25 && s[4] == ' '
        mon_str = String(SubString(s, 5, 7))
        month = get(MONTH_MAP, mon_str, 0)
        month == 0 && return nothing
        rest1 = lstrip(SubString(s, 8))
        sp_day = findfirst(' ', rest1)
        sp_day === nothing && return nothing
        day = tryparse(Int, SubString(rest1, 1, sp_day - 1))
        day === nothing && return nothing
        rest2 = lstrip(SubString(rest1, sp_day + 1))
        ncodeunits(rest2) < 14 && return nothing
        hr = tryparse(Int, SubString(rest2, 1, 2))
        mi = tryparse(Int, SubString(rest2, 4, 5))
        sc = tryparse(Int, SubString(rest2, 7, 8))
        (hr === nothing || mi === nothing || sc === nothing) && return nothing
        rest3 = lstrip(SubString(rest2, 9))
        sp_yr = findfirst(' ', rest3)
        sp_yr === nothing && return nothing
        yr = tryparse(Int, SubString(rest3, 1, sp_yr - 1))
        (yr === nothing || yr < 1970 || yr > 2100) && return nothing
        ts = try
            datetime2unix(DateTime(yr, month, day, hr, mi, sc))
        catch
            return nothing
        end
        msg = lstrip(SubString(rest3, sp_yr + 1))
        return (ts, msg)
    end
    return nothing
end

"""
Parse a VPN log line from OpenVPN (syslog/journald or native `/var/log/openvpn/*.log`)
or WireGuard (kernel syslog / `journalctl -k` / `dmesg`).
Returns `(event::Union{VPNEvent,Nothing}, ignored::Bool)`.
"""
function parse_vpn_result(line::AbstractString; ref_year::Int=Dates.year(Dates.now(Dates.UTC)))::Tuple{Union{VPNEvent,Nothing},Bool}
    # 1. Syslog / journald header (covers OpenVPN syslog + WireGuard kernel logs)
    hdr = parse_syslog_header(line; ref_year=ref_year)
    if hdr !== nothing
        ts, tag, msg = hdr
        ltag = lowercase(tag)
        lmsg = lowercase(msg)
        if occursin("wireguard:", lmsg) || startswith(ltag, "wireguard")
            return _parse_wireguard_body(ts, msg)
        elseif startswith(ltag, "openvpn") || startswith(ltag, "ovpn")
            return _parse_openvpn_body(ts, msg)
        end
        return (nothing, true)
    end

    # 2. Raw dmesg line (`[12345.678901] wireguard: wg0: ...`)
    s = lstrip(line)
    if startswith(s, '[') && occursin("wireguard:", lowercase(s))
        rb = findfirst(']', s)
        if rb !== nothing && rb < lastindex(s)
            msg = lstrip(SubString(s, nextind(s, rb)))
            return _parse_wireguard_body(time(), msg)
        end
    end

    # 3. Native OpenVPN file header (`2026-12-13 09:15:46 ...` or `Sun Dec 13 09:15:46 2026 ...`)
    ovpn = _parse_openvpn_native_header(s)
    if ovpn !== nothing
        ts, msg = ovpn
        if occursin("wireguard:", lowercase(msg))
            return _parse_wireguard_body(ts, msg)
        end
        return _parse_openvpn_body(ts, msg)
    end

    return (nothing, false)
end

parse_vpn_line(line::AbstractString; kwargs...) = first(parse_vpn_result(line; kwargs...))

"""
Unified dispatcher returning `(event::Union{ServiceEvent,Nothing}, ignored::Bool)`
for `:auto`, `:combined`, `:caddy_json`, `:syslog_ssh`, `:syslog_smtp`, `:syslog_ftp`, `:vsftpd`,
`:syslog_vpn`, `:openvpn`, or `:wireguard`.
"""
function parse_service_line(
    line::AbstractString;
    format::Symbol=:auto,
    ref_year::Int=Dates.year(Dates.now(Dates.UTC)),
)::Tuple{Union{ServiceEvent,Nothing},Bool}
    isempty(strip(line)) && return (nothing, true)
    if format === :syslog_ssh
        return parse_ssh_result(line; ref_year=ref_year)
    elseif format === :syslog_smtp
        return parse_smtp_result(line; ref_year=ref_year)
    elseif format === :syslog_ftp || format === :vsftpd
        return parse_ftp_result(line; ref_year=ref_year)
    elseif format === :syslog_vpn || format === :openvpn || format === :wireguard
        return parse_vpn_result(line; ref_year=ref_year)
    else
        ev = parse_log_line(line; format=format)
        return (ev, false)
    end
end

end # module Parser
