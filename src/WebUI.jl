module WebUI

using JSON3
using Logging
using Sockets
using ..Config: WebUIConfig

export WebUIServer, start_webui_server!, stop_webui_server!

const MAX_WEBUI_BODY_BYTES = 512 * 1024

@inline function _const_time_eq(a::AbstractString, b::AbstractString)::Bool
    ba = codeunits(a)
    bb = codeunits(b)
    length(ba) == length(bb) || return false
    diff = UInt8(0)
    @inbounds for i in eachindex(ba, bb)
        diff |= xor(ba[i], bb[i])
    end
    return diff == UInt8(0)
end

function _extract_bearer(headers::AbstractDict{String,String})::String
    auth = strip(get(headers, "authorization", ""))
    startswith(lowercase(auth), "bearer ") || return ""
    return strip(SubString(auth, 8))
end

function _url_decode(s::AbstractString)::String
    buf = UInt8[]
    bytes = Vector{UInt8}(codeunits(s))
    i = 1
    n = length(bytes)
    while i <= n
        b = bytes[i]
        if b == UInt8('+')
            push!(buf, UInt8(' '))
            i += 1
        elseif b == UInt8('%') && i + 2 <= n
            hi = tryparse(UInt8, String(bytes[(i + 1):(i + 2)]); base=16)
            if hi !== nothing
                push!(buf, hi)
                i += 3
            else
                push!(buf, b)
                i += 1
            end
        else
            push!(buf, b)
            i += 1
        end
    end
    return String(buf)
end

function _parse_query_params(raw_target::AbstractString)::Tuple{String,Dict{String,String}}
    qpos = findfirst('?', raw_target)
    qpos === nothing && return (String(raw_target), Dict{String,String}())
    path = String(SubString(raw_target, 1, prevind(raw_target, qpos)))
    qs = SubString(raw_target, nextind(raw_target, qpos))
    params = Dict{String,String}()
    for part in split(qs, '&')
        isempty(part) && continue
        eq = findfirst('=', part)
        if eq === nothing
            params[String(part)] = ""
        else
            k = String(SubString(part, 1, prevind(part, eq)))
            v = String(SubString(part, nextind(part, eq)))
            params[k] = _url_decode(v)
        end
    end
    return (path, params)
end

mutable struct WebUIServer
    cfg::WebUIConfig
    overview_fn::Function
    decisions_fn::Function
    timeseries_fn::Function
    explain_fn::Function
    nodes_fn::Function
    action_fn::Function
    cluster_fn::Union{Function,Nothing}
    rest_fn::Union{Function,Nothing}
    server::Union{Sockets.TCPServer,Nothing}
    bound_port::Int
    running::Ref{Bool}
    task::Union{Task,Nothing}
end

function WebUIServer(
    cfg::WebUIConfig;
    overview_fn::Function=() -> Dict{String,Any}("ok" => true),
    decisions_fn::Function=(s, n, a, l) -> Dict{String,Any}[],
    timeseries_fn::Function=(w, s) -> Dict{String,Any}[],
    explain_fn::Function=(ip, s) -> Dict{String,Any}("ok" => false, "error" => "not_configured"),
    nodes_fn::Function=() -> Dict{String,Any}[],
    action_fn::Function=(act, body) -> Dict{String,Any}("ok" => false, "error" => "not_configured"),
    cluster_fn::Union{Function,Nothing}=nothing,
    rest_fn::Union{Function,Nothing}=nothing,
)
    return WebUIServer(
        cfg,
        overview_fn,
        decisions_fn,
        timeseries_fn,
        explain_fn,
        nodes_fn,
        action_fn,
        cluster_fn,
        rest_fn,
        nothing,
        0,
        Ref(false),
        nothing,
    )
end

function _write_http(
    sock::IO,
    status::AbstractString,
    content_type::AbstractString,
    body::AbstractString;
    is_html::Bool=false,
    extra_headers::Vector{Pair{String,String}}=Pair{String,String}[],
)
    sec_hdrs = is_html ?
        "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'\r\n" :
        "X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n"
    extra_buf = IOBuffer()
    for (k, v) in extra_headers
        write(extra_buf, "$(k): $(v)\r\n")
    end
    resp = "HTTP/1.1 $(status)\r\n" *
           "Content-Type: $(content_type)\r\n" *
           sec_hdrs *
           String(take!(extra_buf)) *
           "Content-Length: $(ncodeunits(body))\r\n" *
           "Connection: close\r\n\r\n" *
           body
    write(sock, resp)
    flush(sock)
end

function _check_read_auth(cfg::WebUIConfig, headers::AbstractDict{String,String})::Bool
    isempty(cfg.read_token) && return true
    tok = _extract_bearer(headers)
    isempty(tok) && return false
    _const_time_eq(tok, cfg.read_token) && return true
    !isempty(cfg.admin_token) && _const_time_eq(tok, cfg.admin_token) && return true
    return false
end

function _handle_webui_client(sock::TCPSocket, ui::WebUIServer)
    try
        remote_ip = try
            peer = getpeername(sock)
            string(peer[1])
        catch
            "unknown"
        end
        req_line = readline(sock)
        isempty(strip(req_line)) && return
        ncodeunits(req_line) > 4096 && return

        parts = split(strip(req_line))
        length(parts) >= 2 || begin
            _write_http(sock, "400 Bad Request", "application/json", "{\"ok\":false,\"error\":\"bad_request\"}")
            return
        end
        method = uppercase(parts[1])
        path, params = _parse_query_params(parts[2])

        headers = Dict{String,String}()
        content_len = 0
        for _ in 1:64
            eof(sock) && break
            hdr = strip(readline(sock))
            isempty(hdr) && break
            col = findfirst(':', hdr)
            col === nothing && continue
            k = lowercase(strip(SubString(hdr, 1, prevind(hdr, col))))
            v = strip(SubString(hdr, nextind(hdr, col)))
            headers[k] = v
            if k == "content-length"
                content_len = something(tryparse(Int, v), 0)
            end
        end
        if content_len < 0 || content_len > MAX_WEBUI_BODY_BYTES
            _write_http(sock, "413 Payload Too Large", "application/json", "{\"ok\":false,\"error\":\"payload_too_large\"}")
            return
        end
        body = content_len > 0 ? String(read(sock, content_len)) : ""

        # Optional unified mounting of Cluster Collector endpoints
        if startswith(path, "/api/v1/cluster/") && ui.cluster_fn !== nothing
            st, rbody = ui.cluster_fn(method, path, headers, body)
            _write_http(sock, st, "application/json; charset=utf-8", rbody)
            return
        end

        if method == "GET" && (path == "/" || path == "/index.html")
            _write_http(sock, "200 OK", "text/html; charset=utf-8", _INDEX_HTML; is_html=true)
            return
        elseif method == "GET" && path == "/favicon.ico"
            _write_http(sock, "204 No Content", "image/x-icon", "")
            return
        elseif method == "GET" && path == "/healthz"
            _write_http(sock, "200 OK", "application/json; charset=utf-8", "{\"ok\":true,\"version\":\"1.0.0\",\"webui\":true,\"allow_actions\":$(ui.cfg.allow_actions)}")
            return
        end

        # Full REST API v1 delegation (when wired by MLBanDaemon)
        if startswith(path, "/api/v1/") && ui.rest_fn !== nothing
            st, ctype, rbody, ehdrs = ui.rest_fn(method, path, params, headers, body, remote_ip)
            _write_http(sock, st, ctype, rbody; extra_headers=ehdrs)
            return
        end

        # Legacy standalone WebUI fallback
        if startswith(path, "/api/v1/actions/")
            if method != "POST"
                _write_http(sock, "405 Method Not Allowed", "application/json", "{\"ok\":false,\"error\":\"method_not_allowed\"}")
                return
            end
            if !ui.cfg.allow_actions
                _write_http(sock, "403 Forbidden", "application/json", "{\"ok\":false,\"error\":\"actions_disabled_read_only\"}")
                return
            end
            tok = _extract_bearer(headers)
            if isempty(ui.cfg.admin_token) || isempty(tok) || !_const_time_eq(tok, ui.cfg.admin_token)
                _write_http(sock, "401 Unauthorized", "application/json", "{\"ok\":false,\"error\":\"invalid_admin_token\"}")
                return
            end
            req_obj = try
                isempty(strip(body)) ? Dict{String,Any}() : JSON3.read(body, Dict{String,Any})
            catch e
                _write_http(sock, "400 Bad Request", "application/json", JSON3.write(Dict("ok" => false, "error" => "invalid_json: $(sprint(showerror, e))")))
                return
            end
            act_name = String(SubString(path, 17))
            resp = ui.action_fn(act_name, req_obj)
            st = get(resp, "ok", false) ? "200 OK" : "400 Bad Request"
            _write_http(sock, st, "application/json; charset=utf-8", JSON3.write(resp))
            return
        end

        if startswith(path, "/api/v1/")
            if method != "GET"
                _write_http(sock, "405 Method Not Allowed", "application/json", "{\"ok\":false,\"error\":\"method_not_allowed\"}")
                return
            end
            if !_check_read_auth(ui.cfg, headers)
                _write_http(sock, "401 Unauthorized", "application/json", "{\"ok\":false,\"error\":\"unauthorized\"}")
                return
            end
            if path == "/api/v1/overview"
                ov = ui.overview_fn()
                ov["webui_allow_actions"] = ui.cfg.allow_actions
                _write_http(sock, "200 OK", "application/json; charset=utf-8", JSON3.write(ov))
            elseif path == "/api/v1/decisions"
                svc = get(params, "service", "")
                nid = get(params, "node", "")
                act = get(params, "action", "")
                lim = clamp(something(tryparse(Int, get(params, "limit", "50")), 50), 1, 500)
                rows = ui.decisions_fn(svc, nid, act, lim)
                _write_http(sock, "200 OK", "application/json; charset=utf-8", JSON3.write(Dict("ok" => true, "decisions" => rows)))
            elseif path == "/api/v1/timeseries"
                win = clamp(something(tryparse(Float64, get(params, "window", "3600")), 3600.0), 60.0, 86400.0)
                svc = get(params, "service", "")
                pts = ui.timeseries_fn(win, svc)
                _write_http(sock, "200 OK", "application/json; charset=utf-8", JSON3.write(Dict("ok" => true, "points" => pts)))
            elseif path == "/api/v1/explain"
                ip = strip(get(params, "ip", ""))
                svc = get(params, "service", "all")
                if isempty(ip)
                    _write_http(sock, "400 Bad Request", "application/json", "{\"ok\":false,\"error\":\"missing_ip\"}")
                    return
                end
                rep = ui.explain_fn(ip, svc)
                st = get(rep, "ok", false) ? "200 OK" : "400 Bad Request"
                _write_http(sock, st, "application/json; charset=utf-8", JSON3.write(rep))
            elseif path == "/api/v1/nodes"
                nodes = ui.nodes_fn()
                _write_http(sock, "200 OK", "application/json; charset=utf-8", JSON3.write(Dict("ok" => true, "nodes" => nodes)))
            else
                _write_http(sock, "404 Not Found", "application/json", "{\"ok\":false,\"error\":\"not_found\"}")
            end
            return
        end

        _write_http(sock, "404 Not Found", "text/plain; charset=utf-8", "not found\n")
    catch e
        @debug "WebUI HTTP client error" exception=e
    finally
        try
            close(sock)
        catch
        end
    end
end

function start_webui_server!(ui::WebUIServer)
    ui.cfg.enabled || return ui
    addr = parse(IPAddr, ui.cfg.host)
    srv = listen(addr, ui.cfg.port)
    _, actual_port = getsockname(srv)
    ui.server = srv
    ui.bound_port = Int(actual_port)
    ui.running[] = true
    ui.task = @async begin
        while ui.running[]
            client = try
                accept(srv)
            catch e
                ui.running[] && @debug "WebUI accept interrupted" exception=e
                break
            end
            @async _handle_webui_client(client, ui)
        end
    end
    @info "MLBan Web UI server listening" host=ui.cfg.host port=ui.bound_port allow_actions=ui.cfg.allow_actions
    return ui
end

function stop_webui_server!(ui::WebUIServer)
    ui.running[] = false
    if ui.server !== nothing
        try
            close(ui.server)
        catch
        end
        ui.server = nothing
    end
    if ui.task !== nothing
        try
            wait(ui.task)
        catch
        end
        ui.task = nothing
    end
    return ui
end

# ---------------------------------------------------------------------------
# Embedded Zero-Dependency Enterprise Observability SPA (4 SVG Charts)
# ---------------------------------------------------------------------------

const _INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none'%3E%3Crect width='24' height='24' rx='5' fill='%23101216'/%3E%3Cpath d='M12 4.2l6.5 2.7v4.9c0 4.1-2.8 7.1-6.5 8.1-3.7-1-6.5-4-6.5-8.1V6.9L12 4.2z' stroke='%239aa1ad' stroke-width='1.7' stroke-linejoin='round'/%3E%3Ccircle cx='12' cy='12' r='2' fill='%234d9a7a'/%3E%3C/svg%3E">
<title>MLBan v1.0.0 — Enterprise Observability</title>
<style>
  :root {
    --bg: #0c0d10;
    --sidebar: #101216;
    --surface: #13161b;
    --surface-hover: #191d24;
    --surface-inset: #0e1014;
    --border: #222630;
    --border-strong: #2f3542;
    --text: #e6e8ec;
    --text-secondary: #9aa1ad;
    --muted: #6c7380;
    --accent: #6b8cae;
    --ok: #4d9a7a;
    --warn: #b38b46;
    --danger: #b55457;
    --info: #6b8cae;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    --sans: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, system-ui, sans-serif;
    --radius: 5px;
  }

  *, *::before, *::after { box-sizing: border-box; }
  html, body { width: 100%; max-width: 100%; overflow-x: clip; }
  body {
    margin: 0;
    font-family: var(--sans);
    background: var(--bg);
    color: var(--text);
    font-size: 13px;
    line-height: 1.45;
    -webkit-font-smoothing: antialiased;
    color-scheme: dark;
  }

  ::selection { background: rgba(107, 140, 174, 0.25); color: var(--text); }
  ::-webkit-scrollbar { width: 8px; height: 8px; }
  ::-webkit-scrollbar-track { background: var(--bg); }
  ::-webkit-scrollbar-thumb { background: #262b35; border-radius: 4px; border: 2px solid var(--bg); }
  ::-webkit-scrollbar-thumb:hover { background: #363d4b; }

  :focus-visible { outline: 1.5px solid #4b617d; outline-offset: 2px; }

  .app-shell {
    display: grid;
    grid-template-columns: 208px minmax(0, 1fr);
    min-height: 100vh;
    width: 100%;
    max-width: 100%;
  }

  /* Sidebar */
  .sidebar {
    background: var(--sidebar);
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    position: sticky;
    top: 0;
    height: 100vh;
    overflow-y: auto;
    min-width: 0;
  }
  .sb-brand {
    height: 48px;
    padding: 0 14px;
    display: flex;
    align-items: center;
    gap: 8px;
    border-bottom: 1px solid var(--border);
    flex-shrink: 0;
  }
  .sb-brand-name {
    font-size: 13.5px;
    font-weight: 600;
    letter-spacing: -0.015em;
    color: var(--text);
    white-space: nowrap;
  }
  .sb-brand-ver {
    font-family: var(--mono);
    font-size: 11px;
    color: var(--muted);
    font-variant-numeric: tabular-nums;
  }

  .sb-nav {
    padding: 10px 8px;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .sb-group-label {
    font-size: 10.5px;
    font-weight: 500;
    color: var(--muted);
    padding: 10px 10px 4px;
    letter-spacing: 0.02em;
  }
  .sb-group-label:first-child { padding-top: 2px; }

  .sb-footer {
    border-top: 1px solid var(--border);
    margin-top: 10px;
    padding: 12px 12px 14px;
    flex-shrink: 0;
  }
  .sb-form {
    display: flex;
    flex-direction: column;
    gap: 9px;
    margin: 0;
  }
  .field-group { display: flex; flex-direction: column; gap: 4px; }
  .field-label {
    font-size: 11px;
    color: var(--muted);
    font-weight: 500;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }

  /* Main column */
  .main-col {
    display: flex;
    flex-direction: column;
    min-width: 0;
    width: 100%;
    max-width: 100%;
    overflow-x: clip;
  }
  .topbar {
    width: 100%;
    max-width: 100%;
    min-height: 48px;
    height: auto;
    position: sticky;
    top: 0;
    z-index: 20;
    background: rgba(12, 13, 16, 0.94);
    backdrop-filter: blur(8px);
    border-bottom: 1px solid var(--border);
    padding: 8px 20px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px 12px;
  }
  .topbar-left {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
    overflow: hidden;
  }
  .view-title {
    margin: 0;
    font-size: 14px;
    font-weight: 600;
    letter-spacing: -0.015em;
    color: var(--text);
    white-space: nowrap;
  }
  .topbar-meta {
    font-size: 11.5px;
    color: var(--muted);
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .topbar-right {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .content {
    padding: 18px 20px 26px;
    max-width: 100%;
    width: 100%;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  /* Restrained dot status pills */
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-family: var(--mono);
    font-size: 11px;
    line-height: 1;
    padding: 4px 8px;
    border-radius: 4px;
    background: var(--surface);
    border: 1px solid var(--border);
    color: var(--text-secondary);
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
  .pill::before {
    content: "";
    width: 5px;
    height: 5px;
    border-radius: 999px;
    background: var(--muted);
    flex-shrink: 0;
  }
  .pill.ro { color: var(--text-secondary); border-color: var(--border); }
  .pill.ro::before { background: var(--ok); }
  .pill.rw { color: #c7a66a; border-color: rgba(179, 139, 70, 0.3); background: rgba(179, 139, 70, 0.07); }
  .pill.rw::before { background: var(--warn); }
  .pill.bad { color: #d48285; border-color: rgba(181, 84, 87, 0.32); background: rgba(181, 84, 87, 0.08); }
  .pill.bad::before { background: var(--danger); }
  .pill.info::before { background: var(--info); }
  .pill.plain::before { display: none; }

  /* Controls */
  input, select, button {
    font-family: var(--sans);
    font-size: 12.5px;
    border-radius: var(--radius);
    transition: background 150ms ease, border-color 150ms ease, color 150ms ease;
  }
  input, select {
    background: var(--surface-inset);
    color: var(--text);
    border: 1px solid var(--border);
    padding: 5px 8px;
    height: 30px;
    min-width: 0;
  }
  input::placeholder { color: var(--muted); }
  input:hover, select:hover { border-color: var(--border-strong); }
  input:focus, select:focus { border-color: #4b617d; outline: none; }

  button:not(.tab) {
    height: 30px;
    padding: 0 11px;
    cursor: pointer;
    background: #243040;
    color: var(--text);
    border: 1px solid #3a4c63;
    font-weight: 500;
    font-size: 12px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    white-space: nowrap;
  }
  button:not(.tab):hover { background: #2d3c4f; border-color: #4b617d; }
  button.sec {
    background: var(--surface);
    color: var(--text-secondary);
    border-color: var(--border-strong);
  }
  button.sec:hover { background: var(--surface-hover); color: var(--text); border-color: #3f4656; }
  button.danger {
    background: rgba(181, 84, 87, 0.1);
    color: #d48285;
    border-color: rgba(181, 84, 87, 0.35);
  }
  button.danger:hover { background: rgba(181, 84, 87, 0.18); border-color: var(--danger); }
  button.sm { height: 24px; padding: 0 8px; font-size: 11px; }

  /* Sidebar navigation items (placed after base button rules) */
  button.tab {
    width: 100%;
    height: 31px;
    display: flex;
    align-items: center;
    justify-content: flex-start;
    gap: 8px;
    padding: 0 10px;
    background: transparent;
    border: 1px solid transparent;
    border-radius: var(--radius);
    color: var(--text-secondary);
    font-family: var(--sans);
    font-size: 12.5px;
    font-weight: 500;
    cursor: pointer;
    text-align: left;
    white-space: nowrap;
  }
  button.tab svg { width: 15px; height: 15px; flex-shrink: 0; stroke: currentColor; opacity: 0.72; }
  button.tab:hover { background: var(--surface-hover); color: var(--text); border-color: transparent; }
  button.tab.active {
    background: var(--surface-hover);
    color: var(--text);
    border-color: var(--border);
  }
  button.tab.active svg { opacity: 1; color: var(--text); }

  /* Metric strip */
  .kpi-strip {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    overflow: hidden;
    max-width: 100%;
  }
  .kpi-cell {
    padding: 14px 16px;
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }
  .kpi-cell:last-child { border-right: none; }
  .kpi-label {
    font-size: 12px;
    color: var(--text-secondary);
    font-weight: 500;
  }
  .kpi-val {
    font-family: var(--mono);
    font-size: 22px;
    font-weight: 600;
    letter-spacing: -0.02em;
    color: var(--text);
    line-height: 1.15;
    font-variant-numeric: tabular-nums;
  }
  .kpi-sub {
    font-size: 11.5px;
    color: var(--muted);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  /* Panels & Charts */
  .chart-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 14px;
    min-width: 0;
  }
  .split-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 14px;
    min-width: 0;
  }
  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    overflow: hidden;
    min-width: 0;
    max-width: 100%;
  }
  .panel-head {
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px 10px;
    min-height: 38px;
  }
  svg { max-width: 100%; display: block; }
  .panel-title {
    margin: 0;
    font-size: 12.5px;
    font-weight: 600;
    color: var(--text);
    letter-spacing: -0.01em;
    white-space: nowrap;
  }
  .panel-meta {
    font-size: 11px;
    color: var(--muted);
    font-family: var(--mono);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }
  .panel-body { padding: 12px 14px; }
  .panel-toolbar {
    padding: 9px 14px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    background: var(--surface-inset);
  }
  .toolbar-spacer { flex: 1; }

  .legend {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    font-size: 11px;
    color: var(--text-secondary);
    font-family: var(--mono);
  }
  .legend-item { display: inline-flex; align-items: center; gap: 5px; }
  .swatch { width: 8px; height: 8px; border-radius: 2px; display: inline-block; flex-shrink: 0; }

  /* Dense data tables */
  .table-wrap { width: 100%; max-width: 100%; min-width: 0; overflow-x: auto; }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
    font-variant-numeric: tabular-nums;
  }
  thead th {
    text-align: left;
    padding: 8px 10px;
    font-size: 11px;
    font-weight: 500;
    color: var(--muted);
    background: var(--surface-inset);
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
    letter-spacing: 0.01em;
  }
  tbody td {
    padding: 8px 10px;
    border-bottom: 1px solid var(--border);
    color: var(--text-secondary);
    vertical-align: middle;
    white-space: nowrap;
  }
  tbody tr:last-child td { border-bottom: none; }
  tbody tr:hover td { background: var(--surface-hover); color: var(--text); }
  td.wrap { white-space: normal; max-width: 240px; overflow-wrap: anywhere; }
  td.num, th.num { text-align: right; font-family: var(--mono); font-variant-numeric: tabular-nums; }
  td.strong { color: var(--text); font-weight: 500; }

  code, .mono { font-family: var(--mono); font-variant-numeric: tabular-nums; }
  .sub { font-size: 12px; color: var(--muted); }
  .link-ip {
    color: var(--text);
    text-decoration: none;
    border-bottom: 1px dashed var(--border-strong);
  }
  .link-ip:hover { border-bottom-color: var(--text); }

  .svc-tag {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-family: var(--mono);
    font-size: 11.5px;
    color: var(--text);
    font-weight: 500;
  }

  pre {
    margin: 0;
    background: var(--surface-inset);
    border-top: 1px solid var(--border);
    padding: 14px;
    overflow-x: auto;
    font-family: var(--mono);
    font-size: 12px;
    line-height: 1.55;
    color: var(--text-secondary);
    min-height: 220px;
  }

  .auth-banner {
    padding: 10px 14px;
    background: rgba(179, 139, 70, 0.07);
    border: 1px solid rgba(179, 139, 70, 0.28);
    border-radius: var(--radius);
    font-size: 12px;
    color: #c7a66a;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }

  .hidden { display: none !important; }
  .section-view { display: flex; flex-direction: column; gap: 14px; min-width: 0; max-width: 100%; }
  .empty-cell { text-align: center; color: var(--muted); padding: 24px 14px !important; }

  @media (max-width: 1180px) {
    .chart-grid, .split-grid { grid-template-columns: 1fr; }
  }
  @media (max-width: 1100px) {
    .kpi-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .kpi-cell:nth-child(2) { border-right: none; }
    .kpi-cell:nth-child(1), .kpi-cell:nth-child(2) { border-bottom: 1px solid var(--border); }
  }
  @media (max-width: 960px) {
    .app-shell { grid-template-columns: 1fr; }
    .sidebar { position: static; height: auto; border-right: none; border-bottom: 1px solid var(--border); }
    .sb-nav { flex-direction: row; flex-wrap: wrap; padding: 8px 12px; gap: 4px; }
    .sb-group-label { display: none; }
    button.tab { width: auto; padding: 0 9px; height: 28px; }
    .sb-footer { margin-top: 0; padding: 10px 12px; }
    .sb-form { flex-direction: row; flex-wrap: wrap; align-items: flex-end; }
    .field-group { flex: 1; min-width: 140px; }
    .topbar { padding: 8px 14px; }
    .content { padding: 14px; }
  }
</style>
</head>
<body>
<div class="app-shell">
  <aside class="sidebar">
    <div class="sb-brand">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <path d="M12 3.2l7 2.9v5.2c0 4.4-3 7.7-7 8.8-4-1.1-7-4.4-7-8.8V6.1l7-2.9z" stroke="#9aa1ad" stroke-width="1.8" stroke-linejoin="round"/>
        <circle cx="12" cy="12" r="2.2" fill="#4d9a7a"/>
      </svg>
      <span class="sb-brand-name">MLBan</span>
      <span class="sb-brand-ver">v1.0.0</span>
    </div>

    <nav class="sb-nav" aria-label="Primary navigation">
      <div class="sb-group-label">Monitoring</div>
      <button class="tab active" data-tab="overview" type="button">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>
        <span>Overview</span>
      </button>
      <button class="tab" data-tab="decisions" type="button">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>
        <span>Decisions</span>
      </button>
      <button class="tab" data-tab="explain" type="button">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>
        <span>Forensic Explain</span>
      </button>

      <div class="sb-group-label">Configuration</div>
      <button class="tab" data-tab="tenants" type="button">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/></svg>
        <span>Tenants &amp; Whitelists</span>
      </button>
      <button class="tab" data-tab="plugins" type="button">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22v-5M9 8V2M15 8V2M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/></svg>
        <span>Plugins</span>
      </button>

      <div class="sb-group-label">Governance</div>
      <button class="tab" data-tab="audit" type="button">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>
        <span>Enterprise Audit</span>
      </button>
      <button class="tab" data-tab="cluster" type="button">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="7" rx="1.5"/><rect x="2" y="14" width="20" height="7" rx="1.5"/><path d="M6 6.5h.01M6 17.5h.01"/></svg>
        <span>Cluster Nodes</span>
      </button>
    </nav>

    <div class="sb-footer">
      <form class="sb-form" id="auth-form" onsubmit="return false" autocomplete="off">
        <div class="field-group">
          <label class="field-label" for="tenant-sel">Tenant scope</label>
          <select id="tenant-sel" title="Tenant scope"><option value="default">default</option></select>
        </div>
        <div class="field-group">
          <label class="field-label" for="api-key">API key</label>
          <input id="api-key" type="password" placeholder="Optional bearer token" autocomplete="off" />
        </div>
      </form>
    </div>
  </aside>

  <div class="main-col">
    <header class="topbar">
      <div class="topbar-left">
        <h1 class="view-title" id="view-title">Overview</h1>
        <span class="topbar-meta" id="topbar-meta">MLBan v1.0.0</span>
      </div>
      <div class="topbar-right">
        <span id="role-pill" class="pill">standalone</span>
        <span id="mode-pill" class="pill ro">read-only</span>
        <span id="ent-pill" class="pill">enterprise:off</span>
        <button id="refresh-btn" class="sec" type="button">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/></svg>
          Refresh
        </button>
      </div>
    </header>

    <main class="content">
      <div id="auth-banner" class="auth-banner hidden">
        <span>Authentication required — enter a valid Bearer API key in the sidebar and click Refresh.</span>
      </div>

      <!-- OVERVIEW -->
      <section id="tab-overview" class="section-view">
        <div class="kpi-strip" id="kpi-grid"></div>

        <div class="chart-grid">
          <div class="panel">
            <div class="panel-head">
              <h2 class="panel-title">Ban Timeline</h2>
              <div class="legend" id="ts-legend"><span class="panel-meta">60m · stacked</span></div>
            </div>
            <div class="panel-body">
              <svg id="ts-chart" viewBox="0 0 560 190" width="100%" height="190" role="img" aria-label="Multi-service ban timeline"></svg>
            </div>
          </div>

          <div class="panel">
            <div class="panel-head">
              <h2 class="panel-title">Ensemble Member Breakdown</h2>
              <span class="panel-meta">24h · share</span>
            </div>
            <div class="panel-body">
              <svg id="member-donut" viewBox="0 0 440 190" width="100%" height="190" role="img" aria-label="Ensemble member breakdown"></svg>
            </div>
          </div>

          <div class="panel">
            <div class="panel-head">
              <h2 class="panel-title">Top GeoIP Countries</h2>
              <span class="panel-meta">top 6 · sorted desc</span>
            </div>
            <div class="panel-body">
              <svg id="geo-chart" viewBox="0 0 460 190" width="100%" height="190" role="img" aria-label="Top GeoIP countries"></svg>
            </div>
          </div>

          <div class="panel">
            <div class="panel-head">
              <h2 class="panel-title">Anomaly Score Distribution</h2>
              <span class="panel-meta">threshold 0.90</span>
            </div>
            <div class="panel-body">
              <svg id="score-hist" viewBox="0 0 460 190" width="100%" height="190" role="img" aria-label="Anomaly score distribution"></svg>
            </div>
          </div>
        </div>

        <div class="panel">
          <div class="panel-head">
            <h2 class="panel-title">Protected Services</h2>
            <span class="panel-meta" id="services-meta">HTTP · SSH · SMTP · FTP · VPN</span>
          </div>
          <div class="table-wrap" id="services-grid"></div>
        </div>
      </section>

      <!-- DECISIONS -->
      <section id="tab-decisions" class="section-view hidden">
        <div class="panel">
          <div class="panel-toolbar">
            <select id="f-service"><option value="">All services</option><option>http</option><option>ssh</option><option>smtp</option><option>ftp</option><option>vpn</option></select>
            <select id="f-action"><option value="">All actions</option><option>ban</option><option>dry_ban</option><option>circuit_break</option></select>
            <input id="f-node" placeholder="Filter node_id..." style="width:180px" />
            <button id="f-apply" class="sec" type="button">Apply</button>
            <span class="toolbar-spacer"></span>
            <span id="dec-meta" class="panel-meta"></span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Tenant</th>
                  <th>Node</th>
                  <th>Service</th>
                  <th>IP</th>
                  <th>Action</th>
                  <th>Member</th>
                  <th class="num">IF / Sup / Seq / Final</th>
                  <th>GeoIP</th>
                  <th>Reason</th>
                </tr>
              </thead>
              <tbody id="dec-body"></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- FORENSIC EXPLAIN -->
      <section id="tab-explain" class="section-view hidden">
        <div class="panel">
          <div class="panel-toolbar">
            <input id="ex-ip" placeholder="IP address (e.g. 203.0.113.45)" style="min-width:240px" />
            <select id="ex-svc"><option value="all">All services</option><option>http</option><option>ssh</option><option>smtp</option><option>ftp</option><option>vpn</option></select>
            <button id="ex-go" type="button">Explain IP</button>
            <span class="toolbar-spacer"></span>
            <button id="adm-ban" class="danger hidden" type="button">Ban IP</button>
            <button id="adm-unban" class="sec hidden" type="button">Unban IP (FP)</button>
          </div>
          <pre id="ex-out">Enter an IP address and click "Explain IP" to inspect live ensemble features, GRU/LSTM sequence score, GeoIP/Intel context, and SQLite history.</pre>
        </div>
      </section>

      <!-- TENANTS & WHITELISTS -->
      <section id="tab-tenants" class="section-view hidden">
        <div class="split-grid">
          <div class="panel">
            <div class="panel-head">
              <h2 class="panel-title">Tenants</h2>
              <span class="panel-meta">isolated pipelines</span>
            </div>
            <div class="panel-toolbar">
              <input id="t-id" placeholder="tenant id (e.g. acme)" style="flex:1;min-width:130px" />
              <input id="t-name" placeholder="Display Name" style="flex:1;min-width:140px" />
              <button id="t-create" type="button">Create</button>
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>ID</th><th>Name</th><th>Enabled</th><th class="num">Action</th></tr></thead>
                <tbody id="tenants-body"></tbody>
              </table>
            </div>
          </div>

          <div class="panel">
            <div class="panel-head">
              <h2 class="panel-title">Dynamic Whitelists</h2>
              <span class="panel-meta">CIDR allowlist</span>
            </div>
            <div class="panel-toolbar">
              <input id="wl-cidr" placeholder="CIDR (e.g. 198.51.100.0/24)" style="flex:1;min-width:150px" />
              <input id="wl-comment" placeholder="Comment" style="flex:1;min-width:120px" />
              <button id="wl-add" type="button">Add CIDR</button>
            </div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>ID</th><th>Tenant</th><th>CIDR</th><th>Comment</th><th class="num">Action</th></tr></thead>
                <tbody id="wl-body"></tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      <!-- PLUGINS -->
      <section id="tab-plugins" class="section-view hidden">
        <div class="panel">
          <div class="panel-toolbar">
            <span class="panel-meta">Declarative TOML &amp; SHA-256 verified Julia modules</span>
            <span class="toolbar-spacer"></span>
            <button id="pl-reload" class="sec" type="button">Reload Plugins</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Kind</th>
                  <th>Version</th>
                  <th>Services</th>
                  <th>Status</th>
                  <th class="num">Invocations</th>
                  <th class="num">Errors</th>
                  <th class="num">Toggle</th>
                </tr>
              </thead>
              <tbody id="plugins-body"></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- ENTERPRISE AUDIT -->
      <section id="tab-audit" class="section-view hidden">
        <div class="panel">
          <div class="panel-toolbar">
            <button id="aud-verify" type="button">Verify Hash Chain</button>
            <button id="aud-exp-jsonl" class="sec" type="button">Export JSONL</button>
            <button id="aud-exp-csv" class="sec" type="button">Export CSV</button>
            <button id="aud-exp-cef" class="sec" type="button">Export CEF</button>
            <span class="toolbar-spacer"></span>
            <span id="aud-scope-hint" class="panel-meta">table: tenant · verify: global</span>
            <span id="aud-status" class="pill">not verified</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th class="num">ID</th>
                  <th>Time</th>
                  <th>Tenant</th>
                  <th>Actor</th>
                  <th>Role</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Outcome</th>
                  <th>Entry Hash</th>
                </tr>
              </thead>
              <tbody id="audit-body"></tbody>
            </table>
          </div>
        </div>
      </section>

      <!-- CLUSTER NODES -->
      <section id="tab-cluster" class="section-view hidden">
        <div class="panel">
          <div class="panel-head">
            <h2 class="panel-title">Connected Cluster Nodes</h2>
            <span class="panel-meta">agent / collector</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Node ID</th>
                  <th>Hostname</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th class="num">Last Seen</th>
                  <th class="num">Uptime</th>
                  <th>Version</th>
                </tr>
              </thead>
              <tbody id="nodes-body"></tbody>
            </table>
          </div>
        </div>
      </section>
    </main>
  </div>
</div>

<script>
const qs = id => document.getElementById(id);
const SVC_COLORS = { http: '#6b8cae', ssh: '#578774', smtp: '#a68754', ftp: '#7b7896', vpn: '#99666e' };
const PALETTE = ['#6b8cae', '#578774', '#8b95a5', '#a68754', '#7b7896', '#99666e', '#5a6372', '#b55457'];
const VIEW_TITLES = {
  overview: 'Overview',
  decisions: 'Decisions',
  explain: 'Forensic Explain',
  tenants: 'Tenants & Whitelists',
  plugins: 'Plugins',
  audit: 'Enterprise Audit',
  cluster: 'Cluster Nodes'
};
let allowActions = false;

function fmtTs(t) { return t ? new Date(t * 1000).toLocaleTimeString([], { hour12: false }) : '-'; }
function fmtNum(n) { return n == null ? '0' : Number(n).toLocaleString('en-US'); }
function esc(s) { return String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
function curTenant() { return qs('tenant-sel').value || 'default'; }
function authHeaders(extra={}) {
  const h = Object.assign({}, extra);
  const k = qs('api-key').value.trim();
  if (k) h['Authorization'] = 'Bearer ' + k;
  return h;
}
async function apiFetch(url, opts={}) {
  opts.headers = authHeaders(opts.headers || {});
  const r = await fetch(url, opts);
  const ct = r.headers.get('content-type') || '';
  if (ct.includes('json')) return { status: r.status, data: await r.json() };
  return { status: r.status, text: await r.text() };
}
function setAuthBanner(show) {
  qs('auth-banner').classList.toggle('hidden', !show);
}

async function loadOverview() {
  const tid = curTenant();
  const { status, data: ov } = await apiFetch('/api/v1/overview?tenant=' + encodeURIComponent(tid));
  if (status === 401) {
    setAuthBanner(true);
    qs('kpi-grid').innerHTML = [
      ['Active Bans', '—', 'auth required'],
      ['Active IPs', '—', 'auth required'],
      ['Feedback (TP / FP)', '—', 'auth required'],
      ['Services', '—', 'auth required']
    ].map(([k,v,s]) => `<div class="kpi-cell"><div class="kpi-label">\${esc(k)}</div><div class="kpi-val">\${esc(v)}</div><div class="kpi-sub">\${esc(s)}</div></div>`).join('');
    qs('services-grid').innerHTML = '<table><tbody><tr><td class="empty-cell">Enter API key to load service metrics.</td></tr></tbody></table>';
    return;
  }
  if (!ov || !ov.ok) return;
  setAuthBanner(false);

  allowActions = !!ov.webui_allow_actions;
  qs('role-pill').textContent = (ov.auth && ov.auth.role) ? ov.auth.role : ((ov.cluster && ov.cluster.role) || 'standalone');
  qs('role-pill').className = 'pill info';
  qs('mode-pill').textContent = allowActions ? 'actions-enabled' : 'read-only';
  qs('mode-pill').className = 'pill ' + (allowActions ? 'rw' : 'ro');
  const entOn = !!(ov.enterprise && ov.enterprise.enabled);
  qs('ent-pill').textContent = entOn ? 'enterprise:on' : 'enterprise:off';
  qs('ent-pill').className = 'pill ' + (entOn ? 'ro' : '');
  qs('adm-ban').classList.toggle('hidden', !allowActions);
  qs('adm-unban').classList.toggle('hidden', !allowActions);
  qs('topbar-meta').textContent = 'tenant: ' + tid + ' · uptime ' + fmtNum(ov.uptime_sec ?? 0) + 's';

  const enabledSvcs = ov.enabled_services || [];
  const kpis = [
    ['Active Bans', fmtNum(ov.active_bans ?? 0), 'total ' + fmtNum(ov.total_bans ?? 0) + ' · dry ' + fmtNum(ov.total_dry_bans ?? 0)],
    ['Active IPs', fmtNum(ov.active_ips ?? 0), fmtNum(ov.lines_processed ?? 0) + ' lines processed'],
    ['Feedback (TP / FP)', fmtNum(ov.feedback_tp ?? 0) + ' / ' + fmtNum(ov.feedback_fp ?? 0), 'uptime ' + fmtNum(ov.uptime_sec ?? 0) + 's'],
    ['Services', fmtNum(enabledSvcs.length), enabledSvcs.join(', ') || 'collector-only'],
  ];
  qs('kpi-grid').innerHTML = kpis.map(([k,v,s]) =>
    `<div class="kpi-cell"><div class="kpi-label">\${esc(k)}</div><div class="kpi-val">\${esc(v)}</div><div class="kpi-sub">\${esc(s)}</div></div>`
  ).join('');

  const svcs = ov.services || {};
  const svcNames = Object.keys(svcs);
  qs('services-meta').textContent = svcNames.length ? svcNames.length + ' active' : 'collector-only';
  if (!svcNames.length) {
    qs('services-grid').innerHTML = '<table><tbody><tr><td class="empty-cell">Collector-only mode.</td></tr></tbody></table>';
  } else {
    const rows = svcNames.map(name => {
      const s = svcs[name];
      const dotCol = SVC_COLORS[name] || '#6c7380';
      const seqLabel = s.sequence_active
        ? `<span class="pill ro">\${esc(s.sequence_arch || 'gru')}</span>`
        : `<span class="pill plain">off</span>`;
      return `<tr>
        <td><span class="svc-tag"><i class="swatch" style="background:\${dotCol}"></i>\${esc(name.toUpperCase())}</span></td>
        <td><span class="mono">\${esc(s.engine_mode)}</span></td>
        <td>\${seqLabel}</td>
        <td class="num">\${fmtNum(s.active_ips)} / \${fmtNum(s.tracked_subnets)}</td>
        <td class="num">\${fmtNum(s.active_bans)} / \${fmtNum(s.total_bans)}</td>
        <td class="num">\${fmtNum(s.lines_processed)}</td>
        <td class="mono">\${esc(s.actuator_mode)} <span class="sub">(\${esc(s.jail_name)})</span></td>
      </tr>`;
    }).join('');
    qs('services-grid').innerHTML = `<table>
      <thead>
        <tr>
          <th>Service</th>
          <th>Engine</th>
          <th>Sequence</th>
          <th class="num">Active IPs / Subnets</th>
          <th class="num">Bans (Active / Total)</th>
          <th class="num">Lines Processed</th>
          <th>Actuator / Jail</th>
        </tr>
      </thead>
      <tbody>\${rows}</tbody>
    </table>`;
  }

  const { data: an } = await apiFetch('/api/v1/analytics?window=86400&tenant=' + encodeURIComponent(tid));
  if (an && an.ok) {
    renderStackedTimeline(an.timeseries || []);
    renderMemberDonut((an.summary && an.summary.by_member) || {});
    renderGeoBars((an.summary && an.summary.by_country) || {});
    renderScoreHist(an.score_histogram || []);
  }
}

function emptySvgText(msg) {
  return `<text x="50%" y="50%" text-anchor="middle" dominant-baseline="middle" fill="#6c7380" font-size="12" font-family="Inter, system-ui, sans-serif">\${esc(msg)}</text>`;
}

function renderStackedTimeline(points) {
  const svg = qs('ts-chart');
  const legend = qs('ts-legend');
  if (!points.length) {
    svg.innerHTML = emptySvgText('No ban activity recorded yet.');
    legend.innerHTML = '<span class="panel-meta">60m · stacked</span>';
    return;
  }
  const padL = 34, padR = 12, padT = 12, padB = 26;
  const W = 560, H = 190, plotW = W - padL - padR, plotH = H - padT - padB;
  const baseY = padT + plotH;
  const rawMax = Math.max(1, ...points.map(p => p.total || 0));
  const maxV = Math.ceil(rawMax / 2) * 2 || 2;
  const midV = maxV / 2;

  let grid = '';
  [0, 0.5, 1].forEach(frac => {
    const y = baseY - frac * plotH;
    const val = Math.round(frac * maxV);
    const dash = frac === 0 ? '' : ' stroke-dasharray="3 3"';
    const col = frac === 0 ? '#2f3542' : '#222630';
    grid += `<line x1="\${padL}" y1="\${y}" x2="\${W - padR}" y2="\${y}" stroke="\${col}"\${dash}/>`;
    grid += `<text x="\${padL - 8}" y="\${y + 3.5}" text-anchor="end" fill="#6c7380" font-size="10" font-family="ui-monospace, monospace">\${val}</text>`;
  });

  const step = plotW / points.length;
  const bw = Math.max(4, Math.min(28, step - 3));
  let bars = '';
  const seen = new Set();
  const svcOrder = ['http', 'ssh', 'smtp', 'ftp', 'vpn'];

  points.forEach((p, i) => {
    const x = padL + i * step + (step - bw) / 2;
    const svcs = p.services || {};
    let yCursor = baseY;
    const keys = Object.keys(svcs).sort((a, b) => {
      const ia = svcOrder.indexOf(a), ib = svcOrder.indexOf(b);
      return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
    });
    if (keys.length) {
      keys.forEach((s, ki) => {
        if (!svcs[s]) return;
        seen.add(s);
        const segH = Math.max(2, (svcs[s] / maxV) * plotH);
        yCursor -= segH;
        const drawH = ki === 0 ? segH : Math.max(1, segH - 1);
        const col = SVC_COLORS[s] || '#6b8cae';
        bars += `<rect x="\${x.toFixed(1)}" y="\${yCursor.toFixed(1)}" width="\${bw.toFixed(1)}" height="\${drawH.toFixed(1)}" fill="\${col}" rx="1"><title>\${fmtTs(p.ts)} \${esc(s)}: \${svcs[s]}</title></rect>`;
      });
    } else if (p.total > 0) {
      const h = Math.max(2, (p.total / maxV) * plotH);
      bars += `<rect x="\${x.toFixed(1)}" y="\${(baseY - h).toFixed(1)}" width="\${bw.toFixed(1)}" height="\${h.toFixed(1)}" fill="#6b8cae" rx="1"><title>\${fmtTs(p.ts)}: \${p.total}</title></rect>`;
    }
  });

  // X-axis ticks (start, middle, end)
  let xTicks = '';
  const tickIdxs = points.length >= 3 ? [0, Math.floor((points.length - 1) / 2), points.length - 1] : [0, points.length - 1];
  [...new Set(tickIdxs)].forEach(idx => {
    const p = points[idx];
    const x = padL + idx * step + step / 2;
    const anchor = idx === 0 ? 'start' : (idx === points.length - 1 ? 'end' : 'middle');
    xTicks += `<text x="\${x.toFixed(1)}" y="\${H - 8}" text-anchor="\${anchor}" fill="#6c7380" font-size="10" font-family="ui-monospace, monospace">\${fmtTs(p.ts)}</text>`;
  });

  svg.innerHTML = grid + bars + xTicks;
  const orderedSeen = [...seen].sort((a, b) => svcOrder.indexOf(a) - svcOrder.indexOf(b));
  legend.innerHTML = orderedSeen.length
    ? orderedSeen.map(s => `<span class="legend-item"><i class="swatch" style="background:\${SVC_COLORS[s]||'#6b8cae'}"></i>\${esc(s)}</span>`).join('')
    : '<span class="panel-meta">60m · total</span>';
}

function renderMemberDonut(byMember) {
  const svg = qs('member-donut');
  const entries = Object.entries(byMember).sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((a, [,v]) => a + v, 0);
  if (!total) {
    svg.innerHTML = emptySvgText('No ensemble decisions yet.');
    return;
  }
  const cx = 92, cy = 95, r = 64, circ = 2 * Math.PI * r;
  let offset = 0, segs = `<circle cx="\${cx}" cy="\${cy}" r="\${r}" fill="none" stroke="#1b1e26" stroke-width="14"/>`;
  let leg = '';
  const visible = entries.slice(0, 7);
  const startY = Math.max(26, Math.round(95 - (visible.length * 22) / 2) + 8);
  entries.forEach(([k, v], i) => {
    const col = PALETTE[i % PALETTE.length];
    const frac = v / total;
    const len = frac * circ;
    const gap = entries.length > 1 ? 1.5 : 0;
    const drawLen = Math.max(0.5, len - gap);
    segs += `<circle cx="\${cx}" cy="\${cy}" r="\${r}" fill="none" stroke="\${col}" stroke-width="14" stroke-dasharray="\${drawLen.toFixed(2)} \${(circ - drawLen).toFixed(2)}" stroke-dashoffset="\${(-offset).toFixed(2)}" transform="rotate(-90 \${cx} \${cy})"><title>\${esc(k)}: \${v} (\${(frac*100).toFixed(1)}%)</title></circle>`;
    offset += len;
    if (i < visible.length) {
      const y = startY + i * 22;
      const pct = Math.round(frac * 100) + '%';
      leg += `<g transform="translate(196, \${y})">
        <rect x="0" y="-8" width="8" height="8" rx="2" fill="\${col}"/>
        <text x="15" y="-1" fill="#e6e8ec" font-size="11.5" font-family="ui-monospace, monospace">\${esc(k)}</text>
        <text x="184" y="-1" text-anchor="end" fill="#e6e8ec" font-size="11.5" font-family="ui-monospace, monospace">\${fmtNum(v)}</text>
        <text x="224" y="-1" text-anchor="end" fill="#6c7380" font-size="11" font-family="ui-monospace, monospace">\${pct}</text>
      </g>`;
    }
  });
  segs += `<text x="\${cx}" y="\${cy + 2}" text-anchor="middle" fill="#e6e8ec" font-size="21" font-weight="600" font-family="ui-monospace, monospace">\${fmtNum(total)}</text>`;
  segs += `<text x="\${cx}" y="\${cy + 18}" text-anchor="middle" fill="#6c7380" font-size="10" font-family="Inter, system-ui, sans-serif">decisions</text>`;
  svg.innerHTML = segs + leg;
}

function renderGeoBars(byCountry) {
  const svg = qs('geo-chart');
  const allEntries = Object.entries(byCountry).sort((a, b) => b[1] - a[1]);
  const total = allEntries.reduce((a, [,v]) => a + v, 0);
  const entries = allEntries.slice(0, 6);
  if (!entries.length) {
    svg.innerHTML = emptySvgText('No GeoIP country data yet.');
    return;
  }
  const maxV = Math.max(1, ...entries.map(([,v]) => v));
  const barX = 48, barMaxW = 326, barH = 11, rowGap = 27, startY = 20;
  svg.innerHTML = entries.map(([cc, v], i) => {
    const y = startY + i * rowGap;
    const w = Math.max(4, Math.round((v / maxV) * barMaxW));
    const pct = total ? Math.round((v / total) * 100) + '%' : '0%';
    const fillCol = i === 0 ? '#82a0bf' : '#6b8cae';
    return `<g>
      <text x="10" y="\${y + 9.5}" fill="#e6e8ec" font-size="11.5" font-weight="500" font-family="ui-monospace, monospace">\${esc(cc)}</text>
      <rect x="\${barX}" y="\${y}" width="\${barMaxW}" height="\${barH}" rx="2" fill="#181c23"/>
      <rect x="\${barX}" y="\${y}" width="\${w}" height="\${barH}" rx="2" fill="\${fillCol}"><title>\${esc(cc)}: \${v} (\${pct})</title></rect>
      <text x="412" y="\${y + 9.5}" text-anchor="end" fill="#e6e8ec" font-size="11.5" font-family="ui-monospace, monospace">\${fmtNum(v)}</text>
      <text x="450" y="\${y + 9.5}" text-anchor="end" fill="#6c7380" font-size="11" font-family="ui-monospace, monospace">\${pct}</text>
    </g>`;
  }).join('');
}

function renderScoreHist(bins) {
  const svg = qs('score-hist');
  if (!bins.length || bins.every(b => !b.count)) {
    svg.innerHTML = emptySvgText('No score histogram data yet.');
    return;
  }
  const padL = 32, padR = 14, padT = 20, padB = 28;
  const W = 460, H = 190, plotW = W - padL - padR, plotH = H - padT - padB;
  const baseY = padT + plotH;
  const rawMax = Math.max(1, ...bins.map(b => b.count));
  const maxV = Math.ceil(rawMax / 2) * 2 || 2;

  let grid = '';
  [0, 0.5, 1].forEach(frac => {
    const y = baseY - frac * plotH;
    const val = Math.round(frac * maxV);
    const dash = frac === 0 ? '' : ' stroke-dasharray="3 3"';
    const col = frac === 0 ? '#2f3542' : '#222630';
    grid += `<line x1="\${padL}" y1="\${y}" x2="\${W - padR}" y2="\${y}" stroke="\${col}"\${dash}/>`;
    grid += `<text x="\${padL - 8}" y="\${y + 3.5}" text-anchor="end" fill="#6c7380" font-size="10" font-family="ui-monospace, monospace">\${val}</text>`;
  });

  const slot = plotW / bins.length;
  const bw = Math.max(18, slot - 12);
  let bars = '';
  bins.forEach((b, i) => {
    const x = padL + i * slot + (slot - bw) / 2;
    const h = b.count > 0 ? Math.max(2, (b.count / maxV) * plotH) : 0;
    const col = i >= 4 ? '#a64d50' : (i === 3 ? '#9c7c48' : '#4b5563');
    if (h > 0) {
      bars += `<rect x="\${x.toFixed(1)}" y="\${(baseY - h).toFixed(1)}" width="\${bw.toFixed(1)}" height="\${h.toFixed(1)}" rx="2" fill="\${col}"><title>\${esc(b.bucket)}: \${b.count}</title></rect>`;
      bars += `<text x="\${(x + bw / 2).toFixed(1)}" y="\${(baseY - h - 5).toFixed(1)}" text-anchor="middle" fill="#9aa1ad" font-size="10" font-family="ui-monospace, monospace">\${b.count}</text>`;
    }
    bars += `<text x="\${(x + bw / 2).toFixed(1)}" y="\${H - 9}" text-anchor="middle" fill="#6c7380" font-size="10" font-family="ui-monospace, monospace">\${esc(b.bucket)}</text>`;
  });

  // Exact 0.90 threshold boundary (between bin 3 "0.8-0.9" and bin 4 "0.9-0.95")
  const threshIdx = bins.findIndex(b => String(b.bucket || '').startsWith('0.9'));
  let refLine = '';
  if (threshIdx > 0) {
    const tx = padL + threshIdx * slot;
    refLine = `<line x1="\${tx.toFixed(1)}" y1="\${padT - 4}" x2="\${tx.toFixed(1)}" y2="\${baseY}" stroke="#9aa1ad" stroke-width="1" stroke-dasharray="3 3" opacity="0.8"/>
      <text x="\${tx.toFixed(1)}" y="\${padT - 8}" text-anchor="middle" fill="#9aa1ad" font-size="9.5" font-family="ui-monospace, monospace">0.90</text>`;
  }

  svg.innerHTML = grid + bars + refLine;
}

async function loadDecisions() {
  const p = new URLSearchParams({ tenant: curTenant(), service: qs('f-service').value, action: qs('f-action').value, node: qs('f-node').value.trim(), limit: '100' });
  const { status, data: res } = await apiFetch('/api/v1/decisions?' + p.toString());
  if (status === 401) {
    setAuthBanner(true);
    qs('dec-body').innerHTML = '<tr><td colspan="10" class="empty-cell">Authentication required (HTTP 401).</td></tr>';
    return;
  }
  if (!res || !res.ok) return;
  qs('dec-meta').textContent = fmtNum(res.total ?? 0) + ' total';
  qs('dec-body').innerHTML = (res.decisions || []).map(d => {
    const sc = [d.score_if, d.score_sup, d.score_seq, d.score_final].map(x => x == null ? '-' : Number(x).toFixed(2)).join(' / ');
    const svcCol = SVC_COLORS[d.service] || '#6c7380';
    const actCls = d.action === 'ban' ? 'bad' : (d.action === 'dry_ban' ? 'rw' : 'plain');
    return `<tr>
      <td class="mono">\${fmtTs(d.timestamp)}</td>
      <td class="mono">\${esc(d.tenant_id || 'default')}</td>
      <td class="mono">\${esc(d.node_id)}</td>
      <td><span class="svc-tag"><i class="swatch" style="background:\${svcCol}"></i>\${esc(d.service)}</span></td>
      <td class="mono"><a href="#" class="link-ip" onclick="inspectIp('\${esc(d.ip)}');return false;">\${esc(d.ip)}</a></td>
      <td><span class="pill \${actCls}">\${esc(d.action)}</span></td>
      <td class="mono">\${esc(d.member)}</td>
      <td class="num">\${sc}</td>
      <td class="mono">\${esc(d.country || '-')}\${d.asn ? ' · AS' + d.asn : ''}</td>
      <td class="wrap">\${esc(d.reason)}</td>
    </tr>`;
  }).join('') || '<tr><td colspan="10" class="empty-cell">No decisions recorded yet.</td></tr>';
}

async function loadTenants() {
  const { status, data: res } = await apiFetch('/api/v1/tenants');
  if (status === 401) { setAuthBanner(true); return; }
  if (res && res.ok) {
    const sel = qs('tenant-sel'), prev = sel.value;
    sel.innerHTML = (res.tenants || []).map(t => `<option value="\${esc(t.id)}">\${esc(t.id)}</option>`).join('') || '<option value="default">default</option>';
    if ([...sel.options].some(o => o.value === prev)) sel.value = prev;
    qs('tenants-body').innerHTML = (res.tenants || []).map(t => `<tr>
      <td class="mono strong">\${esc(t.id)}</td>
      <td>\${esc(t.display_name)}</td>
      <td><span class="pill \${t.enabled ? 'ro' : 'bad'}">\${t.enabled ? 'enabled' : 'disabled'}</span></td>
      <td class="num">\${t.id === 'default' ? '<span class="sub">system</span>' : `<button class="danger sm" type="button" onclick="delTenant('\${esc(t.id)}')">Delete</button>`}</td>
    </tr>`).join('');
  }
  const { data: wl } = await apiFetch('/api/v1/whitelists?tenant=' + encodeURIComponent(curTenant()));
  if (wl && wl.ok) {
    qs('wl-body').innerHTML = (wl.whitelists || []).map(w => `<tr>
      <td class="mono">\${w.id}</td>
      <td class="mono">\${esc(w.tenant_id)}</td>
      <td class="mono strong">\${esc(w.cidr)}</td>
      <td class="wrap">\${esc(w.comment)}</td>
      <td class="num"><button class="danger sm" type="button" onclick="delWl(\${w.id})">Delete</button></td>
    </tr>`).join('') || '<tr><td colspan="5" class="empty-cell">No dynamic whitelist entries.</td></tr>';
  }
}

async function loadPlugins() {
  const { status, data: res } = await apiFetch('/api/v1/plugins');
  if (status === 401) {
    qs('plugins-body').innerHTML = '<tr><td colspan="8" class="empty-cell">Authentication required (HTTP 401).</td></tr>';
    return;
  }
  if (!res || !res.ok) return;
  qs('plugins-body').innerHTML = (res.plugins || []).map(p => `<tr>
    <td class="mono strong">\${esc(p.name)}</td>
    <td>\${esc(p.kind)}</td>
    <td class="mono">\${esc(p.version)}</td>
    <td class="mono">\${esc((p.services || []).join(', ') || '*')}</td>
    <td><span class="pill \${p.status === 'loaded' ? 'ro' : 'bad'}">\${esc(p.status)}</span></td>
    <td class="num">\${fmtNum(p.invocations)}</td>
    <td class="num">\${fmtNum(p.errors)}</td>
    <td class="num"><button class="sec sm" type="button" onclick="togglePlugin('\${esc(p.name)}', \${!p.enabled})">\${p.enabled ? 'Disable' : 'Enable'}</button></td>
  </tr>`).join('') || '<tr><td colspan="8" class="empty-cell">No plugins loaded.</td></tr>';
}

async function loadAudit() {
  const tid = curTenant();
  qs('aud-scope-hint').textContent = 'table: ' + tid + ' · verify: global';
  const { status, data: res } = await apiFetch('/api/v1/audit?limit=100&tenant=' + encodeURIComponent(tid));
  if (status !== 200 || !res || !res.ok) {
    qs('audit-body').innerHTML = `<tr><td colspan="9" class="empty-cell">Audit view requires auditor/admin API key (HTTP \${status}).</td></tr>`;
    return;
  }
  qs('audit-body').innerHTML = (res.entries || []).map(e => `<tr>
    <td class="num">\${e.id}</td>
    <td class="mono">\${fmtTs(e.timestamp)}</td>
    <td class="mono">\${esc(e.tenant_id)}</td>
    <td>\${esc(e.actor)}</td>
    <td><span class="pill info">\${esc(e.role)}</span></td>
    <td class="mono strong">\${esc(e.action)}</td>
    <td class="mono">\${esc(e.target)}</td>
    <td><span class="pill \${e.outcome === 'ok' ? 'ro' : 'bad'}">\${esc(e.outcome)}</span></td>
    <td class="mono" title="\${esc(e.entry_hash)}">\${esc((e.entry_hash || '').slice(0, 12))}…</td>
  </tr>`).join('') || '<tr><td colspan="9" class="empty-cell">No audit records for this tenant yet.</td></tr>';
}

async function loadNodes() {
  const { status, data: res } = await apiFetch('/api/v1/nodes');
  if (status === 401) {
    qs('nodes-body').innerHTML = '<tr><td colspan="7" class="empty-cell">Authentication required (HTTP 401).</td></tr>';
    return;
  }
  if (!res || !res.ok) return;
  qs('nodes-body').innerHTML = (res.nodes || []).map(n => `<tr>
    <td class="mono strong">\${esc(n.node_id)}</td>
    <td>\${esc(n.hostname)}</td>
    <td><span class="pill plain">\${esc(n.role)}</span></td>
    <td><span class="pill \${n.status === 'online' ? 'ro' : 'bad'}">\${esc(n.status)}</span></td>
    <td class="num">\${n.last_seen_ago_sec}s ago</td>
    <td class="num">\${fmtNum(n.uptime_sec)}s</td>
    <td class="mono">\${esc(n.version)}</td>
  </tr>`).join('') || '<tr><td colspan="7" class="empty-cell">No remote cluster nodes registered.</td></tr>';
}

async function inspectIp(ip) {
  qs('ex-ip').value = ip;
  document.querySelector('[data-tab="explain"]').click();
  await runExplain();
}
async function runExplain() {
  const ip = qs('ex-ip').value.trim();
  if (!ip) return;
  const { data } = await apiFetch('/api/v1/explain?ip=' + encodeURIComponent(ip) + '&service=' + encodeURIComponent(qs('ex-svc').value) + '&tenant=' + encodeURIComponent(curTenant()));
  qs('ex-out').textContent = JSON.stringify(data, null, 2);
}
async function runAction(action) {
  const ip = qs('ex-ip').value.trim(), svc = qs('ex-svc').value;
  const { data } = await apiFetch('/api/v1/actions/' + action, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip, service: svc === 'all' ? 'http' : svc, tenant: curTenant() })
  });
  qs('ex-out').textContent = JSON.stringify(data, null, 2);
}
async function delTenant(id) { await apiFetch('/api/v1/tenants/' + encodeURIComponent(id), { method: 'DELETE' }); loadTenants(); }
async function delWl(id) { await apiFetch('/api/v1/whitelists/' + id, { method: 'DELETE' }); loadTenants(); }
async function togglePlugin(name, en) { await apiFetch('/api/v1/plugins/' + encodeURIComponent(name) + '/' + (en ? 'enable' : 'disable'), { method: 'POST' }); loadPlugins(); }

async function exportAudit(fmt) {
  const { text } = await apiFetch('/api/v1/audit/export?format=' + fmt + '&tenant=' + encodeURIComponent(curTenant()));
  if (!text) return;
  const blob = new Blob([text], { type: 'text/plain' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'mlban_audit.' + fmt;
  a.click();
}

function refreshAll() {
  loadOverview();
  loadDecisions();
  loadTenants();
  loadPlugins();
  loadAudit();
  loadNodes();
}

document.querySelectorAll('.tab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    const t = btn.dataset.tab;
    qs('view-title').textContent = VIEW_TITLES[t] || t;
    ['overview', 'decisions', 'explain', 'tenants', 'plugins', 'audit', 'cluster'].forEach(k => qs('tab-' + k).classList.toggle('hidden', k !== t));
    if (t === 'decisions') loadDecisions();
    if (t === 'tenants') loadTenants();
    if (t === 'plugins') loadPlugins();
    if (t === 'audit') loadAudit();
    if (t === 'cluster') loadNodes();
  });
});

qs('auth-form').addEventListener('submit', e => { e.preventDefault(); refreshAll(); });
qs('api-key').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); refreshAll(); } });
qs('refresh-btn').onclick = refreshAll;
qs('tenant-sel').onchange = () => { loadOverview(); loadDecisions(); loadTenants(); loadAudit(); };
qs('f-apply').onclick = loadDecisions;
qs('ex-go').onclick = runExplain;
qs('adm-ban').onclick = () => runAction('ban');
qs('adm-unban').onclick = () => runAction('unban');
qs('t-create').onclick = async () => {
  await apiFetch('/api/v1/tenants', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: qs('t-id').value.trim(), display_name: qs('t-name').value.trim() }) });
  loadTenants();
};
qs('wl-add').onclick = async () => {
  await apiFetch('/api/v1/whitelists', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ tenant: curTenant(), cidr: qs('wl-cidr').value.trim(), comment: qs('wl-comment').value.trim() }) });
  loadTenants();
};
qs('pl-reload').onclick = async () => { await apiFetch('/api/v1/plugins/reload', { method: 'POST' }); loadPlugins(); };
qs('aud-verify').onclick = async () => {
  const { data } = await apiFetch('/api/v1/audit/verify');
  const pill = qs('aud-status');
  if (data && data.ok) { pill.textContent = 'VALID (' + data.checked + ' entries)'; pill.className = 'pill ro'; }
  else { pill.textContent = 'BROKEN: ' + ((data && data.reason) || 'error'); pill.className = 'pill bad'; }
};
qs('aud-exp-jsonl').onclick = () => exportAudit('jsonl');
qs('aud-exp-csv').onclick = () => exportAudit('csv');
qs('aud-exp-cef').onclick = () => exportAudit('cef');

loadTenants();
loadOverview();
setInterval(loadOverview, 10000);
</script>
</body>
</html>
"""

end # module WebUI
