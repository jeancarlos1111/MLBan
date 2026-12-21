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

mutable struct WebUIServer
    cfg::WebUIConfig
    overview_fn::Function
    decisions_fn::Function
    timeseries_fn::Function
    explain_fn::Function
    nodes_fn::Function
    action_fn::Function
    cluster_fn::Union{Function,Nothing}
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
        nothing,
        0,
        Ref(false),
        nothing,
    )
end

function _write_http(sock::IO, status::AbstractString, content_type::AbstractString, body::AbstractString; is_html::Bool=false)
    sec_hdrs = is_html ?
        "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'\r\n" :
        "X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n"
    resp = "HTTP/1.1 $(status)\r\n" *
           "Content-Type: $(content_type)\r\n" *
           sec_hdrs *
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
        elseif method == "GET" && path == "/healthz"
            _write_http(sock, "200 OK", "application/json; charset=utf-8", "{\"ok\":true,\"webui\":true,\"allow_actions\":$(ui.cfg.allow_actions)}")
            return
        end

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
# Embedded Zero-Dependency Observability SPA (HTML + CSS + Vanilla JS + SVG)
# ---------------------------------------------------------------------------

const _INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MLBan v0.3.0 — Observability</title>
<style>
  :root {
    --bg: #0b1120; --panel: #111827; --border: #1f2937; --text: #e5e7eb;
    --muted: #9ca3af; --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b; --bad: #ef4444;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); font-size: 14px; }
  header { display: flex; justify-content: space-between; align-items: center; padding: 14px 22px; background: var(--panel); border-bottom: 1px solid var(--border); flex-wrap: wrap; gap: 10px; }
  .brand { font-weight: 700; font-size: 16px; letter-spacing: 0.3px; display: flex; align-items: center; gap: 10px; }
  .pill { font-size: 11px; padding: 2px 8px; border-radius: 999px; background: #1e293b; color: var(--accent); font-family: var(--mono); }
  .pill.ro { color: var(--ok); }
  .pill.rw { color: var(--warn); }
  .pill.bad { color: var(--bad); background: rgba(239,68,68,0.12); }
  main { max-width: 1360px; margin: 0 auto; padding: 18px 22px; display: grid; gap: 16px; }
  .grid-kpi { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
  .card h3 { margin: 0 0 8px 0; font-size: 12px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--muted); }
  .kpi { font-size: 24px; font-weight: 700; font-family: var(--mono); }
  .sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
  .services-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; }
  .row { display: flex; justify-content: space-between; gap: 8px; margin: 4px 0; font-size: 13px; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; }
  code, .mono { font-family: var(--mono); }
  input, select, button { background: #0f172a; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 6px 10px; font-size: 13px; }
  button { cursor: pointer; background: #1d4ed8; border-color: #2563eb; font-weight: 600; }
  button.sec { background: #1e293b; border-color: #334155; }
  button.danger { background: #991b1b; border-color: #dc2626; }
  .toolbar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 10px; }
  .tabs { display: flex; gap: 8px; }
  .tab { background: transparent; border: 1px solid var(--border); color: var(--muted); }
  .tab.active { background: #1e293b; color: var(--text); border-color: var(--accent); }
  .bar-bg { background: #1e293b; height: 8px; border-radius: 4px; overflow: hidden; margin-top: 4px; }
  .bar-fg { background: var(--accent); height: 100%; }
  .bar-fg.bad { background: var(--bad); }
  pre { background: #020617; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; font-size: 12px; }
  .hidden { display: none; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>MLBan v0.3.0</span>
    <span id="role-pill" class="pill">standalone</span>
    <span id="mode-pill" class="pill ro">read-only</span>
  </div>
  <div class="toolbar" style="margin:0">
    <div class="tabs">
      <button class="tab active" data-tab="overview">Overview</button>
      <button class="tab" data-tab="decisions">Decisions</button>
      <button class="tab" data-tab="explain">Forensic Explain</button>
      <button class="tab" data-tab="cluster">Cluster Nodes</button>
    </div>
    <button id="refresh-btn" class="sec">Refresh</button>
  </div>
</header>

<main>
  <section id="tab-overview">
    <div class="grid-kpi" id="kpi-grid"></div>
    <div class="card" style="margin-top:14px">
      <h3>Services (HTTP / SSH / SMTP / FTP / VPN)</h3>
      <div class="services-grid" id="services-grid"></div>
    </div>
    <div class="card" style="margin-top:14px">
      <h3>Ban Activity (Last 60m)</h3>
      <svg id="ts-chart" viewBox="0 0 800 140" width="100%" height="140"></svg>
    </div>
  </section>

  <section id="tab-decisions" class="hidden">
    <div class="card">
      <div class="toolbar">
        <select id="f-service"><option value="">All services</option><option>http</option><option>ssh</option><option>smtp</option><option>ftp</option><option>vpn</option></select>
        <select id="f-action"><option value="">All actions</option><option>ban</option><option>dry_ban</option><option>circuit_break</option></select>
        <input id="f-node" placeholder="Filter node_id..." />
        <button id="f-apply" class="sec">Apply</button>
      </div>
      <div style="overflow-x:auto">
        <table>
          <thead><tr><th>Time</th><th>Node</th><th>Service</th><th>IP</th><th>Action</th><th>Member</th><th>Scores (IF/Sup/Seq/Final)</th><th>GeoIP</th><th>Reason</th></tr></thead>
          <tbody id="dec-body"></tbody>
        </table>
      </div>
    </div>
  </section>

  <section id="tab-explain" class="hidden">
    <div class="card">
      <div class="toolbar">
        <input id="ex-ip" placeholder="IP address (e.g. 203.0.113.45)" style="min-width:240px" />
        <select id="ex-svc"><option value="all">All services</option><option>http</option><option>ssh</option><option>smtp</option><option>ftp</option><option>vpn</option></select>
        <button id="ex-go">Explain IP</button>
      </div>
      <div id="admin-box" class="toolbar hidden">
        <input id="adm-token" type="password" placeholder="Admin Bearer Token" />
        <button id="adm-ban" class="danger">Ban IP</button>
        <button id="adm-unban" class="sec">Unban IP (FP)</button>
      </div>
      <pre id="ex-out">Enter an IP address and click "Explain IP" to inspect live ensemble features, GRU/LSTM sequence score, GeoIP/Intel context, and SQLite history.</pre>
    </div>
  </section>

  <section id="tab-cluster" class="hidden">
    <div class="card">
      <h3>Connected Cluster Nodes</h3>
      <table>
        <thead><tr><th>Node ID</th><th>Hostname</th><th>Role</th><th>Status</th><th>Last Seen</th><th>Uptime</th><th>Version</th></tr></thead>
        <tbody id="nodes-body"></tbody>
      </table>
    </div>
  </section>
</main>

<script>
const qs = id => document.getElementById(id);
let allowActions = false;

function fmtTs(t) { return t ? new Date(t * 1000).toLocaleTimeString() : '-'; }
function esc(s) { return String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }

async function apiGet(url) {
  const r = await fetch(url);
  return await r.json();
}

async function loadOverview() {
  const ov = await apiGet('/api/v1/overview');
  if (!ov.ok) return;
  allowActions = !!ov.webui_allow_actions;
  qs('role-pill').textContent = (ov.cluster && ov.cluster.role) ? ov.cluster.role : 'standalone';
  qs('mode-pill').textContent = allowActions ? 'admin-enabled' : 'read-only';
  qs('mode-pill').className = 'pill ' + (allowActions ? 'rw' : 'ro');
  qs('admin-box').classList.toggle('hidden', !allowActions);

  const kpis = [
    ['Active Bans', ov.active_bans ?? 0, 'Total: ' + (ov.total_bans ?? 0) + ' / Dry: ' + (ov.total_dry_bans ?? 0)],
    ['Active IPs', ov.active_ips ?? 0, 'Lines: ' + (ov.lines_processed ?? 0)],
    ['Feedback (TP / FP)', (ov.feedback_tp ?? 0) + ' / ' + (ov.feedback_fp ?? 0), 'Uptime: ' + (ov.uptime_sec ?? 0) + 's'],
    ['Services Enabled', (ov.enabled_services || []).length, (ov.enabled_services || []).join(', ') || 'collector-only'],
  ];
  qs('kpi-grid').innerHTML = kpis.map(([k,v,s]) => `<div class="card"><h3>\${esc(k)}</h3><div class="kpi">\${esc(v)}</div><div class="sub">\${esc(s)}</div></div>`).join('');

  const svcs = ov.services || {};
  qs('services-grid').innerHTML = Object.keys(svcs).map(name => {
    const s = svcs[name];
    const seqBadge = s.sequence_active ? `<span class="pill">\${esc(s.sequence_arch || 'gru')}</span>` : '<span class="pill">seq:off</span>';
    return `<div class="card">
      <div class="row"><strong>\${esc(name.toUpperCase())}</strong><span><span class="pill">\${esc(s.engine_mode)}</span> \${seqBadge}</span></div>
      <div class="row"><span class="sub">Active IPs / Subnets</span><span class="mono">\${s.active_ips} / \${s.tracked_subnets}</span></div>
      <div class="row"><span class="sub">Active / Total Bans</span><span class="mono">\${s.active_bans} / \${s.total_bans}</span></div>
      <div class="row"><span class="sub">Lines Processed</span><span class="mono">\${s.lines_processed}</span></div>
      <div class="row"><span class="sub">Actuator</span><span class="mono">\${esc(s.actuator_mode)} (\${esc(s.jail_name)})</span></div>
    </div>`;
  }).join('') || '<div class="sub">Collector-only mode (no local log pipelines).</div>';

  const ts = await apiGet('/api/v1/timeseries?window=3600');
  renderChart(ts.points || []);
}

function renderChart(points) {
  const svg = qs('ts-chart');
  if (!points.length) {
    svg.innerHTML = '<text x="20" y="75" fill="#9ca3af" font-size="13">No ban events in the last 60 minutes.</text>';
    return;
  }
  const maxV = Math.max(1, ...points.map(p => p.total));
  const w = 780 / Math.max(points.length, 1);
  svg.innerHTML = points.map((p, i) => {
    const h = Math.max(4, Math.round((p.total / maxV) * 110));
    const x = 10 + i * w;
    const y = 125 - h;
    return `<rect x="\${x}" y="\${y}" width="\${Math.max(4, w - 3)}" height="\${h}" rx="2" fill="#38bdf8"><title>\${fmtTs(p.ts)}: \${p.total}</title></rect>`;
  }).join('');
}

async function loadDecisions() {
  const params = new URLSearchParams({
    service: qs('f-service').value,
    action: qs('f-action').value,
    node: qs('f-node').value.trim(),
    limit: '100',
  });
  const res = await apiGet('/api/v1/decisions?' + params.toString());
  const rows = res.decisions || [];
  qs('dec-body').innerHTML = rows.map(d => {
    const sc = [d.score_if, d.score_sup, d.score_seq, d.score_final].map(x => x == null ? '-' : Number(x).toFixed(2)).join(' / ');
    return `<tr>
      <td class="mono">\${fmtTs(d.timestamp)}</td>
      <td class="mono">\${esc(d.node_id)}</td>
      <td><span class="pill">\${esc(d.service)}</span></td>
      <td class="mono"><a href="#" style="color:var(--accent)" onclick="inspectIp('\${esc(d.ip)}');return false;">\${esc(d.ip)}</a></td>
      <td><span class="pill \${d.action==='ban'?'bad':''}">\${esc(d.action)}</span></td>
      <td class="mono">\${esc(d.member)}</td>
      <td class="mono">\${sc}</td>
      <td class="mono">\${esc(d.country || '-')} \${d.asn ? 'AS'+d.asn : ''}</td>
      <td>\${esc(d.reason)}</td>
    </tr>`;
  }).join('') || '<tr><td colspan="9" class="sub">No decisions recorded yet.</td></tr>';
}

async function loadNodes() {
  const res = await apiGet('/api/v1/nodes');
  const nodes = res.nodes || [];
  qs('nodes-body').innerHTML = nodes.map(n => `<tr>
    <td class="mono">\${esc(n.node_id)}</td>
    <td>\${esc(n.hostname)}</td>
    <td><span class="pill">\${esc(n.role)}</span></td>
    <td><span class="pill \${n.status==='online'?'ro':'bad'}">\${esc(n.status)}</span></td>
    <td class="mono">\${n.last_seen_ago_sec}s ago</td>
    <td class="mono">\${n.uptime_sec}s</td>
    <td class="mono">\${esc(n.version)}</td>
  </tr>`).join('') || '<tr><td colspan="7" class="sub">No remote cluster nodes registered.</td></tr>';
}

async function inspectIp(ip) {
  qs('ex-ip').value = ip;
  document.querySelector('[data-tab="explain"]').click();
  await runExplain();
}

async function runExplain() {
  const ip = qs('ex-ip').value.trim();
  if (!ip) return;
  const svc = qs('ex-svc').value;
  const res = await apiGet('/api/v1/explain?ip=' + encodeURIComponent(ip) + '&service=' + encodeURIComponent(svc));
  qs('ex-out').textContent = JSON.stringify(res, null, 2);
}

async function runAdminAction(action) {
  const ip = qs('ex-ip').value.trim();
  const svc = qs('ex-svc').value;
  const tok = qs('adm-token').value.trim();
  const r = await fetch('/api/v1/actions/' + action, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + tok },
    body: JSON.stringify({ ip, service: svc === 'all' ? 'http' : svc }),
  });
  qs('ex-out').textContent = JSON.stringify(await r.json(), null, 2);
}

document.querySelectorAll('.tab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    const t = btn.dataset.tab;
    ['overview','decisions','explain','cluster'].forEach(k => qs('tab-' + k).classList.toggle('hidden', k !== t));
    if (t === 'decisions') loadDecisions();
    if (t === 'cluster') loadNodes();
  });
});

qs('refresh-btn').onclick = () => { loadOverview(); loadDecisions(); loadNodes(); };
qs('f-apply').onclick = loadDecisions;
qs('ex-go').onclick = runExplain;
qs('adm-ban').onclick = () => runAdminAction('ban');
qs('adm-unban').onclick = () => runAdminAction('unban');

loadOverview();
setInterval(loadOverview, 10000);
</script>
</body>
</html>
"""

end # module WebUI
