module CrowdSec

using Dates
using Downloads
using JSON3
using Logging
using SHA
using ..Types: Decision

export CrowdSecConfig, CrowdSecClient, default_crowdsec_config,
       parse_crowdsec_credentials_yaml, resolve_crowdsec_credentials,
       authenticate!, push_ban_alert!, delete_decision!, fetch_active_targets,
       check_lapi_status!, build_crowdsec_alert_payload, resolve_decision_type

const DEFAULT_LAPI_URL = "http://127.0.0.1:8080"
const DEFAULT_CREDENTIALS_PATH = "/etc/crowdsec/local_api_credentials.yaml"

struct CrowdSecConfig
    lapi_url::String
    machine_id::String
    password::String
    credentials_path::String
    decision_type::String
    captcha_escalate_score::Float32
    bantime_sec::Float64
    scenario_prefix::String
    origin::String
    timeout_sec::Float64
    sync_external_unbans::Bool
end

function default_crowdsec_config(;
    lapi_url::AbstractString="",
    machine_id::AbstractString="",
    password::AbstractString="",
    credentials_path::AbstractString=DEFAULT_CREDENTIALS_PATH,
    decision_type::AbstractString="ban",
    captcha_escalate_score::Real=0.0f0,
    bantime_sec::Real=0.0,
    scenario_prefix::AbstractString="mlban",
    origin::AbstractString="mlban",
    timeout_sec::Real=5.0,
    sync_external_unbans::Bool=true,
)::CrowdSecConfig
    return CrowdSecConfig(
        strip(String(lapi_url)),
        strip(String(machine_id)),
        String(password),
        strip(String(credentials_path)),
        lowercase(strip(String(decision_type))),
        Float32(captcha_escalate_score),
        Float64(bantime_sec),
        strip(String(scenario_prefix)),
        strip(String(origin)),
        Float64(timeout_sec),
        sync_external_unbans,
    )
end

"""
Strip inline `#` comment outside single or double quotes and unquote YAML scalar value.
"""
function _parse_yaml_scalar(raw_val::AbstractString)::String
    s = strip(raw_val)
    isempty(s) && return ""
    in_single = false
    in_double = false
    escaped = false
    end_idx = lastindex(s)
    i = firstindex(s)
    while i <= lastindex(s)
        c = s[i]
        if escaped
            escaped = false
        elseif c == '\\' && in_double
            escaped = true
        elseif c == '\'' && !in_double
            in_single = !in_single
        elseif c == '"' && !in_single
            in_double = !in_double
        elseif c == '#' && !in_single && !in_double
            prev_i = prevind(s, i)
            if i == firstindex(s) || isspace(s[prev_i])
                end_idx = prev_i
                break
            end
        end
        i = nextind(s, i)
    end
    cleaned = end_idx < firstindex(s) ? "" : strip(SubString(s, firstindex(s), end_idx))
    if length(cleaned) >= 2
        if (startswith(cleaned, '"') && endswith(cleaned, '"')) ||
           (startswith(cleaned, '\'') && endswith(cleaned, '\''))
            inner = SubString(cleaned, nextind(cleaned, firstindex(cleaned)), prevind(cleaned, lastindex(cleaned)))
            if startswith(cleaned, '"')
                return replace(String(inner), "\\\"" => "\"", "\\\\" => "\\")
            else
                return replace(String(inner), "''" => "'")
            end
        end
    end
    return String(cleaned)
end

"""
Lightweight pure-Julia reader for CrowdSec `/etc/crowdsec/local_api_credentials.yaml`.
Extracts `url`, `login`, and `password` without requiring a external YAML dependency.
"""
function parse_crowdsec_credentials_yaml(path::AbstractString)::Dict{String,String}
    out = Dict{String,String}()
    (isempty(path) || !isfile(path)) && return out
    lines = try
        readlines(path)
    catch e
        @warn "Unable to read CrowdSec credentials file" path=path exception=e
        return out
    end
    for line in lines
        t = strip(line)
        (isempty(t) || startswith(t, '#') || startswith(t, "---")) && continue
        sep = findfirst(':', t)
        sep === nothing && continue
        key = lowercase(strip(SubString(t, firstindex(t), prevind(t, sep))))
        isempty(key) && continue
        raw_val = sep < lastindex(t) ? SubString(t, nextind(t, sep), lastindex(t)) : ""
        out[key] = _parse_yaml_scalar(raw_val)
    end
    return out
end

function _normalize_base_url(u::AbstractString)::String
    s = strip(String(u))
    while endswith(s, '/')
        s = chop(s)
    end
    return s
end

"""
Resolve `(lapi_url, machine_id, password, source)` following precedence:
`CrowdSecConfig` explicit values > `ENV` (`MLBAN_CROWDSEC_*`) > `credentials_path` YAML > default LAPI URL.
"""
function resolve_crowdsec_credentials(cfg::CrowdSecConfig)::NamedTuple{(:url, :machine_id, :password, :source),Tuple{String,String,String,String}}
    yaml_creds = parse_crowdsec_credentials_yaml(cfg.credentials_path)
    env_url = strip(get(ENV, "MLBAN_CROWDSEC_LAPI_URL", ""))
    env_id  = strip(get(ENV, "MLBAN_CROWDSEC_MACHINE_ID", ""))
    env_pw  = get(ENV, "MLBAN_CROWDSEC_PASSWORD", "")

    raw_url = if !isempty(cfg.lapi_url)
        cfg.lapi_url
    elseif !isempty(env_url)
        env_url
    elseif !isempty(get(yaml_creds, "url", ""))
        yaml_creds["url"]
    else
        DEFAULT_LAPI_URL
    end

    machine_id, src = if !isempty(cfg.machine_id)
        (cfg.machine_id, "config")
    elseif !isempty(env_id)
        (env_id, "env")
    elseif !isempty(get(yaml_creds, "login", ""))
        (yaml_creds["login"], "yaml:$(cfg.credentials_path)")
    else
        ("", "missing")
    end

    password = if !isempty(cfg.password)
        cfg.password
    elseif !isempty(env_pw)
        env_pw
    else
        get(yaml_creds, "password", "")
    end

    return (url=_normalize_base_url(raw_url), machine_id=machine_id, password=password, source=src)
end

function _default_http_request(
    method::AbstractString,
    url::AbstractString,
    body::AbstractString,
    headers::Vector{Pair{String,String}};
    timeout_sec::Float64=5.0,
)::Tuple{Int,String}
    out_buf = IOBuffer()
    in_io = isempty(body) ? nothing : IOBuffer(body)
    try
        resp = Downloads.request(
            String(url);
            method=uppercase(String(method)),
            headers=headers,
            input=in_io,
            output=out_buf,
            timeout=timeout_sec,
            throw=false,
        )
        if resp isa Downloads.Response
            return (Int(resp.status), String(take!(out_buf)))
        else
            return (0, string(resp))
        end
    catch e
        return (0, sprint(showerror, e))
    end
end

function _url_encode_param(s::AbstractString)::String
    io = IOBuffer()
    for b in codeunits(String(s))
        if (0x30 <= b <= 0x39) || (0x41 <= b <= 0x5a) || (0x61 <= b <= 0x7a) ||
           b == UInt8('-') || b == UInt8('_') || b == UInt8('.') || b == UInt8('~')
            write(io, b)
        else
            write(io, '%')
            write(io, uppercase(string(b; base=16, pad=2)))
        end
    end
    return String(take!(io))
end

function _parse_rfc3339_epoch(ts_str::AbstractString)::Float64
    s = strip(String(ts_str))
    isempty(s) && return 0.0
    # Handle fractional seconds and Z / +HH:MM timezone suffixes from Go time.RFC3339
    m = match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})$", s)
    m === nothing && return 0.0
    dt = try
        DateTime(m.captures[1], dateformat"yyyy-mm-ddTHH:MM:SS")
    catch
        return 0.0
    end
    tz = m.captures[2]
    offset_sec = 0.0
    if tz != "Z"
        sign = startswith(tz, '-') ? -1.0 : 1.0
        hh = parse(Int, SubString(tz, 2, 3))
        mm = parse(Int, SubString(tz, 5, 6))
        offset_sec = sign * (hh * 3600.0 + mm * 60.0)
    end
    return Dates.datetime2unix(dt) - offset_sec
end

@inline function _format_rfc3339_utc(ts::Float64)::String
    return Dates.format(Dates.unix2datetime(ts), "yyyy-mm-ddTHH:MM:SS") * "Z"
end

function resolve_decision_type(cfg::CrowdSecConfig, score_final::Float32)::String
    if cfg.decision_type == "captcha" && cfg.captcha_escalate_score > 0.0f0 && isfinite(score_final) && score_final >= cfg.captcha_escalate_score
        return "ban"
    end
    return isempty(cfg.decision_type) ? "ban" : cfg.decision_type
end

function _scenario_name(cfg::CrowdSecConfig, service::Symbol)::String
    pref = isempty(cfg.scenario_prefix) ? "mlban" : cfg.scenario_prefix
    return "$(pref)/$(service)"
end

"""
Build a CrowdSec OpenAPI (`go-swagger`) compliant `POST /v1/alerts` JSON array payload.
Includes all required fields of `models.Alert`, `models.Source`, and `models.Decision`.
"""
function build_crowdsec_alert_payload(
    cfg::CrowdSecConfig,
    dec::Decision,
    ban_target::AbstractString;
    duration_sec::Float64,
)::Tuple{String,String}
    target = strip(String(ban_target))
    is_range = occursin('/', target)
    scope = is_range ? "Range" : "Ip"
    rem_type = resolve_decision_type(cfg, dec.score_final)
    scenario = _scenario_name(cfg, dec.service)
    scen_hash = bytes2hex(sha256(scenario))
    origin = isempty(cfg.origin) ? "mlban" : cfg.origin
    dur_sec = max(1, Int(round(duration_sec)))
    dur_str = "$(dur_sec)s"
    ts_rfc = _format_rfc3339_utc(dec.timestamp)
    score_s = isfinite(dec.score_final) ? string(round(dec.score_final; digits=4)) : "1.0"

    source_dict = Dict{String,Any}(
        "scope" => scope,
        "value" => target,
    )
    if is_range
        source_dict["range"] = target
    else
        source_dict["ip"] = target
    end
    !isempty(dec.country) && (source_dict["cn"] = dec.country)
    dec.asn > 0 && (source_dict["as_number"] = string(dec.asn))

    meta = Dict{String,String}[
        Dict("key" => "service", "value" => String(dec.service)),
        Dict("key" => "score", "value" => score_s),
        Dict("key" => "member", "value" => String(dec.member)),
        Dict("key" => "reason", "value" => dec.reason),
    ]
    !isempty(dec.intel_feeds) && push!(meta, Dict("key" => "intel_feeds", "value" => dec.intel_feeds))

    decision_dict = Dict{String,Any}(
        "duration" => dur_str,
        "origin" => origin,
        "scenario" => scenario,
        "scope" => scope,
        "type" => rem_type,
        "value" => target,
        "simulated" => false,
    )

    msg = "MLBan $(dec.service) $(rem_type) for $(target) (score=$(score_s), member=$(dec.member), reason=$(dec.reason))"
    alert_dict = Dict{String,Any}(
        "scenario" => scenario,
        "scenario_hash" => scen_hash,
        "scenario_version" => "0.2",
        "message" => msg,
        "events_count" => 1,
        "events" => Any[],
        "meta" => meta,
        "start_at" => ts_rfc,
        "stop_at" => ts_rfc,
        "capacity" => 1,
        "leakspeed" => "0",
        "simulated" => false,
        "source" => source_dict,
        "decisions" => Any[decision_dict],
    )

    return (JSON3.write(Any[alert_dict]), rem_type)
end

mutable struct CrowdSecClient
    cfg::CrowdSecConfig
    http_request::Function
    jwt_token::String
    token_expires_at::Float64
    scenarios::Vector{String}
    lock::ReentrantLock
end

function CrowdSecClient(
    cfg::CrowdSecConfig;
    http_request::Function=_default_http_request,
    scenarios::Vector{String}=String[],
)
    scens = isempty(scenarios) ? [
        _scenario_name(cfg, :http),
        _scenario_name(cfg, :ssh),
        _scenario_name(cfg, :smtp),
        _scenario_name(cfg, :ftp),
    ] : scenarios
    return CrowdSecClient(cfg, http_request, "", 0.0, scens, ReentrantLock())
end

"""
Obtain or reuse a cached CrowdSec Watcher JWT token via `POST /v1/watchers/login`.
"""
function authenticate!(client::CrowdSecClient; force::Bool=false, now_ts::Float64=time())::Tuple{Bool,String,String}
    lock(client.lock) do
        if !force && !isempty(client.jwt_token) && (client.token_expires_at == 0.0 || now_ts + 60.0 < client.token_expires_at)
            return (true, client.jwt_token, "")
        end

        creds = resolve_crowdsec_credentials(client.cfg)
        if isempty(creds.machine_id) || isempty(creds.password)
            return (false, "", "missing CrowdSec machine credentials (checked config, MLBAN_CROWDSEC_* env, and $(client.cfg.credentials_path))")
        end

        login_url = "$(creds.url)/v1/watchers/login"
        payload = JSON3.write(Dict{String,Any}(
            "machine_id" => creds.machine_id,
            "password" => creds.password,
            "scenarios" => client.scenarios,
        ))
        hdrs = Pair{String,String}[
            "Content-Type" => "application/json",
            "Accept" => "application/json",
            "User-Agent" => "MLBan-CrowdSec/0.2",
        ]
        status, body = client.http_request("POST", login_url, payload, hdrs; timeout_sec=client.cfg.timeout_sec)
        if !(200 <= status < 300)
            client.jwt_token = ""
            client.token_expires_at = 0.0
            return (false, "", "LAPI login failed (HTTP $(status)): $(first(strip(body), 240))")
        end

        parsed = try
            JSON3.read(body, Dict{String,Any})
        catch e
            return (false, "", "invalid JSON from LAPI login: $(sprint(showerror, e))")
        end
        tok = strip(string(get(parsed, "token", "")))
        if isempty(tok)
            return (false, "", "LAPI login response missing 'token'")
        end
        exp_epoch = _parse_rfc3339_epoch(string(get(parsed, "expire", "")))
        client.jwt_token = tok
        client.token_expires_at = exp_epoch > 0.0 ? exp_epoch : (now_ts + 3300.0)
        return (true, tok, "")
    end
end

function _authed_request!(
    client::CrowdSecClient,
    method::AbstractString,
    path_and_query::AbstractString,
    body::AbstractString="";
    now_ts::Float64=time(),
)::Tuple{Bool,Int,String}
    ok_auth, tok, err_auth = authenticate!(client; force=false, now_ts=now_ts)
    !ok_auth && return (false, 0, err_auth)

    creds = resolve_crowdsec_credentials(client.cfg)
    full_url = "$(creds.url)$(path_and_query)"

    for attempt in 1:2
        hdrs = Pair{String,String}[
            "Authorization" => "Bearer $(tok)",
            "Accept" => "application/json",
            "User-Agent" => "MLBan-CrowdSec/0.2",
        ]
        !isempty(body) && push!(hdrs, "Content-Type" => "application/json")

        status, resp_body = client.http_request(method, full_url, body, hdrs; timeout_sec=client.cfg.timeout_sec)
        if status == 401 && attempt == 1
            ok_re, tok_re, err_re = authenticate!(client; force=true, now_ts=now_ts)
            !ok_re && return (false, 401, err_re)
            tok = tok_re
            continue
        end
        return (200 <= status < 300, status, resp_body)
    end
    return (false, 401, "authentication retry exhausted")
end

"""
Push a ban or captcha remediation alert to CrowdSec LAPI (`POST /v1/alerts`).
Returns `(ok::Bool, decision_type::String, detail::String)`.
"""
function push_ban_alert!(
    client::CrowdSecClient,
    dec::Decision,
    ban_target::AbstractString;
    duration_sec::Float64,
    now_ts::Float64=time(),
)::Tuple{Bool,String,String}
    payload, rem_type = build_crowdsec_alert_payload(client.cfg, dec, ban_target; duration_sec=duration_sec)
    ok, status, resp_body = _authed_request!(client, "POST", "/v1/alerts", payload; now_ts=now_ts)
    if !ok
        detail = status > 0 ? "HTTP $(status): $(first(strip(resp_body), 240))" : resp_body
        return (false, rem_type, detail)
    end
    return (true, rem_type, strip(resp_body))
end

"""
Delete active CrowdSec LAPI decisions for an IP or CIDR range (`DELETE /v1/decisions`).
"""
function delete_decision!(
    client::CrowdSecClient,
    target::AbstractString;
    now_ts::Float64=time(),
)::Tuple{Bool,String}
    t = strip(String(target))
    param_key = occursin('/', t) ? "range" : "ip"
    enc_val = _url_encode_param(t)
    path = "/v1/decisions?$(param_key)=$(enc_val)"
    ok, status, resp_body = _authed_request!(client, "DELETE", path, ""; now_ts=now_ts)
    if !ok
        detail = status > 0 ? "HTTP $(status): $(first(strip(resp_body), 240))" : resp_body
        return (false, detail)
    end
    return (true, strip(resp_body))
end

"""
Query CrowdSec LAPI for currently active decision targets created by MLBan for `service`
(`GET /v1/alerts?has_active_decision=true&origin=<origin>&scenario=<prefix>/<service>`).
Returns `(ok::Bool, active_targets::Set{String}, err::String)`.
"""
function fetch_active_targets(
    client::CrowdSecClient;
    service::Symbol,
    now_ts::Float64=time(),
)::Tuple{Bool,Set{String},String}
    origin = isempty(client.cfg.origin) ? "mlban" : client.cfg.origin
    scenario = _scenario_name(client.cfg, service)
    q = "/v1/alerts?has_active_decision=true&origin=$(_url_encode_param(origin))&scenario=$(_url_encode_param(scenario))&limit=1000"
    ok, status, resp_body = _authed_request!(client, "GET", q, ""; now_ts=now_ts)
    if !ok
        detail = status > 0 ? "HTTP $(status): $(first(strip(resp_body), 240))" : resp_body
        return (false, Set{String}(), detail)
    end

    active = Set{String}()
    trimmed = strip(resp_body)
    (isempty(trimmed) || trimmed == "null") && return (true, active, "")

    alerts = try
        JSON3.read(trimmed, Vector{Any})
    catch e
        return (false, Set{String}(), "invalid JSON from GET /v1/alerts: $(sprint(showerror, e))")
    end

    for item in alerts
        item isa AbstractDict || continue
        decs = get(item, "decisions", nothing)
        if decs isa AbstractVector && !isempty(decs)
            for d in decs
                d isa AbstractDict || continue
                v = strip(string(get(d, "value", "")))
                !isempty(v) && push!(active, v)
            end
        else
            src = get(item, "source", nothing)
            if src isa AbstractDict
                v = strip(string(get(src, "value", get(src, "ip", ""))))
                !isempty(v) && push!(active, v)
            end
        end
    end
    return (true, active, "")
end

"""
Verify CrowdSec LAPI connectivity and Watcher JWT authentication without creating fake decisions.
"""
function check_lapi_status!(client::CrowdSecClient; now_ts::Float64=time())::Dict{String,Any}
    creds = resolve_crowdsec_credentials(client.cfg)
    ok, _, err = authenticate!(client; force=true, now_ts=now_ts)
    return Dict{String,Any}(
        "ok" => ok,
        "lapi_url" => creds.url,
        "machine_id" => creds.machine_id,
        "credentials_source" => creds.source,
        "decision_type" => client.cfg.decision_type,
        "captcha_escalate_score" => Float64(client.cfg.captcha_escalate_score),
        "origin" => client.cfg.origin,
        "scenario_prefix" => client.cfg.scenario_prefix,
        "sync_external_unbans" => client.cfg.sync_external_unbans,
        "token_expires_at" => client.token_expires_at > 0.0 ? _format_rfc3339_utc(client.token_expires_at) : "",
        "error" => err,
    )
end

end # module CrowdSec
