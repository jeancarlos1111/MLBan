module Plugins

using Downloads
using JSON3
using Logging
using SHA
using Sockets
using TOML
using ..Types: CIDRRange, ip_in_cidr, LogEntry, SSHEvent, SMTPEvent, FTPEvent, VPNEvent,
               ServiceEvent, Decision
using ..Config: PluginsConfig

export PluginManager, PluginInfo, PluginEnrichResult,
       load_plugins!, reload_plugins!, list_plugins, set_plugin_enabled!,
       run_parser_plugins, run_enricher_plugins, run_actuator_plugins

struct PluginParserRule
    match_contains::String
    ip_prefix::String
    status::Int16
    path::String
    method::Symbol
    event_kind::Symbol
end

struct PluginEnrichResult
    score_boost::Float32
    force_ban::Bool
    tags::Vector{String}
end

const EMPTY_ENRICH = PluginEnrichResult(0.0f0, false, String[])

mutable struct PluginInfo
    name::String
    version::String
    author::String
    description::String
    kind::Symbol                     # :parser, :enricher, :actuator, :julia
    services::Set{Symbol}
    enabled::Bool
    status::Symbol                   # :loaded, :disabled, :blocked_untrusted, :error
    error::String
    path::String
    sha256::String
    # Declarative payloads
    parser_rules::Vector{PluginParserRule}
    enrich_cidrs::Vector{CIDRRange}
    enrich_score_boost::Float32
    enrich_force_ban::Bool
    enrich_tag::String
    enrich_http_url::String
    act_ban_webhook::String
    act_unban_webhook::String
    act_headers::Dict{String,String}
    # Opt-in verified Julia module
    julia_mod::Union{Module,Nothing}
    # Counters
    invocations::Int
    errors::Int
end

function _default_http_post(url::AbstractString, headers::Vector{Pair{String,String}}, body::AbstractString, timeout_sec::Float64)::Tuple{Int,String}
    out = IOBuffer()
    inp = IOBuffer(body)
    try
        resp = Downloads.request(
            String(url);
            method="POST",
            headers=headers,
            input=inp,
            output=out,
            timeout=timeout_sec,
            throw=false,
        )
        return (resp isa Downloads.Response ? resp.status : 0, String(take!(out)))
    catch e
        return (0, sprint(showerror, e))
    end
end

function _default_http_get(url::AbstractString, timeout_sec::Float64)::Tuple{Int,String}
    out = IOBuffer()
    try
        resp = Downloads.request(String(url); method="GET", output=out, timeout=timeout_sec, throw=false)
        return (resp isa Downloads.Response ? resp.status : 0, String(take!(out)))
    catch e
        return (0, sprint(showerror, e))
    end
end

mutable struct PluginManager
    cfg::PluginsConfig
    plugins::Vector{PluginInfo}
    http_get::Function
    http_post::Function
    lock::ReentrantLock
end

function PluginManager(
    cfg::PluginsConfig;
    http_get::Function=_default_http_get,
    http_post::Function=_default_http_post,
)
    return PluginManager(cfg, PluginInfo[], http_get, http_post, ReentrantLock())
end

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

function _load_cidr_file(path::AbstractString)::Vector{CIDRRange}
    out = CIDRRange[]
    isfile(path) || return out
    for raw in eachline(path)
        line = strip(first(split(raw, '#')))
        line = strip(first(split(line, ';')))
        isempty(line) && continue
        try
            push!(out, CIDRRange(line))
        catch
        end
    end
    return out
end

function _parse_plugin_manifest(manifest_path::AbstractString, cfg::PluginsConfig)::PluginInfo
    raw = TOML.parsefile(manifest_path)
    pdir = dirname(abspath(manifest_path))
    name = lowercase(strip(string(get(raw, "name", basename(pdir)))))
    ver = strip(string(get(raw, "version", "1.0.0")))
    author = strip(string(get(raw, "author", "community")))
    desc = strip(string(get(raw, "description", "")))
    kind_s = lowercase(strip(string(get(raw, "kind", "parser"))))
    kind = kind_s in ("parser", "enricher", "actuator", "julia") ? Symbol(kind_s) : :parser
    svcs_raw = get(raw, "services", Any["http", "ssh", "smtp", "ftp", "vpn"])
    svcs = Set{Symbol}(Symbol(lowercase(strip(string(s)))) for s in svcs_raw)
    enabled = Bool(get(raw, "enabled", true))

    rules = PluginParserRule[]
    for r in get(raw, "rules", Any[])
        r isa AbstractDict || continue
        mc = string(get(r, "match_contains", ""))
        ip_pref = string(get(r, "ip_prefix", "ip="))
        isempty(mc) && continue
        push!(rules, PluginParserRule(
            mc,
            ip_pref,
            Int16(get(r, "status", 403)),
            string(get(r, "path", "/plugin")),
            Symbol(uppercase(string(get(r, "method", "GET")))),
            Symbol(lowercase(string(get(r, "event_kind", "auth_fail")))),
        ))
    end

    en_raw = get(raw, "enricher", Dict{String,Any}())
    en_cidrs = CIDRRange[]
    if en_raw isa AbstractDict && haskey(en_raw, "cidr_file")
        cf = joinpath(pdir, string(en_raw["cidr_file"]))
        en_cidrs = _load_cidr_file(cf)
    end
    en_boost = en_raw isa AbstractDict ? clamp(Float32(get(en_raw, "score_boost", 0.0)), 0.0f0, 1.0f0) : 0.0f0
    en_force = en_raw isa AbstractDict ? Bool(get(en_raw, "force_ban", false)) : false
    en_tag = en_raw isa AbstractDict ? strip(string(get(en_raw, "tag", name))) : name
    en_url = en_raw isa AbstractDict ? strip(string(get(en_raw, "http_url", ""))) : ""

    act_raw = get(raw, "actuator", Dict{String,Any}())
    act_ban = act_raw isa AbstractDict ? strip(string(get(act_raw, "ban_webhook_url", ""))) : ""
    act_unban = act_raw isa AbstractDict ? strip(string(get(act_raw, "unban_webhook_url", ""))) : ""
    act_hdrs = Dict{String,String}()
    if act_raw isa AbstractDict && haskey(act_raw, "headers") && act_raw["headers"] isa AbstractDict
        for (k, v) in act_raw["headers"]
            act_hdrs[string(k)] = string(v)
        end
    end

    status = enabled ? :loaded : :disabled
    err = ""
    sha_hex = ""
    jmod::Union{Module,Nothing} = nothing

    if kind === :julia
        entry = strip(string(get(raw, "entry", "plugin.jl")))
        jl_path = normpath(joinpath(pdir, entry))
        if !isfile(jl_path)
            status = :error
            err = "entry_not_found"
        else
            sha_hex = bytes2hex(SHA.sha256(read(jl_path)))
            if !cfg.allow_julia_plugins
                status = :blocked_untrusted
                err = "julia_plugins_disabled"
            elseif !haskey(cfg.allowed_sha256, name) || !_const_time_eq(sha_hex, lowercase(strip(cfg.allowed_sha256[name])))
                status = :blocked_untrusted
                err = "sha256_mismatch"
            elseif enabled
                try
                    m = Module(Symbol("MLBanPlugin_" * replace(name, r"[^a-zA-Z0-9_]" => "_")))
                    Base.include(m, jl_path)
                    jmod = m
                    status = :loaded
                catch e
                    status = :error
                    err = sprint(showerror, e)
                end
            end
        end
    else
        sha_hex = bytes2hex(SHA.sha256(read(manifest_path)))
    end

    return PluginInfo(
        name, ver, author, desc, kind, svcs, enabled, status, err, abspath(manifest_path), sha_hex,
        rules, en_cidrs, en_boost, en_force, en_tag, en_url,
        act_ban, act_unban, act_hdrs, jmod, 0, 0,
    )
end

function load_plugins!(pm::PluginManager)::Vector{PluginInfo}
    loaded = PluginInfo[]
    if !pm.cfg.enabled || isempty(pm.cfg.plugins_dir) || !isdir(pm.cfg.plugins_dir)
        lock(pm.lock) do
            pm.plugins = loaded
        end
        return loaded
    end

    manifests = String[]
    for entry in sort(readdir(pm.cfg.plugins_dir; join=true))
        if isdir(entry)
            mp = joinpath(entry, "plugin.toml")
            isfile(mp) && push!(manifests, mp)
        elseif isfile(entry) && endswith(lowercase(entry), ".toml")
            push!(manifests, entry)
        end
    end

    for mp in manifests
        try
            push!(loaded, _parse_plugin_manifest(mp, pm.cfg))
        catch e
            @warn "Failed to load plugin manifest" path=mp exception=e
            push!(loaded, PluginInfo(
                basename(dirname(mp)), "0.0.0", "unknown", "", :parser, Set{Symbol}(),
                false, :error, sprint(showerror, e), abspath(mp), "",
                PluginParserRule[], CIDRRange[], 0.0f0, false, "", "", "", "", Dict{String,String}(),
                nothing, 0, 1,
            ))
        end
    end

    lock(pm.lock) do
        pm.plugins = loaded
    end
    return loaded
end

reload_plugins!(pm::PluginManager) = load_plugins!(pm)

function set_plugin_enabled!(pm::PluginManager, name::AbstractString, enabled::Bool)::Tuple{Bool,String}
    target = lowercase(strip(String(name)))
    lock(pm.lock) do
        for p in pm.plugins
            if p.name == target
                if p.status === :blocked_untrusted && enabled
                    return (false, "plugin_blocked_untrusted:$(p.error)")
                end
                p.enabled = enabled
                if p.status !== :error
                    p.status = enabled ? :loaded : :disabled
                end
                return (true, enabled ? "enabled" : "disabled")
            end
        end
        return (false, "plugin_not_found")
    end
end

function list_plugins(pm::PluginManager)::Vector{Dict{String,Any}}
    lock(pm.lock) do
        return [Dict{String,Any}(
            "name" => p.name,
            "version" => p.version,
            "author" => p.author,
            "description" => p.description,
            "kind" => String(p.kind),
            "services" => sort!(String.(collect(p.services))),
            "enabled" => p.enabled,
            "status" => String(p.status),
            "error" => p.error,
            "sha256" => p.sha256,
            "invocations" => p.invocations,
            "errors" => p.errors,
        ) for p in pm.plugins]
    end
end

# ---------------------------------------------------------------------------
# Runtime Hooks (Zero-Regex Parser, Enricher, Async Actuator)
# ---------------------------------------------------------------------------

function _extract_ip_after_prefix(line::AbstractString, prefix::AbstractString)::Union{String,Nothing}
    r = findfirst(prefix, line)
    r === nothing && return nothing
    tail = lstrip(SubString(line, last(r) + 1))
    isempty(tail) && return nothing
    stop = findfirst(c -> isspace(c) || c == ',' || c == ';' || c == '"' || c == '\'' || c == ']' || c == ')', tail)
    tok = stop === nothing ? tail : SubString(tail, 1, prevind(tail, stop))
    parsed = try
        parse(IPAddr, strip(tok))
    catch
        nothing
    end
    return parsed === nothing ? nothing : string(parsed)
end

function _build_plugin_event(service::Symbol, ip::String, rule::PluginParserRule)::ServiceEvent
    ts = time()
    if service === :http
        return LogEntry(ip, ts, rule.method, rule.path, Int32(0), rule.status, Int64(0), 0.0f0, UInt64(0), false)
    elseif service === :ssh
        return SSHEvent(ip, ts, rule.event_kind, hash("plugin"), true, false, Int32(0))
    elseif service === :smtp
        return SMTPEvent(ip, ts, :postfix, rule.event_kind, hash("plugin"), true)
    elseif service === :ftp
        return FTPEvent(ip, ts, :vsftpd, rule.event_kind, hash("plugin"), true, false, Int32(0))
    else
        return VPNEvent(ip, ts, :openvpn, rule.event_kind, hash("plugin"), true, Int32(0), false)
    end
end

function run_parser_plugins(pm::PluginManager, service::Symbol, line::AbstractString)::Union{ServiceEvent,Nothing}
    (pm.cfg.enabled && !isempty(pm.plugins)) || return nothing
    snap = lock(() -> copy(pm.plugins), pm.lock)
    for p in snap
        (p.enabled && p.status === :loaded && service in p.services) || continue
        if p.kind === :parser
            for rule in p.parser_rules
                if occursin(rule.match_contains, line)
                    ip = _extract_ip_after_prefix(line, rule.ip_prefix)
                    if ip !== nothing
                        p.invocations += 1
                        return _build_plugin_event(service, ip, rule)
                    end
                end
            end
        elseif p.kind === :julia && p.julia_mod !== nothing
            mod = p.julia_mod::Module
            if isdefined(mod, :parse_line)
                try
                    p.invocations += 1
                    ev = Base.invokelatest(getfield(mod, :parse_line), service, line)
                    ev isa ServiceEvent && return ev
                catch e
                    p.errors += 1
                    @debug "Julia plugin parse_line failed" plugin=p.name exception=e
                end
            end
        end
    end
    return nothing
end

function run_enricher_plugins(pm::PluginManager, service::Symbol, ip::AbstractString, is_bad::Bool)::PluginEnrichResult
    (pm.cfg.enabled && !isempty(pm.plugins)) || return EMPTY_ENRICH
    parsed_ip = try
        parse(IPAddr, strip(ip))
    catch
        return EMPTY_ENRICH
    end
    boost = 0.0f0
    force_ban = false
    tags = String[]

    snap = lock(() -> copy(pm.plugins), pm.lock)
    for p in snap
        (p.enabled && p.status === :loaded && service in p.services) || continue
        if p.kind === :enricher
            matched = false
            for cidr in p.enrich_cidrs
                if ip_in_cidr(parsed_ip, cidr)
                    matched = true
                    break
                end
            end
            if matched
                p.invocations += 1
                boost = clamp(boost + p.enrich_score_boost, 0.0f0, 1.0f0)
                force_ban |= p.enrich_force_ban
                !isempty(p.enrich_tag) && push!(tags, p.enrich_tag)
            end
            if !isempty(p.enrich_http_url)
                p.invocations += 1
                sep = occursin('?', p.enrich_http_url) ? "&" : "?"
                url = "$(p.enrich_http_url)$(sep)ip=$(ip)&service=$(service)&bad=$(is_bad)"
                st, body = pm.http_get(url, pm.cfg.http_timeout_sec)
                if st == 200 && !isempty(body)
                    try
                        obj = JSON3.read(body, Dict{String,Any})
                        b = Float32(get(obj, "score_boost", 0.0))
                        boost = clamp(boost + b, 0.0f0, 1.0f0)
                        Bool(get(obj, "force_ban", false)) && (force_ban = true)
                        tg = strip(string(get(obj, "tag", "")))
                        !isempty(tg) && push!(tags, tg)
                    catch e
                        p.errors += 1
                        @debug "Enricher plugin invalid JSON" plugin=p.name exception=e
                    end
                end
            end
        elseif p.kind === :julia && p.julia_mod !== nothing
            mod = p.julia_mod::Module
            if isdefined(mod, :enrich_ip)
                try
                    p.invocations += 1
                    res = Base.invokelatest(getfield(mod, :enrich_ip), service, String(ip), is_bad)
                    if res isa AbstractDict
                        b = Float32(get(res, "score_boost", 0.0))
                        boost = clamp(boost + b, 0.0f0, 1.0f0)
                        Bool(get(res, "force_ban", false)) && (force_ban = true)
                        tg = strip(string(get(res, "tag", "")))
                        !isempty(tg) && push!(tags, tg)
                    end
                catch e
                    p.errors += 1
                    @debug "Julia plugin enrich_ip failed" plugin=p.name exception=e
                end
            end
        end
    end
    return isempty(tags) && boost == 0.0f0 && !force_ban ? EMPTY_ENRICH : PluginEnrichResult(boost, force_ban, tags)
end

function run_actuator_plugins(pm::PluginManager, action::Symbol, dec::Decision; sync::Bool=false)
    (pm.cfg.enabled && !isempty(pm.plugins)) || return nothing
    snap = lock(() -> copy(pm.plugins), pm.lock)
    for p in snap
        (p.enabled && p.status === :loaded && dec.service in p.services) || continue
        if p.kind === :actuator
            url = action === :unban ? p.act_unban_webhook : p.act_ban_webhook
            isempty(url) && continue
            payload = JSON3.write(Dict{String,Any}(
                "event" => String(action),
                "tenant_id" => dec.tenant_id,
                "service" => String(dec.service),
                "ip" => dec.ip,
                "score" => Float64(dec.score_final),
                "member" => String(dec.member),
                "reason" => dec.reason,
                "timestamp" => dec.timestamp,
            ))
            hdrs = Pair{String,String}["Content-Type" => "application/json"]
            for (k, v) in p.act_headers
                push!(hdrs, k => v)
            end
            dispatch = () -> begin
                p.invocations += 1
                st, _ = pm.http_post(url, hdrs, payload, pm.cfg.http_timeout_sec)
                st >= 200 && st < 300 || (p.errors += 1)
            end
            if sync
                dispatch()
            else
                @async dispatch()
            end
        elseif p.kind === :julia && p.julia_mod !== nothing && action === :ban
            mod = p.julia_mod::Module
            if isdefined(mod, :on_ban)
                dispatch = () -> begin
                    try
                        p.invocations += 1
                        Base.invokelatest(getfield(mod, :on_ban), dec)
                    catch e
                        p.errors += 1
                        @debug "Julia plugin on_ban failed" plugin=p.name exception=e
                    end
                end
                sync ? dispatch() : (@async dispatch())
            end
        end
    end
    return nothing
end

end # module Plugins
