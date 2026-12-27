module RestAPI

using JSON3
using Logging
using ..Types: DEFAULT_TENANT
using ..Config: EnterpriseConfig, WebUIConfig
using ..Audit: AuthContext, AuditLogger, authenticate_request, authorize_request,
               effective_tenant, record_audit!, fetch_audit_entries, count_audit_entries,
               verify_audit_chain, export_audit_entries

export RestRouter, handle_rest_request!, build_openapi_spec

const API_VERSION = "1.0.0"

const HTTP_STATUS_TEXT = Dict{Int,String}(
    200 => "200 OK",
    201 => "201 Created",
    400 => "400 Bad Request",
    401 => "401 Unauthorized",
    403 => "403 Forbidden",
    404 => "404 Not Found",
    405 => "405 Method Not Allowed",
    409 => "409 Conflict",
    429 => "429 Too Many Requests",
    500 => "500 Internal Server Error",
)

mutable struct RestRouter
    enterprise_cfg::EnterpriseConfig
    webui_cfg::WebUIConfig
    audit::AuditLogger
    # Handlers wired by MLBanDaemon (or mocks in unit tests)
    overview_fn::Function          # (tenant) -> Dict
    decisions_fn::Function         # (svc, node, act, tenant, limit, offset) -> (rows, total)
    timeseries_fn::Function        # (win, bucket, svc, tenant) -> Vector{Dict}
    analytics_fn::Function         # (win, tenant) -> Dict
    explain_fn::Function           # (ip, svc, tenant) -> Dict
    nodes_fn::Function             # () -> Vector{Dict}
    bans_list_fn::Function         # (tenant, svc) -> Vector{Dict}
    ban_fn::Function               # (body, tenant) -> Dict
    unban_fn::Function             # (ip, svc, tenant, is_global) -> Dict
    retrain_fn::Function           # (svc, tenant, force) -> Dict
    whitelists_list_fn::Function   # (tenant) -> Vector{Dict}
    whitelist_add_fn::Function     # (tenant, cidr, comment) -> Dict
    whitelist_del_fn::Function     # (id, tenant) -> Dict
    tenants_list_fn::Function      # (scope_tenant) -> Vector{Dict}
    tenant_create_fn::Function     # (body) -> Dict
    tenant_delete_fn::Function     # (id) -> Dict
    plugins_list_fn::Function      # () -> Vector{Dict}
    plugins_reload_fn::Function    # () -> Dict
    plugins_toggle_fn::Function    # (name, enabled) -> Dict
    on_metric::Function            # (status_code::Int) -> Nothing
    # Sliding-window rate limiter state: client_key => timestamps in last 60s
    rate_buckets::Dict{String,Vector{Float64}}
    rate_lock::ReentrantLock
    req_counter::Int64
end

function RestRouter(
    enterprise_cfg::EnterpriseConfig,
    webui_cfg::WebUIConfig,
    audit::AuditLogger;
    overview_fn::Function=_ -> Dict{String,Any}("ok" => true),
    decisions_fn::Function=(_, _, _, _, _, _) -> (Dict{String,Any}[], 0),
    timeseries_fn::Function=(_, _, _, _) -> Dict{String,Any}[],
    analytics_fn::Function=(_, _) -> Dict{String,Any}("ok" => true),
    explain_fn::Function=(_, _, _) -> Dict{String,Any}("ok" => false, "error" => "not_configured"),
    nodes_fn::Function=() -> Dict{String,Any}[],
    bans_list_fn::Function=(_, _) -> Dict{String,Any}[],
    ban_fn::Function=(_, _) -> Dict{String,Any}("ok" => false, "error" => "not_configured"),
    unban_fn::Function=(_, _, _, _) -> Dict{String,Any}("ok" => false, "error" => "not_configured"),
    retrain_fn::Function=(_, _, _) -> Dict{String,Any}("ok" => false, "error" => "not_configured"),
    whitelists_list_fn::Function=_ -> Dict{String,Any}[],
    whitelist_add_fn::Function=(_, _, _) -> Dict{String,Any}("ok" => false, "error" => "not_configured"),
    whitelist_del_fn::Function=(_, _) -> Dict{String,Any}("ok" => false, "error" => "not_configured"),
    tenants_list_fn::Function=_ -> Dict{String,Any}[],
    tenant_create_fn::Function=_ -> Dict{String,Any}("ok" => false, "error" => "not_configured"),
    tenant_delete_fn::Function=_ -> Dict{String,Any}("ok" => false, "error" => "not_configured"),
    plugins_list_fn::Function=() -> Dict{String,Any}[],
    plugins_reload_fn::Function=() -> Dict{String,Any}("ok" => true, "plugins" => Dict{String,Any}[]),
    plugins_toggle_fn::Function=(_, _) -> Dict{String,Any}("ok" => false, "error" => "not_configured"),
    on_metric::Function=_ -> nothing,
)
    return RestRouter(
        enterprise_cfg, webui_cfg, audit,
        overview_fn, decisions_fn, timeseries_fn, analytics_fn, explain_fn, nodes_fn,
        bans_list_fn, ban_fn, unban_fn, retrain_fn,
        whitelists_list_fn, whitelist_add_fn, whitelist_del_fn,
        tenants_list_fn, tenant_create_fn, tenant_delete_fn,
        plugins_list_fn, plugins_reload_fn, plugins_toggle_fn,
        on_metric,
        Dict{String,Vector{Float64}}(),
        ReentrantLock(),
        Int64(0),
    )
end

function _check_rate_limit!(r::RestRouter, key::AbstractString; now_ts::Float64=time())::Tuple{Bool,Int}
    lim = r.enterprise_cfg.api_rate_limit_per_min
    lim <= 0 && return (true, -1)
    cutoff = now_ts - 60.0
    return lock(r.rate_lock) do
        ts_list = get!(r.rate_buckets, String(key)) do
            Float64[]
        end
        filter!(t -> t >= cutoff, ts_list)
        if length(ts_list) >= lim
            return (false, 0)
        end
        push!(ts_list, now_ts)
        return (true, max(0, lim - length(ts_list)))
    end
end

function _json_resp(code::Int, payload, extra_hdrs::Vector{Pair{String,String}}, r::RestRouter)
    try
        r.on_metric(code)
    catch
    end
    st = get(HTTP_STATUS_TEXT, code, "$(code) OK")
    return (st, "application/json; charset=utf-8", JSON3.write(payload), extra_hdrs)
end

function _raw_resp(code::Int, ctype::String, body::String, extra_hdrs::Vector{Pair{String,String}}, r::RestRouter)
    try
        r.on_metric(code)
    catch
    end
    st = get(HTTP_STATUS_TEXT, code, "$(code) OK")
    return (st, ctype, body, extra_hdrs)
end

function _parse_json_body(body::AbstractString)::Tuple{Bool,Dict{String,Any},String}
    isempty(strip(body)) && return (true, Dict{String,Any}(), "")
    try
        return (true, JSON3.read(body, Dict{String,Any}), "")
    catch e
        return (false, Dict{String,Any}(), "invalid_json: $(sprint(showerror, e))")
    end
end

"""
Check authorization for mutating endpoints, preserving v0.3.0 read-only WebUI
behavior when no enterprise RBAC API keys are configured.
"""
function _check_mutation_auth(
    r::RestRouter,
    ctx::AuthContext,
    required_role::Symbol,
    target_tenant::AbstractString,
    extra_hdrs::Vector{Pair{String,String}},
)
    legacy_mode = isempty(r.enterprise_cfg.api_keys) && !r.enterprise_cfg.require_rbac
    if legacy_mode && !r.webui_cfg.allow_actions
        return (false, 403, "actions_disabled_read_only")
    end
    if !ctx.authenticated
        return (false, 401, legacy_mode ? "invalid_admin_token" : "unauthorized")
    end
    return authorize_request(ctx, required_role, target_tenant)
end

function _safe_audit!(r::RestRouter, ctx::AuthContext, action::AbstractString, resource::AbstractString, target::AbstractString, outcome::AbstractString, tenant_id::AbstractString, source_ip::AbstractString, details::AbstractDict=Dict{String,Any}())
    try
        record_audit!(r.audit, ctx.actor, ctx.role, action, resource, target, outcome;
                      tenant_id=isempty(tenant_id) || tenant_id == "*" ? DEFAULT_TENANT : tenant_id,
                      source_ip=source_ip, details=details)
    catch e
        @debug "Failed recording audit event" exception=e
    end
end

function build_openapi_spec()::Dict{String,Any}
    ok_resp = Dict("description" => "OK", "content" => Dict("application/json" => Dict("schema" => Dict("type" => "object"))))
    err_resp = Dict("description" => "Error", "content" => Dict("application/json" => Dict("schema" => Dict("type" => "object"))))
    auth_req = [Dict("BearerAuth" => String[]), Dict("ApiKeyAuth" => String[])]
    return Dict{String,Any}(
        "openapi" => "3.1.0",
        "info" => Dict(
            "title" => "MLBan Enterprise REST API",
            "version" => API_VERSION,
            "description" => "Multi-service, multi-tenant ML intrusion prevention API with tamper-evident audit logging, community plugins, and fleet clustering.",
        ),
        "components" => Dict(
            "securitySchemes" => Dict(
                "BearerAuth" => Dict("type" => "http", "scheme" => "bearer"),
                "ApiKeyAuth" => Dict("type" => "apiKey", "in" => "header", "name" => "X-API-Key"),
            ),
        ),
        "paths" => Dict{String,Any}(
            "/api/v1/openapi.json" => Dict("get" => Dict("summary" => "OpenAPI 3.1 specification", "responses" => Dict("200" => ok_resp))),
            "/api/v1/overview" => Dict("get" => Dict("summary" => "System and service overview", "security" => auth_req, "responses" => Dict("200" => ok_resp))),
            "/api/v1/decisions" => Dict("get" => Dict("summary" => "List paginated decisions", "security" => auth_req, "responses" => Dict("200" => ok_resp))),
            "/api/v1/timeseries" => Dict("get" => Dict("summary" => "Multi-service ban timeline", "security" => auth_req, "responses" => Dict("200" => ok_resp))),
            "/api/v1/analytics" => Dict("get" => Dict("summary" => "Aggregated analytics & score histogram", "security" => auth_req, "responses" => Dict("200" => ok_resp))),
            "/api/v1/explain" => Dict("get" => Dict("summary" => "Live forensic explanation for an IP", "security" => auth_req, "responses" => Dict("200" => ok_resp, "400" => err_resp))),
            "/api/v1/nodes" => Dict("get" => Dict("summary" => "Cluster node health", "security" => auth_req, "responses" => Dict("200" => ok_resp))),
            "/api/v1/bans" => Dict(
                "get" => Dict("summary" => "List active bans", "security" => auth_req, "responses" => Dict("200" => ok_resp)),
                "post" => Dict("summary" => "Create manual ban", "security" => auth_req, "responses" => Dict("201" => ok_resp, "401" => err_resp, "403" => err_resp)),
            ),
            "/api/v1/bans/{ip}" => Dict(
                "delete" => Dict("summary" => "Unban IP and record FP feedback", "security" => auth_req, "responses" => Dict("200" => ok_resp, "401" => err_resp, "403" => err_resp)),
            ),
            "/api/v1/models/retrain" => Dict(
                "post" => Dict("summary" => "Trigger hot-swap model retraining", "security" => auth_req, "responses" => Dict("200" => ok_resp)),
            ),
            "/api/v1/whitelists" => Dict(
                "get" => Dict("summary" => "List dynamic tenant whitelists", "security" => auth_req, "responses" => Dict("200" => ok_resp)),
                "post" => Dict("summary" => "Add CIDR to tenant whitelist", "security" => auth_req, "responses" => Dict("201" => ok_resp)),
            ),
            "/api/v1/whitelists/{id}" => Dict(
                "delete" => Dict("summary" => "Remove CIDR from tenant whitelist", "security" => auth_req, "responses" => Dict("200" => ok_resp)),
            ),
            "/api/v1/tenants" => Dict(
                "get" => Dict("summary" => "List tenants", "security" => auth_req, "responses" => Dict("200" => ok_resp)),
                "post" => Dict("summary" => "Create tenant", "security" => auth_req, "responses" => Dict("201" => ok_resp)),
            ),
            "/api/v1/tenants/{id}" => Dict(
                "delete" => Dict("summary" => "Delete non-default tenant", "security" => auth_req, "responses" => Dict("200" => ok_resp)),
            ),
            "/api/v1/plugins" => Dict("get" => Dict("summary" => "List community plugins", "security" => auth_req, "responses" => Dict("200" => ok_resp))),
            "/api/v1/plugins/reload" => Dict("post" => Dict("summary" => "Reload plugins from disk", "security" => auth_req, "responses" => Dict("200" => ok_resp))),
            "/api/v1/plugins/{name}/enable" => Dict("post" => Dict("summary" => "Enable plugin", "security" => auth_req, "responses" => Dict("200" => ok_resp))),
            "/api/v1/plugins/{name}/disable" => Dict("post" => Dict("summary" => "Disable plugin", "security" => auth_req, "responses" => Dict("200" => ok_resp))),
            "/api/v1/audit" => Dict("get" => Dict("summary" => "Query immutable audit log", "security" => auth_req, "responses" => Dict("200" => ok_resp, "403" => err_resp))),
            "/api/v1/audit/verify" => Dict("get" => Dict("summary" => "Verify SHA-256 hash chain integrity", "security" => auth_req, "responses" => Dict("200" => ok_resp, "403" => err_resp))),
            "/api/v1/audit/export" => Dict("get" => Dict("summary" => "Export audit log (jsonl/csv/cef)", "security" => auth_req, "responses" => Dict("200" => ok_resp, "403" => err_resp))),
        ),
    )
end

"""
Dispatch an HTTP `/api/v1/*` request (excluding `/api/v1/cluster/*`).
Returns `(status_line, content_type, body, extra_headers)`.
"""
function handle_rest_request!(
    r::RestRouter,
    method::AbstractString,
    path::AbstractString,
    params::AbstractDict{String,String},
    headers::AbstractDict{String,String},
    body::AbstractString,
    remote_ip::AbstractString="",
)::Tuple{String,String,String,Vector{Pair{String,String}}}
    req_id = lock(r.rate_lock) do
        r.req_counter += 1
        "mlban-$(r.req_counter)"
    end
    extra_hdrs = Pair{String,String}[
        "X-API-Version" => API_VERSION,
        "X-Request-Id" => req_id,
    ]

    # Public OpenAPI spec
    if method == "GET" && path == "/api/v1/openapi.json"
        return _json_resp(200, build_openapi_spec(), extra_hdrs, r)
    end

    ctx = authenticate_request(r.enterprise_cfg, r.webui_cfg, headers)
    rl_key = ctx.authenticated ? "key:$(ctx.key_id)" : "ip:$(remote_ip)"
    rl_ok, rl_rem = _check_rate_limit!(r, rl_key)
    rl_rem >= 0 && push!(extra_hdrs, "X-RateLimit-Remaining" => string(rl_rem))
    if !rl_ok
        push!(extra_hdrs, "Retry-After" => "60")
        return _json_resp(429, Dict("ok" => false, "error" => "rate_limit_exceeded"), extra_hdrs, r)
    end

    req_tenant = lowercase(strip(get(params, "tenant", "")))

    # --- Backward-compatible v0.3.0 /api/v1/actions/* ---
    if startswith(path, "/api/v1/actions/")
        method == "POST" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ok_b, obj, err_b = _parse_json_body(body)
        ok_b || return _json_resp(400, Dict("ok" => false, "error" => err_b), extra_hdrs, r)
        tid = lowercase(strip(string(get(obj, "tenant", isempty(req_tenant) ? DEFAULT_TENANT : req_tenant))))
        ok_a, code_a, err_a = _check_mutation_auth(r, ctx, :operator, tid, extra_hdrs)
        if !ok_a
            _safe_audit!(r, ctx, "action_denied", path, string(get(obj, "ip", "")), "denied", tid, remote_ip)
            return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        end
        act_name = String(SubString(path, 17))
        resp = if act_name == "ban"
            r.ban_fn(obj, tid)
        elseif act_name == "unban"
            r.unban_fn(string(get(obj, "ip", "")), string(get(obj, "service", "all")), tid, Bool(get(obj, "global", false)))
        elseif act_name == "retrain"
            r.retrain_fn(string(get(obj, "service", "all")), tid, Bool(get(obj, "force", false)))
        else
            Dict{String,Any}("ok" => false, "error" => "unknown_action: $(act_name)")
        end
        ok_res = get(resp, "ok", false) == true
        _safe_audit!(r, ctx, "action_$(act_name)", "actions", string(get(obj, "ip", act_name)), ok_res ? "ok" : "error", tid, remote_ip, Dict("service" => string(get(obj, "service", ""))))
        return _json_resp(ok_res ? 200 : 400, resp, extra_hdrs, r)
    end

    # --- Observability & Analytics (GET, :viewer) ---
    if path == "/api/v1/overview"
        method == "GET" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ok_a, code_a, err_a = authorize_request(ctx, :viewer, req_tenant)
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        eff_t = effective_tenant(ctx, req_tenant)
        ov = r.overview_fn(eff_t)
        ov["webui_allow_actions"] = r.webui_cfg.allow_actions || !isempty(r.enterprise_cfg.api_keys)
        ov["auth"] = Dict("actor" => ctx.actor, "role" => String(ctx.role), "tenant_scope" => ctx.tenant_id, "authenticated" => ctx.authenticated)
        ov["enterprise"] = Dict("enabled" => r.enterprise_cfg.enabled, "audit_enabled" => r.enterprise_cfg.audit_enabled, "rbac_required" => r.enterprise_cfg.require_rbac)
        ov["version"] = API_VERSION
        return _json_resp(200, ov, extra_hdrs, r)
    elseif path == "/api/v1/decisions"
        method == "GET" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ok_a, code_a, err_a = authorize_request(ctx, :viewer, req_tenant)
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        eff_t = effective_tenant(ctx, req_tenant)
        svc = get(params, "service", "")
        nid = get(params, "node", "")
        act = get(params, "action", "")
        lim = clamp(something(tryparse(Int, get(params, "limit", "50")), 50), 1, 500)
        off = max(0, something(tryparse(Int, get(params, "offset", "0")), 0))
        rows, total = r.decisions_fn(svc, nid, act, eff_t, lim, off)
        return _json_resp(200, Dict("ok" => true, "decisions" => rows, "total" => total, "limit" => lim, "offset" => off, "tenant" => eff_t), extra_hdrs, r)
    elseif path == "/api/v1/timeseries"
        method == "GET" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ok_a, code_a, err_a = authorize_request(ctx, :viewer, req_tenant)
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        eff_t = effective_tenant(ctx, req_tenant)
        win = clamp(something(tryparse(Float64, get(params, "window", "3600")), 3600.0), 60.0, 604800.0)
        bsec = clamp(something(tryparse(Float64, get(params, "bucket", "60")), 60.0), 10.0, 3600.0)
        svc = get(params, "service", "")
        pts = r.timeseries_fn(win, bsec, svc, eff_t)
        return _json_resp(200, Dict("ok" => true, "points" => pts, "tenant" => eff_t), extra_hdrs, r)
    elseif path == "/api/v1/analytics"
        method == "GET" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ok_a, code_a, err_a = authorize_request(ctx, :viewer, req_tenant)
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        eff_t = effective_tenant(ctx, req_tenant)
        win = clamp(something(tryparse(Float64, get(params, "window", "86400")), 86400.0), 60.0, 604800.0)
        data = r.analytics_fn(win, eff_t)
        data["ok"] = true
        data["tenant"] = eff_t
        return _json_resp(200, data, extra_hdrs, r)
    elseif path == "/api/v1/explain"
        method == "GET" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ok_a, code_a, err_a = authorize_request(ctx, :viewer, req_tenant)
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        ip = strip(get(params, "ip", ""))
        isempty(ip) && return _json_resp(400, Dict("ok" => false, "error" => "missing_ip"), extra_hdrs, r)
        svc = get(params, "service", "all")
        eff_t = effective_tenant(ctx, req_tenant)
        rep = r.explain_fn(ip, svc, eff_t == "*" ? DEFAULT_TENANT : eff_t)
        return _json_resp(get(rep, "ok", false) ? 200 : 400, rep, extra_hdrs, r)
    elseif path == "/api/v1/nodes"
        method == "GET" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ok_a, code_a, err_a = authorize_request(ctx, :viewer, "")
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        return _json_resp(200, Dict("ok" => true, "nodes" => r.nodes_fn()), extra_hdrs, r)

    # --- Bans CRUD (/api/v1/bans, /api/v1/bans/{ip}) ---
    elseif path == "/api/v1/bans"
        if method == "GET"
            ok_a, code_a, err_a = authorize_request(ctx, :viewer, req_tenant)
            ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
            eff_t = effective_tenant(ctx, req_tenant)
            svc = get(params, "service", "")
            return _json_resp(200, Dict("ok" => true, "bans" => r.bans_list_fn(eff_t, svc), "tenant" => eff_t), extra_hdrs, r)
        elseif method == "POST"
            ok_b, obj, err_b = _parse_json_body(body)
            ok_b || return _json_resp(400, Dict("ok" => false, "error" => err_b), extra_hdrs, r)
            tid = lowercase(strip(string(get(obj, "tenant", isempty(req_tenant) ? DEFAULT_TENANT : req_tenant))))
            ok_a, code_a, err_a = _check_mutation_auth(r, ctx, :operator, tid, extra_hdrs)
            if !ok_a
                _safe_audit!(r, ctx, "ban_denied", "bans", string(get(obj, "ip", "")), "denied", tid, remote_ip)
                return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
            end
            resp = r.ban_fn(obj, tid)
            ok_res = get(resp, "ok", false) == true
            _safe_audit!(r, ctx, "ban", "bans", string(get(obj, "ip", "")), ok_res ? "ok" : "error", tid, remote_ip, Dict("service" => string(get(obj, "service", ""))))
            return _json_resp(ok_res ? 201 : 400, resp, extra_hdrs, r)
        else
            return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        end
    elseif startswith(path, "/api/v1/bans/")
        method == "DELETE" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ip_tok = strip(String(SubString(path, 14)))
        tid = isempty(req_tenant) ? DEFAULT_TENANT : req_tenant
        ok_a, code_a, err_a = _check_mutation_auth(r, ctx, :operator, tid, extra_hdrs)
        if !ok_a
            _safe_audit!(r, ctx, "unban_denied", "bans", ip_tok, "denied", tid, remote_ip)
            return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        end
        svc = get(params, "service", "all")
        is_glob = lowercase(get(params, "global", "false")) in ("1", "true", "yes")
        resp = r.unban_fn(ip_tok, svc, tid, is_glob)
        ok_res = get(resp, "ok", false) == true
        _safe_audit!(r, ctx, "unban", "bans", ip_tok, ok_res ? "ok" : "error", tid, remote_ip, Dict("service" => svc, "global" => is_glob))
        return _json_resp(ok_res ? 200 : 400, resp, extra_hdrs, r)

    # --- Model Retrain ---
    elseif path == "/api/v1/models/retrain"
        method == "POST" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ok_b, obj, err_b = _parse_json_body(body)
        ok_b || return _json_resp(400, Dict("ok" => false, "error" => err_b), extra_hdrs, r)
        tid = lowercase(strip(string(get(obj, "tenant", isempty(req_tenant) ? DEFAULT_TENANT : req_tenant))))
        ok_a, code_a, err_a = _check_mutation_auth(r, ctx, :operator, tid, extra_hdrs)
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        svc = string(get(obj, "service", "all"))
        force = Bool(get(obj, "force", false))
        resp = r.retrain_fn(svc, tid, force)
        _safe_audit!(r, ctx, "retrain", "models", svc, get(resp, "ok", false) ? "ok" : "error", tid, remote_ip, Dict("force" => force))
        return _json_resp(get(resp, "ok", false) ? 200 : 400, resp, extra_hdrs, r)

    # --- Dynamic Whitelists CRUD ---
    elseif path == "/api/v1/whitelists"
        if method == "GET"
            ok_a, code_a, err_a = authorize_request(ctx, :viewer, req_tenant)
            ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
            eff_t = effective_tenant(ctx, req_tenant)
            return _json_resp(200, Dict("ok" => true, "whitelists" => r.whitelists_list_fn(eff_t), "tenant" => eff_t), extra_hdrs, r)
        elseif method == "POST"
            ok_b, obj, err_b = _parse_json_body(body)
            ok_b || return _json_resp(400, Dict("ok" => false, "error" => err_b), extra_hdrs, r)
            tid = lowercase(strip(string(get(obj, "tenant", isempty(req_tenant) ? DEFAULT_TENANT : req_tenant))))
            ok_a, code_a, err_a = _check_mutation_auth(r, ctx, :operator, tid, extra_hdrs)
            ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
            cidr = strip(string(get(obj, "cidr", "")))
            comment = strip(string(get(obj, "comment", "")))
            resp = r.whitelist_add_fn(tid, cidr, comment)
            ok_res = get(resp, "ok", false) == true
            _safe_audit!(r, ctx, "whitelist_add", "whitelists", cidr, ok_res ? "ok" : "error", tid, remote_ip, Dict("comment" => comment))
            return _json_resp(ok_res ? 201 : 400, resp, extra_hdrs, r)
        else
            return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        end
    elseif startswith(path, "/api/v1/whitelists/")
        method == "DELETE" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        id_str = strip(String(SubString(path, 20)))
        id_val = tryparse(Int64, id_str)
        id_val === nothing && return _json_resp(400, Dict("ok" => false, "error" => "invalid_id"), extra_hdrs, r)
        tid = isempty(req_tenant) ? (ctx.tenant_id == "*" ? "*" : ctx.tenant_id) : req_tenant
        ok_a, code_a, err_a = _check_mutation_auth(r, ctx, :operator, tid, extra_hdrs)
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        resp = r.whitelist_del_fn(id_val, tid)
        ok_res = get(resp, "ok", false) == true
        _safe_audit!(r, ctx, "whitelist_delete", "whitelists", string(id_val), ok_res ? "ok" : "error", tid, remote_ip)
        return _json_resp(ok_res ? 200 : 404, resp, extra_hdrs, r)

    # --- Multi-Tenancy CRUD (/api/v1/tenants, /api/v1/tenants/{id}) ---
    elseif path == "/api/v1/tenants"
        if method == "GET"
            ok_a, code_a, err_a = authorize_request(ctx, :viewer, "")
            ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
            scope = ctx.tenant_id == "*" ? "*" : ctx.tenant_id
            return _json_resp(200, Dict("ok" => true, "tenants" => r.tenants_list_fn(scope)), extra_hdrs, r)
        elseif method == "POST"
            ok_b, obj, err_b = _parse_json_body(body)
            ok_b || return _json_resp(400, Dict("ok" => false, "error" => err_b), extra_hdrs, r)
            ok_a, code_a, err_a = _check_mutation_auth(r, ctx, :admin, "*", extra_hdrs)
            ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
            resp = r.tenant_create_fn(obj)
            ok_res = get(resp, "ok", false) == true
            tid = string(get(obj, "id", ""))
            _safe_audit!(r, ctx, "tenant_create", "tenants", tid, ok_res ? "ok" : "error", tid, remote_ip)
            return _json_resp(ok_res ? 201 : 400, resp, extra_hdrs, r)
        else
            return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        end
    elseif startswith(path, "/api/v1/tenants/")
        method == "DELETE" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        tid = lowercase(strip(String(SubString(path, 17))))
        ok_a, code_a, err_a = _check_mutation_auth(r, ctx, :admin, "*", extra_hdrs)
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        resp = r.tenant_delete_fn(tid)
        ok_res = get(resp, "ok", false) == true
        _safe_audit!(r, ctx, "tenant_delete", "tenants", tid, ok_res ? "ok" : "error", tid, remote_ip)
        code_ret = ok_res ? 200 : (tid == DEFAULT_TENANT ? 400 : 404)
        return _json_resp(code_ret, resp, extra_hdrs, r)

    # --- Community Plugins ---
    elseif path == "/api/v1/plugins"
        method == "GET" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ok_a, code_a, err_a = authorize_request(ctx, :viewer, "")
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        return _json_resp(200, Dict("ok" => true, "plugins" => r.plugins_list_fn()), extra_hdrs, r)
    elseif path == "/api/v1/plugins/reload"
        method == "POST" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ok_a, code_a, err_a = _check_mutation_auth(r, ctx, :admin, "*", extra_hdrs)
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        resp = r.plugins_reload_fn()
        _safe_audit!(r, ctx, "plugins_reload", "plugins", "all", get(resp, "ok", false) ? "ok" : "error", DEFAULT_TENANT, remote_ip)
        return _json_resp(200, resp, extra_hdrs, r)
    elseif startswith(path, "/api/v1/plugins/") && (endswith(path, "/enable") || endswith(path, "/disable"))
        method == "POST" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ok_a, code_a, err_a = _check_mutation_auth(r, ctx, :admin, "*", extra_hdrs)
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        en = endswith(path, "/enable")
        suffix_len = en ? 7 : 8
        pname = String(SubString(path, 17, ncodeunits(path) - suffix_len))
        resp = r.plugins_toggle_fn(pname, en)
        ok_res = get(resp, "ok", false) == true
        _safe_audit!(r, ctx, en ? "plugin_enable" : "plugin_disable", "plugins", pname, ok_res ? "ok" : "error", DEFAULT_TENANT, remote_ip)
        return _json_resp(ok_res ? 200 : 400, resp, extra_hdrs, r)

    # --- Enterprise Audit Log (:auditor / :admin) ---
    elseif path == "/api/v1/audit"
        method == "GET" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ok_a, code_a, err_a = authorize_request(ctx, :auditor, req_tenant)
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        eff_t = effective_tenant(ctx, req_tenant)
        actor_f = get(params, "actor", "")
        act_f = get(params, "action", "")
        lim = clamp(something(tryparse(Int, get(params, "limit", "100")), 100), 1, 500)
        off = max(0, something(tryparse(Int, get(params, "offset", "0")), 0))
        rows = fetch_audit_entries(r.audit; tenant_id=eff_t, actor=actor_f, action=act_f, limit=lim, offset=off)
        tot = count_audit_entries(r.audit; tenant_id=eff_t, actor=actor_f, action=act_f)
        return _json_resp(200, Dict("ok" => true, "entries" => rows, "total" => tot, "limit" => lim, "offset" => off), extra_hdrs, r)
    elseif path == "/api/v1/audit/verify"
        method == "GET" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ok_a, code_a, err_a = authorize_request(ctx, :auditor, "")
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        res = verify_audit_chain(r.audit)
        return _json_resp(200, res, extra_hdrs, r)
    elseif path == "/api/v1/audit/export"
        method == "GET" || return _json_resp(405, Dict("ok" => false, "error" => "method_not_allowed"), extra_hdrs, r)
        ok_a, code_a, err_a = authorize_request(ctx, :auditor, req_tenant)
        ok_a || return _json_resp(code_a, Dict("ok" => false, "error" => err_a), extra_hdrs, r)
        fmt_s = lowercase(strip(get(params, "format", "jsonl")))
        fmt = fmt_s == "csv" ? :csv : (fmt_s == "cef" ? :cef : :jsonl)
        lim = clamp(something(tryparse(Int, get(params, "limit", "1000")), 1000), 1, 10000)
        eff_t = effective_tenant(ctx, req_tenant)
        ctype, payload = export_audit_entries(r.audit; format=fmt, tenant_id=eff_t, limit=lim)
        push!(extra_hdrs, "Content-Disposition" => "attachment; filename=\"mlban_audit.$(fmt_s == "cef" ? "cef" : (fmt_s == "csv" ? "csv" : "jsonl"))\"")
        return _raw_resp(200, ctype, payload, extra_hdrs, r)
    else
        return _json_resp(404, Dict("ok" => false, "error" => "not_found"), extra_hdrs, r)
    end
end

end # module RestAPI
