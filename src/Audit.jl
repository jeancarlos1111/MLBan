module Audit

using Dates
using DBInterface
using JSON3
using Logging
using SHA
using ..Types: DEFAULT_TENANT
using ..Config: EnterpriseConfig, WebUIConfig, hash_api_token
using ..Storage: SQLiteStore

export AuthContext, AuditLogger, GENESIS_HASH,
       authenticate_request, authorize_request, effective_tenant,
       record_audit!, fetch_audit_entries, count_audit_entries,
       verify_audit_chain, export_audit_entries, prune_audit_entries!

const GENESIS_HASH = repeat("0", 64)

"""
Authenticated principal resolved from Bearer token or X-API-Key header.
"""
struct AuthContext
    authenticated::Bool
    actor::String
    role::Symbol          # :anonymous, :viewer, :operator, :auditor, :admin
    tenant_id::String     # "*" for global scope, or a specific tenant ID
    key_id::String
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

function _extract_token(headers::AbstractDict{String,String})::String
    auth = strip(get(headers, "authorization", ""))
    if startswith(lowercase(auth), "bearer ")
        return strip(SubString(auth, 8))
    end
    api_key = strip(get(headers, "x-api-key", ""))
    return api_key
end

"""
Resolve an `AuthContext` from HTTP request headers using RBAC API keys
with backward-compatible fallback to `webui.admin_token` / `webui.read_token`.
"""
function authenticate_request(
    ent_cfg::EnterpriseConfig,
    ui_cfg::WebUIConfig,
    headers::AbstractDict{String,String},
)::AuthContext
    tok = _extract_token(headers)
    if !isempty(tok)
        tok_hash = hash_api_token(tok)
        for k in ent_cfg.api_keys
            k.enabled || continue
            if _const_time_eq(tok_hash, k.token_hash)
                return AuthContext(true, k.name, k.role, k.tenant_id, k.id)
            end
        end
        if !isempty(ui_cfg.admin_token) && _const_time_eq(tok, ui_cfg.admin_token)
            return AuthContext(true, "webui-admin", :admin, "*", "webui-admin")
        end
        if !isempty(ui_cfg.read_token) && _const_time_eq(tok, ui_cfg.read_token)
            return AuthContext(true, "webui-reader", :viewer, "*", "webui-reader")
        end
        # Explicit token was provided but matched nothing -> invalid credentials
        return AuthContext(false, "invalid-token", :anonymous, "", "")
    end

    strict_auth = ent_cfg.require_rbac || (ent_cfg.enabled && !isempty(ent_cfg.api_keys)) || !isempty(ui_cfg.read_token)
    if strict_auth
        return AuthContext(false, "anonymous", :anonymous, "", "")
    end
    return AuthContext(false, "local-viewer", :viewer, "*", "")
end

@inline function _role_allows(actual::Symbol, required::Symbol)::Bool
    actual === :admin && return true
    if required === :viewer
        return actual === :viewer || actual === :operator || actual === :auditor
    elseif required === :operator
        return actual === :operator
    elseif required === :auditor
        return actual === :auditor
    elseif required === :admin
        return false
    end
    return false
end

"""
Authorize `ctx` for `required` role on `target_tenant`.
Returns `(allowed::Bool, status_code::Int, error_reason::String)`.
"""
function authorize_request(
    ctx::AuthContext,
    required::Symbol,
    target_tenant::AbstractString="",
)::Tuple{Bool,Int,String}
    if ctx.role === :anonymous
        return (false, 401, "unauthorized")
    end
    if !_role_allows(ctx.role, required)
        return (false, ctx.authenticated ? 403 : 401, ctx.authenticated ? "insufficient_role" : "unauthorized")
    end
    tt = strip(String(target_tenant))
    if !isempty(tt) && tt != "*" && ctx.tenant_id != "*" && tt != ctx.tenant_id
        return (false, 403, "tenant_scope_forbidden")
    end
    return (true, 200, "")
end

"""
Compute the effective tenant filter for a query given the caller's `AuthContext`.
"""
function effective_tenant(ctx::AuthContext, requested::AbstractString="")::String
    req = lowercase(strip(String(requested)))
    if ctx.tenant_id != "*" && !isempty(ctx.tenant_id)
        return ctx.tenant_id
    end
    return isempty(req) ? "*" : req
end

# ---------------------------------------------------------------------------
# Tamper-Evident SHA-256 Hash-Chained Audit Log
# ---------------------------------------------------------------------------

mutable struct AuditLogger
    storage::SQLiteStore
    cfg::EnterpriseConfig
    on_metric::Function
end

AuditLogger(storage::SQLiteStore, cfg::EnterpriseConfig; on_metric::Function=() -> nothing) =
    AuditLogger(storage, cfg, on_metric)

@inline function _compute_entry_hash(
    secret::AbstractString,
    prev_hash::AbstractString,
    ts_val::Float64,
    tenant_id::AbstractString,
    actor::AbstractString,
    role::AbstractString,
    action::AbstractString,
    resource::AbstractString,
    target::AbstractString,
    outcome::AbstractString,
    source_ip::AbstractString,
    details_json::AbstractString,
)::String
    payload = "$(prev_hash)|$(ts_val)|$(tenant_id)|$(actor)|$(role)|$(action)|$(resource)|$(target)|$(outcome)|$(source_ip)|$(details_json)"
    pbytes = Vector{UInt8}(codeunits(payload))
    if isempty(secret)
        return bytes2hex(SHA.sha256(pbytes))
    else
        kbytes = Vector{UInt8}(codeunits(secret))
        return bytes2hex(SHA.hmac_sha256(kbytes, pbytes))
    end
end

"""
Append a tamper-evident hash-chained record into `audit_log`.
Returns the inserted row `id` (`0` if auditing is disabled).
"""
function record_audit!(
    al::AuditLogger,
    actor::AbstractString,
    role::Union{Symbol,AbstractString},
    action::AbstractString,
    resource::AbstractString,
    target::AbstractString,
    outcome::AbstractString;
    tenant_id::AbstractString=DEFAULT_TENANT,
    source_ip::AbstractString="",
    details::AbstractDict=Dict{String,Any}(),
    now_ts::Float64=time(),
)::Int64
    al.cfg.audit_enabled || return Int64(0)
    ts_val = round(now_ts; digits=6)
    tid = isempty(strip(tenant_id)) ? DEFAULT_TENANT : strip(String(tenant_id))
    role_s = String(role)
    djson = JSON3.write(details)

    row_id = lock(al.storage.lock) do
        prev_hash = GENESIS_HASH
        res_prev = DBInterface.execute(al.storage.db, "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1")
        for r in res_prev
            prev_hash = String(r[:entry_hash])
            break
        end
        ehash = _compute_entry_hash(
            al.cfg.audit_hmac_secret,
            prev_hash,
            ts_val,
            tid,
            String(actor),
            role_s,
            String(action),
            String(resource),
            String(target),
            String(outcome),
            String(source_ip),
            djson,
        )
        DBInterface.execute(
            al.storage.db,
            """
            INSERT INTO audit_log (timestamp, tenant_id, actor, role, action, resource, target, outcome, source_ip, details_json, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts_val, tid, String(actor), role_s, String(action), String(resource), String(target), String(outcome), String(source_ip), djson, prev_hash, ehash),
        )
        res_id = DBInterface.execute(al.storage.db, "SELECT last_insert_rowid() AS id")
        for r in res_id
            return Int64(r[:id])
        end
        return Int64(0)
    end
    try
        al.on_metric()
    catch
    end
    return row_id
end

function fetch_audit_entries(
    al::AuditLogger;
    tenant_id::Union{AbstractString,Nothing}=nothing,
    actor::Union{AbstractString,Nothing}=nothing,
    action::Union{AbstractString,Nothing}=nothing,
    limit::Int=100,
    offset::Int=0,
)::Vector{Dict{String,Any}}
    clauses = String[]
    params = Any[]
    if tenant_id !== nothing && !isempty(strip(tenant_id)) && strip(tenant_id) != "*"
        push!(clauses, "tenant_id = ?")
        push!(params, strip(String(tenant_id)))
    end
    if actor !== nothing && !isempty(strip(actor))
        push!(clauses, "actor = ?")
        push!(params, strip(String(actor)))
    end
    if action !== nothing && !isempty(strip(action))
        push!(clauses, "action = ?")
        push!(params, strip(String(action)))
    end
    where_sql = isempty(clauses) ? "" : ("WHERE " * join(clauses, " AND "))
    push!(params, max(1, limit))
    push!(params, max(0, offset))
    out = Dict{String,Any}[]
    lock(al.storage.lock) do
        res = DBInterface.execute(
            al.storage.db,
            """
            SELECT id, timestamp, tenant_id, actor, role, action, resource, target, outcome, source_ip, details_json, prev_hash, entry_hash
            FROM audit_log
            $(where_sql)
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            Tuple(params),
        )
        for r in res
            d_obj = try
                JSON3.read(String(r[:details_json]), Dict{String,Any})
            catch
                Dict{String,Any}()
            end
            push!(out, Dict{String,Any}(
                "id" => Int64(r[:id]),
                "timestamp" => Float64(r[:timestamp]),
                "tenant_id" => String(r[:tenant_id]),
                "actor" => String(r[:actor]),
                "role" => String(r[:role]),
                "action" => String(r[:action]),
                "resource" => String(r[:resource]),
                "target" => String(r[:target]),
                "outcome" => String(r[:outcome]),
                "source_ip" => String(r[:source_ip]),
                "details" => d_obj,
                "prev_hash" => String(r[:prev_hash]),
                "entry_hash" => String(r[:entry_hash]),
            ))
        end
    end
    return out
end

function count_audit_entries(
    al::AuditLogger;
    tenant_id::Union{AbstractString,Nothing}=nothing,
    actor::Union{AbstractString,Nothing}=nothing,
    action::Union{AbstractString,Nothing}=nothing,
)::Int
    clauses = String[]
    params = Any[]
    if tenant_id !== nothing && !isempty(strip(tenant_id)) && strip(tenant_id) != "*"
        push!(clauses, "tenant_id = ?")
        push!(params, strip(String(tenant_id)))
    end
    if actor !== nothing && !isempty(strip(actor))
        push!(clauses, "actor = ?")
        push!(params, strip(String(actor)))
    end
    if action !== nothing && !isempty(strip(action))
        push!(clauses, "action = ?")
        push!(params, strip(String(action)))
    end
    where_sql = isempty(clauses) ? "" : ("WHERE " * join(clauses, " AND "))
    lock(al.storage.lock) do
        res = DBInterface.execute(al.storage.db, "SELECT COUNT(*) AS cnt FROM audit_log $(where_sql)", Tuple(params))
        for r in res
            return Int(r[:cnt])
        end
        return 0
    end
end

"""
Walk the entire `audit_log` table in ascending `id` order and verify every
`prev_hash` link and SHA-256 / HMAC-SHA256 `entry_hash`.
"""
function verify_audit_chain(al::AuditLogger)::Dict{String,Any}
    checked = 0
    expected_prev = GENESIS_HASH
    head_hash = GENESIS_HASH
    broken_id = nothing
    reason = ""
    ok = true

    lock(al.storage.lock) do
        res = DBInterface.execute(
            al.storage.db,
            """
            SELECT id, timestamp, tenant_id, actor, role, action, resource, target, outcome, source_ip, details_json, prev_hash, entry_hash
            FROM audit_log
            ORDER BY id ASC
            """,
        )
        for r in res
            rid = Int64(r[:id])
            stored_prev = String(r[:prev_hash])
            stored_hash = String(r[:entry_hash])
            if !_const_time_eq(stored_prev, expected_prev)
                ok = false
                broken_id = rid
                reason = "prev_hash_mismatch"
                break
            end
            computed = _compute_entry_hash(
                al.cfg.audit_hmac_secret,
                stored_prev,
                Float64(r[:timestamp]),
                String(r[:tenant_id]),
                String(r[:actor]),
                String(r[:role]),
                String(r[:action]),
                String(r[:resource]),
                String(r[:target]),
                String(r[:outcome]),
                String(r[:source_ip]),
                String(r[:details_json]),
            )
            if !_const_time_eq(stored_hash, computed)
                ok = false
                broken_id = rid
                reason = "entry_hash_mismatch"
                break
            end
            checked += 1
            expected_prev = stored_hash
            head_hash = stored_hash
        end
    end

    return Dict{String,Any}(
        "ok" => ok,
        "checked" => checked,
        "first_broken_id" => broken_id,
        "reason" => ok ? "chain_valid" : reason,
        "head_hash" => head_hash,
        "hmac_enabled" => !isempty(al.cfg.audit_hmac_secret),
    )
end

function _csv_escape(v)::String
    s = string(v)
    if occursin(',', s) || occursin('"', s) || occursin('\n', s) || occursin('\r', s)
        return "\"" * replace(s, "\"" => "\"\"") * "\""
    end
    return s
end

function _cef_escape(v)::String
    s = string(v)
    s = replace(s, "\\" => "\\\\", "|" => "\\|", "=" => "\\=", "\n" => " ", "\r" => " ")
    return s
end

"""
Export audit log entries in compliance formats: `:jsonl`, `:csv`, or `:cef`.
Returns `(content_type::String, body::String)`.
"""
function export_audit_entries(
    al::AuditLogger;
    format::Symbol=:jsonl,
    tenant_id::Union{AbstractString,Nothing}=nothing,
    limit::Int=1000,
)::Tuple{String,String}
    rows = fetch_audit_entries(al; tenant_id=tenant_id, limit=clamp(limit, 1, 10000), offset=0)
    reverse!(rows) # chronological export
    io = IOBuffer()
    if format === :csv
        println(io, "id,timestamp,tenant_id,actor,role,action,resource,target,outcome,source_ip,prev_hash,entry_hash")
        for r in rows
            println(io, join([
                _csv_escape(r["id"]),
                _csv_escape(r["timestamp"]),
                _csv_escape(r["tenant_id"]),
                _csv_escape(r["actor"]),
                _csv_escape(r["role"]),
                _csv_escape(r["action"]),
                _csv_escape(r["resource"]),
                _csv_escape(r["target"]),
                _csv_escape(r["outcome"]),
                _csv_escape(r["source_ip"]),
                _csv_escape(r["prev_hash"]),
                _csv_escape(r["entry_hash"]),
            ], ","))
        end
        return ("text/csv; charset=utf-8", String(take!(io)))
    elseif format === :cef
        for r in rows
            sev = r["outcome"] == "denied" || r["outcome"] == "error" ? 7 : 4
            ext = "rt=$(round(Int64, r["timestamp"] * 1000)) " *
                  "suser=$(_cef_escape(r["actor"])) " *
                  "src=$(_cef_escape(isempty(r["source_ip"]) ? "0.0.0.0" : r["source_ip"])) " *
                  "dst=$(_cef_escape(r["target"])) " *
                  "cs1Label=tenant cs1=$(_cef_escape(r["tenant_id"])) " *
                  "cs2Label=role cs2=$(_cef_escape(r["role"])) " *
                  "cs3Label=outcome cs3=$(_cef_escape(r["outcome"])) " *
                  "cs4Label=entryHash cs4=$(_cef_escape(r["entry_hash"]))"
            println(io, "CEF:0|MLBan|MLBan|1.0.0|$(_cef_escape(r["action"]))|$(_cef_escape(r["resource"]))|$(sev)|$(ext)")
        end
        return ("text/plain; charset=utf-8", String(take!(io)))
    else
        for r in rows
            println(io, JSON3.write(r))
        end
        return ("application/x-ndjson; charset=utf-8", String(take!(io)))
    end
end

function prune_audit_entries!(al::AuditLogger; now_ts::Float64=time())::Int
    cutoff = now_ts - max(1, al.cfg.audit_retention_days) * 86400.0
    lock(al.storage.lock) do
        DBInterface.execute(al.storage.db, "DELETE FROM audit_log WHERE timestamp < ?", (cutoff,))
        res = DBInterface.execute(al.storage.db, "SELECT changes() AS n")
        for r in res
            return Int(r[:n])
        end
        return 0
    end
end

end # module Audit
