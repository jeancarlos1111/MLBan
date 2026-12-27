module Cluster

using Downloads
using JSON3
using Logging
using SHA
using Sockets
using ..Types: Decision, FeatureVector, NUM_FEATURES, ZERO_ROBUST
using ..Config: ClusterConfig
using ..Storage: SQLiteStore, record_decision!, record_feedback!, upsert_cluster_node!,
                 fetch_cluster_nodes, record_cluster_policy!, fetch_cluster_policies_since,
                 count_distinct_ban_nodes

export ClusterManager, start_cluster!, stop_cluster!,
       enqueue_cluster_decision!, enqueue_cluster_feedback!,
       publish_global_policy!, sync_agent_once!,
       handle_cluster_http_request!, cluster_status_dict,
       sign_cluster_payload, verify_cluster_signature

const CLUSTER_PROTOCOL_VERSION = "0.3.0"
const MAX_CLUSTER_BODY_BYTES = 2 * 1024 * 1024

@inline function _const_time_eq_str(a::AbstractString, b::AbstractString)::Bool
    ba = codeunits(a)
    bb = codeunits(b)
    length(ba) == length(bb) || return false
    diff = UInt8(0)
    @inbounds for i in eachindex(ba, bb)
        diff |= xor(ba[i], bb[i])
    end
    return diff == UInt8(0)
end

function sign_cluster_payload(secret::AbstractString, node_id::AbstractString, ts_str::AbstractString, body::AbstractString)::String
    key = Vector{UInt8}(codeunits(secret))
    msg = Vector{UInt8}(codeunits("$(ts_str).$(node_id).$(body)"))
    return bytes2hex(SHA.hmac_sha256(key, msg))
end

function verify_cluster_signature(
    secret::AbstractString,
    headers::AbstractDict{String,String},
    body::AbstractString;
    now_ts::Float64=time(),
    max_skew_sec::Float64=300.0,
)::Tuple{Bool,String}
    isempty(secret) && return (true, "")

    # Accept HMAC-SHA256 signature headers OR fallback Bearer token when no timestamp header is present
    sig = strip(get(headers, "x-mlban-signature", ""))
    ts_str = strip(get(headers, "x-mlban-timestamp", ""))
    nid = strip(get(headers, "x-mlban-node", ""))

    if !isempty(sig) && !isempty(ts_str)
        ts_val = tryparse(Float64, ts_str)
        ts_val === nothing && return (false, "invalid_timestamp")
        if abs(now_ts - ts_val) > max_skew_sec
            return (false, "timestamp_skew_exceeded")
        end
        expected = sign_cluster_payload(secret, nid, ts_str, body)
        return _const_time_eq_str(lowercase(sig), expected) ? (true, "") : (false, "invalid_signature")
    end

    auth = strip(get(headers, "authorization", ""))
    if startswith(lowercase(auth), "bearer ")
        tok = strip(SubString(auth, 8))
        return _const_time_eq_str(tok, secret) ? (true, "") : (false, "invalid_bearer_token")
    end

    return (false, "missing_credentials")
end

function _default_cluster_http_post(url::AbstractString, headers::Vector{Pair{String,String}}, body::AbstractString, timeout_sec::Float64)::Tuple{Int,String}
    resp_io = IOBuffer()
    req_io = IOBuffer(body)
    try
        resp = Downloads.request(
            String(url);
            method="POST",
            headers=headers,
            input=req_io,
            output=resp_io,
            timeout=timeout_sec,
            throw=false,
        )
        status = resp isa Downloads.Response ? resp.status : 0
        return (status, String(take!(resp_io)))
    catch e
        return (0, sprint(showerror, e))
    end
end

mutable struct ClusterManager
    cfg::ClusterConfig
    storage::SQLiteStore
    http_post::Function
    # Callbacks wired by MLBanDaemon
    status_provider::Function     # () -> Dict{String,Any}
    on_policy::Function           # (policy::Dict{String,Any}) -> Bool
    on_shared_feedback::Function  # (fb::Dict{String,Any}) -> Nothing
    on_metric::Function           # (kind::Symbol, status::Symbol) -> Nothing
    # Agent state
    pending_decisions::Vector{Dict{String,Any}}
    pending_feedback::Vector{Dict{String,Any}}
    last_policy_cursor::Int64
    last_sync_ts::Float64
    last_sync_ok::Bool
    last_sync_error::String
    total_sync_ok::Int
    total_sync_err::Int
    total_policies_applied::Int
    # Collector server state (optional dedicated TCP listener)
    server::Union{Sockets.TCPServer,Nothing}
    bound_port::Int
    running::Ref{Bool}
    task::Union{Task,Nothing}
    lock::ReentrantLock
end

function ClusterManager(
    cfg::ClusterConfig,
    storage::SQLiteStore;
    http_post::Function=_default_cluster_http_post,
    status_provider::Function=() -> Dict{String,Any}(),
    on_policy::Function=_ -> false,
    on_shared_feedback::Function=_ -> nothing,
    on_metric::Function=(_, _) -> nothing,
)
    return ClusterManager(
        cfg,
        storage,
        http_post,
        status_provider,
        on_policy,
        on_shared_feedback,
        on_metric,
        Dict{String,Any}[],
        Dict{String,Any}[],
        Int64(0),
        0.0,
        false,
        "",
        0,
        0,
        0,
        nothing,
        0,
        Ref(false),
        nothing,
        ReentrantLock(),
    )
end

function _decision_to_wire(dec::Decision, node_id::AbstractString, seq_json::AbstractString="")::Dict{String,Any}
    return Dict{String,Any}(
        "service" => String(dec.service),
        "ip" => dec.ip,
        "timestamp" => dec.timestamp,
        "score_if" => Float64(dec.score_if),
        "score_sup" => isnan(dec.score_sup) ? nothing : Float64(dec.score_sup),
        "score_seq" => isnan(dec.score_seq) ? nothing : Float64(dec.score_seq),
        "score_final" => Float64(dec.score_final),
        "threshold_used" => Float64(dec.threshold_used),
        "action" => String(dec.action),
        "reason" => dec.reason,
        "member" => String(dec.member),
        "country" => dec.country,
        "asn" => Int(dec.asn),
        "intel_feeds" => dec.intel_feeds,
        "features" => Float64[Float64(x) for x in dec.features],
        "seq_json" => String(seq_json),
        "node_id" => String(node_id),
    )
end

function enqueue_cluster_decision!(cm::ClusterManager, dec::Decision; seq_json::AbstractString="")
    (cm.cfg.enabled && cm.cfg.role === :agent) || return nothing
    # Do not re-broadcast decisions that originated from the cluster itself
    dec.member === :cluster && return nothing
    wire = _decision_to_wire(dec, cm.cfg.node_id, seq_json)
    lock(cm.lock) do
        if length(cm.pending_decisions) >= 1024
            popfirst!(cm.pending_decisions)
        end
        push!(cm.pending_decisions, wire)
    end
    return nothing
end

function enqueue_cluster_feedback!(
    cm::ClusterManager,
    service::Symbol,
    ip::AbstractString,
    label::Int,
    source::AbstractString,
    fv::Union{FeatureVector,Nothing};
    now_ts::Float64=time(),
    seq_json::AbstractString="",
)
    (cm.cfg.enabled && cm.cfg.role === :agent) || return nothing
    item = Dict{String,Any}(
        "service" => String(service),
        "ip" => String(ip),
        "label" => label,
        "source" => String(source),
        "created_at" => now_ts,
        "node_id" => cm.cfg.node_id,
        "features" => fv === nothing ? nothing : Float64[Float64(x) for x in fv],
        "seq_json" => String(seq_json),
    )
    lock(cm.lock) do
        if length(cm.pending_feedback) >= 1024
            popfirst!(cm.pending_feedback)
        end
        push!(cm.pending_feedback, item)
    end
    return nothing
end

"""
Publish a fleet-wide ban or unban policy directly on a `:collector` node.
"""
function publish_global_policy!(
    cm::ClusterManager,
    kind::AbstractString,
    service::Symbol,
    ip::AbstractString,
    score::Float64,
    reason::AbstractString;
    origin_node::AbstractString=cm.cfg.node_id,
    ttl_sec::Float64=cm.cfg.global_ban_ttl_sec,
    now_ts::Float64=time(),
)::Int64
    return record_cluster_policy!(cm.storage, kind, String(service), String(ip), String(origin_node), score, String(reason), ttl_sec; now_ts=now_ts)
end

# ---------------------------------------------------------------------------
# Collector Sync Request Handler
# ---------------------------------------------------------------------------

function _parse_wire_fv(raw_feats)::FeatureVector
    if raw_feats isa AbstractVector && length(raw_feats) == NUM_FEATURES
        return ntuple(j -> Float32(raw_feats[j]), NUM_FEATURES)
    end
    return ntuple(_ -> 0.0f0, NUM_FEATURES)
end

function handle_collector_sync!(cm::ClusterManager, req::AbstractDict; now_ts::Float64=time())::Dict{String,Any}
    node_id = String(strip(string(get(req, "node_id", ""))))
    isempty(node_id) && return Dict{String,Any}("ok" => false, "error" => "missing node_id")
    hostname = String(strip(string(get(req, "hostname", node_id))))
    version = String(strip(string(get(req, "version", CLUSTER_PROTOCOL_VERSION))))
    uptime = Float64(get(req, "uptime_sec", 0.0))
    summary = get(req, "summary", Dict{String,Any}())
    status_json = JSON3.write(summary)

    upsert_cluster_node!(cm.storage, node_id, hostname, "agent", version, uptime, status_json; now_ts=now_ts)

    n_dec = 0
    n_prom = 0
    for d in get(req, "decisions", Any[])
        d isa AbstractDict || continue
        svc_s = String(lowercase(strip(string(get(d, "service", "")))))
        ip_s = String(strip(string(get(d, "ip", ""))))
        (isempty(svc_s) || isempty(ip_s)) && continue
        fv = _parse_wire_fv(get(d, "features", nothing))
        sup_raw = get(d, "score_sup", nothing)
        seq_raw = get(d, "score_seq", nothing)
        score_sup = sup_raw === nothing ? NaN32 : Float32(sup_raw)
        score_seq = seq_raw === nothing ? NaN32 : Float32(seq_raw)
        score_final = Float32(get(d, "score_final", 0.0))
        act_sym = Symbol(lowercase(strip(string(get(d, "action", "ban")))))
        mem_sym = Symbol(lowercase(strip(string(get(d, "member", "hybrid")))))
        dec = Decision(
            Symbol(svc_s),
            ip_s,
            Float64(get(d, "timestamp", now_ts)),
            Float32(get(d, "score_if", 0.0)),
            score_sup,
            score_final,
            Float32(get(d, "threshold_used", 0.90)),
            act_sym,
            string(get(d, "reason", "agent_decision")),
            fv,
            ZERO_ROBUST,
            mem_sym,
            string(get(d, "country", "")),
            UInt32(get(d, "asn", 0)),
            string(get(d, "intel_feeds", "")),
            score_seq,
            node_id,
        )
        sjson = string(get(d, "seq_json", ""))
        record_decision!(cm.storage, dec; seq_json=sjson, node_id=node_id)
        n_dec += 1

        # Evaluate fleet-wide ban promotion rule
        if cm.cfg.global_ban_propagation && (act_sym === :ban || act_sym === :dry_ban)
            promote = score_final >= cm.cfg.global_ban_min_score
            if !promote && cm.cfg.global_ban_min_nodes <= 1
                promote = true
            elseif !promote
                n_nodes = count_distinct_ban_nodes(cm.storage, svc_s, ip_s, now_ts - cm.cfg.global_ban_window_sec)
                promote = n_nodes >= cm.cfg.global_ban_min_nodes
            end
            if promote
                record_cluster_policy!(
                    cm.storage,
                    "global_ban",
                    svc_s,
                    ip_s,
                    node_id,
                    Float64(score_final),
                    "cluster_ban(origin=$(node_id)): $(dec.reason)",
                    cm.cfg.global_ban_ttl_sec;
                    now_ts=now_ts,
                )
                n_prom += 1
            end
        end
    end

    n_fb = 0
    for fb in get(req, "feedback", Any[])
        fb isa AbstractDict || continue
        svc_s = lowercase(strip(string(get(fb, "service", ""))))
        ip_s = strip(string(get(fb, "ip", "")))
        (isempty(svc_s) || isempty(ip_s)) && continue
        lbl = Int(get(fb, "label", 0))
        src = string(get(fb, "source", "agent_feedback"))
        fv = _parse_wire_fv(get(fb, "features", nothing))
        sjson = string(get(fb, "seq_json", ""))
        record_feedback!(
            cm.storage,
            Symbol(svc_s),
            ip_s,
            fv,
            lbl,
            "cluster:" * src;
            now_ts=Float64(get(fb, "created_at", now_ts)),
            node_id=node_id,
            seq_json=sjson,
        )
        n_fb += 1

        # Propagate administrative FP unbans fleet-wide immediately
        if lbl == 0 && (src == "admin_unban" || src == "fail2ban_unban" || src == "crowdsec_unban")
            record_cluster_policy!(
                cm.storage,
                "global_unban",
                svc_s,
                ip_s,
                node_id,
                0.0,
                "cluster_unban(origin=$(node_id)): $(src)",
                cm.cfg.global_ban_ttl_sec;
                now_ts=now_ts,
            )
        end
    end

    since_cursor = Int64(get(req, "since_cursor", 0))
    policies = fetch_cluster_policies_since(cm.storage, since_cursor; limit=200, now_ts=now_ts)
    max_cursor = isempty(policies) ? since_cursor : maximum(Int64(p["id"]) for p in policies)

    return Dict{String,Any}(
        "ok" => true,
        "collector_node_id" => cm.cfg.node_id,
        "ingested_decisions" => n_dec,
        "ingested_feedback" => n_fb,
        "promoted_policies" => n_prom,
        "cursor" => max_cursor,
        "policies" => policies,
    )
end

# ---------------------------------------------------------------------------
# Agent Sync Client
# ---------------------------------------------------------------------------

function sync_agent_once!(cm::ClusterManager; now_ts::Float64=time())::Tuple{Bool,String}
    (cm.cfg.enabled && cm.cfg.role === :agent) || return (false, "not_agent")
    isempty(cm.cfg.collector_url) && return (false, "missing_collector_url")

    decs, fbs, cursor = lock(cm.lock) do
        (copy(cm.pending_decisions), copy(cm.pending_feedback), cm.last_policy_cursor)
    end
    summary = try
        cm.status_provider()
    catch
        Dict{String,Any}()
    end
    uptime = Float64(get(summary, "uptime_sec", 0.0))

    payload = Dict{String,Any}(
        "node_id" => cm.cfg.node_id,
        "hostname" => try gethostname() catch; cm.cfg.node_id end,
        "version" => CLUSTER_PROTOCOL_VERSION,
        "uptime_sec" => uptime,
        "since_cursor" => cursor,
        "summary" => summary,
        "decisions" => decs,
        "feedback" => fbs,
    )
    body = JSON3.write(payload)
    ts_str = string(round(Int64, now_ts))
    headers = Pair{String,String}[
        "Content-Type" => "application/json",
        "X-MLBan-Node" => cm.cfg.node_id,
        "X-MLBan-Timestamp" => ts_str,
    ]
    if !isempty(cm.cfg.shared_secret)
        sig = sign_cluster_payload(cm.cfg.shared_secret, cm.cfg.node_id, ts_str, body)
        push!(headers, "X-MLBan-Signature" => sig)
    end

    base = rstrip(cm.cfg.collector_url, '/')
    url = base * "/api/v1/cluster/sync"
    status, resp_body = cm.http_post(url, headers, body, cm.cfg.timeout_sec)

    if status != 200
        err = "HTTP $(status): $(first(resp_body, 160))"
        lock(cm.lock) do
            cm.last_sync_ok = false
            cm.last_sync_error = err
            cm.total_sync_err += 1
        end
        cm.on_metric(:sync, :error)
        return (false, err)
    end

    parsed = try
        JSON3.read(resp_body, Dict{String,Any})
    catch e
        err = "invalid_json_response: $(sprint(showerror, e))"
        lock(cm.lock) do
            cm.last_sync_ok = false
            cm.last_sync_error = err
            cm.total_sync_err += 1
        end
        cm.on_metric(:sync, :error)
        return (false, err)
    end

    if get(parsed, "ok", false) != true
        err = string(get(parsed, "error", "collector_error"))
        lock(cm.lock) do
            cm.last_sync_ok = false
            cm.last_sync_error = err
            cm.total_sync_err += 1
        end
        cm.on_metric(:sync, :error)
        return (false, err)
    end

    # Clear sent items from outbox (preserving any items appended concurrently during HTTP roundtrip)
    n_sent_d = length(decs)
    n_sent_f = length(fbs)
    new_cursor = Int64(get(parsed, "cursor", cursor))
    lock(cm.lock) do
        if n_sent_d > 0 && length(cm.pending_decisions) >= n_sent_d
            deleteat!(cm.pending_decisions, 1:n_sent_d)
        end
        if n_sent_f > 0 && length(cm.pending_feedback) >= n_sent_f
            deleteat!(cm.pending_feedback, 1:n_sent_f)
        end
        cm.last_policy_cursor = max(cm.last_policy_cursor, new_cursor)
        cm.last_sync_ts = now_ts
        cm.last_sync_ok = true
        cm.last_sync_error = ""
        cm.total_sync_ok += 1
    end
    cm.on_metric(:sync, :ok)

    # Apply policies originating from other nodes (or collector manual overrides)
    applied = 0
    for pol in get(parsed, "policies", Any[])
        pol isa AbstractDict || continue
        origin = string(get(pol, "origin_node", ""))
        origin == cm.cfg.node_id && continue
        try
            if cm.on_policy(pol)
                applied += 1
                kind_sym = Symbol(lowercase(string(get(pol, "kind", "global_ban"))))
                cm.on_metric(:policy, kind_sym === :global_unban ? :unban : :ban)
            end
        catch e
            @debug "Failed applying cluster policy" policy=pol exception=e
        end
    end
    if applied > 0
        lock(cm.lock) do
            cm.total_policies_applied += applied
        end
    end
    return (true, "ok")
end

# ---------------------------------------------------------------------------
# Lightweight Collector HTTP Endpoint Dispatcher & Optional Dedicated Server
# ---------------------------------------------------------------------------

"""
Handle an HTTP request targeting `/api/v1/cluster/*`.
Returns `(status_line::String, body_json::String)`.
"""
function handle_cluster_http_request!(
    cm::ClusterManager,
    method::AbstractString,
    path::AbstractString,
    headers::AbstractDict{String,String},
    body::AbstractString;
    now_ts::Float64=time(),
)::Tuple{String,String}
    if !(cm.cfg.enabled && cm.cfg.role === :collector)
        return ("404 Not Found", JSON3.write(Dict("ok" => false, "error" => "collector_not_enabled")))
    end

    ok_auth, auth_err = verify_cluster_signature(cm.cfg.shared_secret, headers, body; now_ts=now_ts, max_skew_sec=cm.cfg.max_skew_sec)
    if !ok_auth
        return ("401 Unauthorized", JSON3.write(Dict("ok" => false, "error" => auth_err)))
    end

    if method == "POST" && path == "/api/v1/cluster/sync"
        req = try
            JSON3.read(body, Dict{String,Any})
        catch e
            return ("400 Bad Request", JSON3.write(Dict("ok" => false, "error" => "invalid_json: $(sprint(showerror, e))")))
        end
        resp = handle_collector_sync!(cm, req; now_ts=now_ts)
        return (get(resp, "ok", false) ? "200 OK" : "400 Bad Request", JSON3.write(resp))
    elseif method == "GET" && path == "/api/v1/cluster/nodes"
        nodes = fetch_cluster_nodes(cm.storage; now_ts=now_ts)
        return ("200 OK", JSON3.write(Dict("ok" => true, "collector_node_id" => cm.cfg.node_id, "nodes" => nodes)))
    elseif method == "POST" && path == "/api/v1/cluster/policies"
        req = try
            JSON3.read(body, Dict{String,Any})
        catch e
            return ("400 Bad Request", JSON3.write(Dict("ok" => false, "error" => "invalid_json")))
        end
        kind = lowercase(strip(string(get(req, "kind", "global_ban"))))
        svc = lowercase(strip(string(get(req, "service", "http"))))
        ip = strip(string(get(req, "ip", "")))
        isempty(ip) && return ("400 Bad Request", JSON3.write(Dict("ok" => false, "error" => "missing ip")))
        pid = record_cluster_policy!(
            cm.storage,
            kind,
            svc,
            ip,
            cm.cfg.node_id,
            Float64(get(req, "score", 1.0)),
            string(get(req, "reason", "collector_manual_policy")),
            Float64(get(req, "ttl_sec", cm.cfg.global_ban_ttl_sec));
            now_ts=now_ts,
        )
        return ("200 OK", JSON3.write(Dict("ok" => true, "policy_id" => pid)))
    else
        return ("404 Not Found", JSON3.write(Dict("ok" => false, "error" => "not_found")))
    end
end

function _write_json_http(sock::IO, status::AbstractString, body::AbstractString)
    resp = "HTTP/1.1 $(status)\r\n" *
           "Content-Type: application/json; charset=utf-8\r\n" *
           "Content-Length: $(ncodeunits(body))\r\n" *
           "Connection: close\r\n\r\n" *
           body
    write(sock, resp)
    flush(sock)
end

function _handle_collector_socket(sock::TCPSocket, cm::ClusterManager)
    try
        req_line = readline(sock)
        isempty(strip(req_line)) && return
        ncodeunits(req_line) > 4096 && return
        parts = split(strip(req_line))
        length(parts) >= 2 || begin
            _write_json_http(sock, "400 Bad Request", "{\"ok\":false,\"error\":\"bad_request\"}")
            return
        end
        method = uppercase(parts[1])
        path = first(split(parts[2], '?'))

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
        if content_len < 0 || content_len > MAX_CLUSTER_BODY_BYTES
            _write_json_http(sock, "413 Payload Too Large", "{\"ok\":false,\"error\":\"payload_too_large\"}")
            return
        end
        body = content_len > 0 ? String(read(sock, content_len)) : ""
        status, resp_body = handle_cluster_http_request!(cm, method, path, headers, body)
        _write_json_http(sock, status, resp_body)
    catch e
        @debug "Collector HTTP client error" exception=e
    finally
        try
            close(sock)
        catch
        end
    end
end

function start_cluster!(cm::ClusterManager; start_http_server::Bool=true)
    cm.cfg.enabled || return cm
    cm.running[] = true

    if cm.cfg.role === :collector && start_http_server
        addr = parse(IPAddr, cm.cfg.bind_host)
        srv = listen(addr, cm.cfg.bind_port)
        _, actual_port = getsockname(srv)
        cm.server = srv
        cm.bound_port = Int(actual_port)
        cm.task = @async begin
            while cm.running[]
                client = try
                    accept(srv)
                catch e
                    cm.running[] && @debug "Cluster collector accept interrupted" exception=e
                    break
                end
                @async _handle_collector_socket(client, cm)
            end
        end
        @info "MLBan Cluster Collector listening" host=cm.cfg.bind_host port=cm.bound_port node_id=cm.cfg.node_id
    elseif cm.cfg.role === :agent
        cm.task = @async begin
            while cm.running[]
                try
                    sync_agent_once!(cm)
                catch e
                    @debug "Cluster agent sync loop error" exception=e
                end
                # Interruptible sleep
                rem = cm.cfg.sync_interval_sec
                while cm.running[] && rem > 0.0
                    dt = min(rem, 0.5)
                    sleep(dt)
                    rem -= dt
                end
            end
        end
        @info "MLBan Cluster Agent started" node_id=cm.cfg.node_id collector_url=cm.cfg.collector_url interval_sec=cm.cfg.sync_interval_sec
    end
    return cm
end

function stop_cluster!(cm::ClusterManager)
    cm.running[] = false
    if cm.server !== nothing
        try
            close(cm.server)
        catch
        end
        cm.server = nothing
    end
    if cm.task !== nothing
        try
            wait(cm.task)
        catch
        end
        cm.task = nothing
    end
    return cm
end

function cluster_status_dict(cm::ClusterManager; now_ts::Float64=time())::Dict{String,Any}
    base = lock(cm.lock) do
        Dict{String,Any}(
            "enabled" => cm.cfg.enabled,
            "role" => String(cm.cfg.role),
            "node_id" => cm.cfg.node_id,
            "collector_url" => cm.cfg.collector_url,
            "bind_host" => cm.cfg.bind_host,
            "bind_port" => cm.bound_port > 0 ? cm.bound_port : cm.cfg.bind_port,
            "pending_decisions" => length(cm.pending_decisions),
            "pending_feedback" => length(cm.pending_feedback),
            "last_policy_cursor" => cm.last_policy_cursor,
            "last_sync_ok" => cm.last_sync_ok,
            "last_sync_ago_sec" => cm.last_sync_ts > 0.0 ? round(max(0.0, now_ts - cm.last_sync_ts); digits=1) : nothing,
            "last_sync_error" => cm.last_sync_error,
            "total_sync_ok" => cm.total_sync_ok,
            "total_sync_err" => cm.total_sync_err,
            "total_policies_applied" => cm.total_policies_applied,
        )
    end
    if cm.cfg.enabled && cm.cfg.role === :collector
        base["nodes"] = fetch_cluster_nodes(cm.storage; now_ts=now_ts)
    end
    return base
end

end # module Cluster
