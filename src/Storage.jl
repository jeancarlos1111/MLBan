module Storage

using SQLite
using DBInterface
using JSON3
using ..Types: FeatureVector, Decision, ModelMetrics, NUM_FEATURES, SEQ_DIM, DEFAULT_TENANT, feature_names_for

export SQLiteStore, open_store, close_store!, record_decision!, record_feedback!,
       record_feedback_for_ip!, fetch_feedback_rows, fetch_feedback_sequences, fetch_attack_canary,
       fetch_recent_decisions, count_decisions, fetch_ip_history, record_model_run!, feedback_counts,
       last_ban_timestamp, services_with_decisions,
       upsert_cluster_node!, fetch_cluster_nodes, record_cluster_policy!,
       fetch_cluster_policies_since, count_distinct_ban_nodes,
       fetch_decisions_timeseries, fetch_observability_summary, fetch_score_histogram,
       upsert_tenant!, fetch_tenants, delete_tenant!,
       add_whitelist_entry!, fetch_whitelist_entries, delete_whitelist_entry!

mutable struct SQLiteStore
    db::SQLite.DB
    path::String
    lock::ReentrantLock
end

function open_store(path::AbstractString)::SQLiteStore
    if path != ":memory:"
        dir = dirname(abspath(path))
        mkpath(dir)
    end
    db = SQLite.DB(path)
    DBInterface.execute(db, "PRAGMA journal_mode=WAL;")
    DBInterface.execute(db, "PRAGMA synchronous=NORMAL;")
    DBInterface.execute(db, "PRAGMA busy_timeout=5000;")

    DBInterface.execute(db, """
        CREATE TABLE IF NOT EXISTS decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service TEXT NOT NULL,
            ip TEXT NOT NULL,
            timestamp REAL NOT NULL,
            score_if REAL NOT NULL,
            score_sup REAL,
            score_final REAL NOT NULL,
            threshold_used REAL NOT NULL,
            action TEXT NOT NULL,
            reason TEXT NOT NULL,
            features_json TEXT NOT NULL,
            member TEXT NOT NULL DEFAULT 'hybrid',
            country TEXT NOT NULL DEFAULT '',
            asn INTEGER NOT NULL DEFAULT 0,
            intel_feeds TEXT NOT NULL DEFAULT ''
        );
    """)
    for alter_sql in (
        "ALTER TABLE decisions ADD COLUMN member TEXT NOT NULL DEFAULT 'hybrid';",
        "ALTER TABLE decisions ADD COLUMN country TEXT NOT NULL DEFAULT '';",
        "ALTER TABLE decisions ADD COLUMN asn INTEGER NOT NULL DEFAULT 0;",
        "ALTER TABLE decisions ADD COLUMN intel_feeds TEXT NOT NULL DEFAULT '';",
        "ALTER TABLE decisions ADD COLUMN score_seq REAL;",
        "ALTER TABLE decisions ADD COLUMN seq_json TEXT NOT NULL DEFAULT '';",
        "ALTER TABLE decisions ADD COLUMN node_id TEXT NOT NULL DEFAULT 'local';",
        "ALTER TABLE decisions ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default';",
    )
        try
            DBInterface.execute(db, alter_sql)
        catch
        end
    end
    DBInterface.execute(db, "CREATE INDEX IF NOT EXISTS idx_decisions_svc_ip_ts ON decisions(service, ip, timestamp DESC);")
    DBInterface.execute(db, "CREATE INDEX IF NOT EXISTS idx_decisions_ts ON decisions(timestamp DESC);")
    DBInterface.execute(db, "CREATE INDEX IF NOT EXISTS idx_decisions_tenant_ts ON decisions(tenant_id, timestamp DESC);")

    DBInterface.execute(db, """
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service TEXT NOT NULL,
            ip TEXT NOT NULL,
            decision_id INTEGER,
            label INTEGER NOT NULL,
            source TEXT NOT NULL,
            created_at REAL NOT NULL,
            features_json TEXT NOT NULL,
            node_id TEXT NOT NULL DEFAULT 'local',
            seq_json TEXT NOT NULL DEFAULT '',
            tenant_id TEXT NOT NULL DEFAULT 'default'
        );
    """)
    for alter_sql in (
        "ALTER TABLE feedback ADD COLUMN node_id TEXT NOT NULL DEFAULT 'local';",
        "ALTER TABLE feedback ADD COLUMN seq_json TEXT NOT NULL DEFAULT '';",
        "ALTER TABLE feedback ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default';",
    )
        try
            DBInterface.execute(db, alter_sql)
        catch
        end
    end
    DBInterface.execute(db, "CREATE INDEX IF NOT EXISTS idx_feedback_svc_ts ON feedback(service, created_at DESC);")

    DBInterface.execute(db, """
        CREATE TABLE IF NOT EXISTS model_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service TEXT NOT NULL,
            timestamp REAL NOT NULL,
            mode TEXT NOT NULL,
            n_unsupervised INTEGER NOT NULL,
            n_feedback_tp INTEGER NOT NULL,
            n_feedback_fp INTEGER NOT NULL,
            alpha REAL NOT NULL,
            fp_suppression_rate REAL NOT NULL,
            model_path TEXT NOT NULL,
            tenant_id TEXT NOT NULL DEFAULT 'default'
        );
    """)
    try
        DBInterface.execute(db, "ALTER TABLE model_runs ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default';")
    catch
    end

    DBInterface.execute(db, """
        CREATE TABLE IF NOT EXISTS cluster_nodes (
            node_id TEXT PRIMARY KEY,
            hostname TEXT NOT NULL DEFAULT '',
            role TEXT NOT NULL DEFAULT 'agent',
            version TEXT NOT NULL DEFAULT '1.0.0',
            last_seen REAL NOT NULL,
            uptime_sec REAL NOT NULL DEFAULT 0.0,
            status_json TEXT NOT NULL DEFAULT '{}'
        );
    """)

    DBInterface.execute(db, """
        CREATE TABLE IF NOT EXISTS cluster_policies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at REAL NOT NULL,
            kind TEXT NOT NULL,
            service TEXT NOT NULL,
            ip TEXT NOT NULL,
            origin_node TEXT NOT NULL,
            score REAL NOT NULL,
            reason TEXT NOT NULL,
            expires_at REAL NOT NULL,
            tenant_id TEXT NOT NULL DEFAULT 'default'
        );
    """)
    try
        DBInterface.execute(db, "ALTER TABLE cluster_policies ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default';")
    catch
    end
    DBInterface.execute(db, "CREATE INDEX IF NOT EXISTS idx_cluster_policies_exp ON cluster_policies(expires_at DESC);")

    # Multi-tenancy & Enterprise Audit tables (v1.0.0)
    DBInterface.execute(db, """
        CREATE TABLE IF NOT EXISTS tenants (
            id TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at REAL NOT NULL,
            config_json TEXT NOT NULL DEFAULT '{}'
        );
    """)
    DBInterface.execute(
        db,
        "INSERT OR IGNORE INTO tenants (id, display_name, enabled, created_at, config_json) VALUES (?, ?, 1, ?, '{}')",
        (DEFAULT_TENANT, "Default", time()),
    )

    DBInterface.execute(db, """
        CREATE TABLE IF NOT EXISTS tenant_whitelists (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id TEXT NOT NULL,
            cidr TEXT NOT NULL,
            comment TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            UNIQUE(tenant_id, cidr)
        );
    """)

    DBInterface.execute(db, """
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            tenant_id TEXT NOT NULL,
            actor TEXT NOT NULL,
            role TEXT NOT NULL,
            action TEXT NOT NULL,
            resource TEXT NOT NULL,
            target TEXT NOT NULL,
            outcome TEXT NOT NULL,
            source_ip TEXT NOT NULL DEFAULT '',
            details_json TEXT NOT NULL DEFAULT '{}',
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        );
    """)
    DBInterface.execute(db, "CREATE INDEX IF NOT EXISTS idx_audit_tenant_ts ON audit_log(tenant_id, timestamp DESC);")

    return SQLiteStore(db, String(path), ReentrantLock())
end

function close_store!(store::SQLiteStore)
    lock(store.lock) do
        try
            SQLite.close(store.db)
        catch
        end
    end
end

@inline function _fv_to_json(fv::FeatureVector)::String
    return JSON3.write(collect(fv))
end

function _json_to_fv(s::AbstractString)::Union{FeatureVector,Nothing}
    arr = try
        JSON3.read(s, Vector{Float32})
    catch
        return nothing
    end
    length(arr) == NUM_FEATURES || return nothing
    return ntuple(i -> arr[i], NUM_FEATURES)
end

function record_decision!(
    store::SQLiteStore,
    dec::Decision;
    seq_json::AbstractString="",
    node_id::AbstractString="",
    tenant_id::AbstractString="",
)::Int64
    fjson = _fv_to_json(dec.features)
    sup_val = isnan(dec.score_sup) ? missing : Float64(dec.score_sup)
    seq_val = isnan(dec.score_seq) ? missing : Float64(dec.score_seq)
    nid = !isempty(node_id) ? String(node_id) : (isempty(dec.node_id) ? "local" : dec.node_id)
    tid = !isempty(tenant_id) ? String(tenant_id) : (isempty(dec.tenant_id) ? DEFAULT_TENANT : dec.tenant_id)
    lock(store.lock) do
        DBInterface.execute(
            store.db,
            """
            INSERT INTO decisions (service, ip, timestamp, score_if, score_sup, score_final, threshold_used, action, reason, features_json, member, country, asn, intel_feeds, score_seq, seq_json, node_id, tenant_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                String(dec.service),
                dec.ip,
                dec.timestamp,
                Float64(dec.score_if),
                sup_val,
                Float64(dec.score_final),
                Float64(dec.threshold_used),
                String(dec.action),
                dec.reason,
                fjson,
                String(dec.member),
                dec.country,
                Int(dec.asn),
                dec.intel_feeds,
                seq_val,
                String(seq_json),
                nid,
                tid,
            ),
        )
        res = DBInterface.execute(store.db, "SELECT last_insert_rowid() AS id")
        for row in res
            return Int64(row[:id])
        end
        return Int64(0)
    end
end

function record_feedback!(
    store::SQLiteStore,
    service::Symbol,
    ip::AbstractString,
    fv::FeatureVector,
    label::Int,
    source::AbstractString;
    decision_id::Union{Int64,Missing}=missing,
    now_ts::Float64=time(),
    node_id::AbstractString="local",
    seq_json::AbstractString="",
    tenant_id::AbstractString=DEFAULT_TENANT,
)
    fjson = _fv_to_json(fv)
    lock(store.lock) do
        DBInterface.execute(
            store.db,
            """
            INSERT INTO feedback (service, ip, decision_id, label, source, created_at, features_json, node_id, seq_json, tenant_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (String(service), String(ip), decision_id, label, String(source), now_ts, fjson, String(node_id), String(seq_json), String(tenant_id)),
        )
    end
end

function record_feedback_for_ip!(
    store::SQLiteStore,
    service::Symbol,
    ip::AbstractString,
    label::Int,
    source::AbstractString;
    fallback_fv::Union{FeatureVector,Nothing}=nothing,
    fallback_seq_json::AbstractString="",
    max_decisions::Int=3,
    now_ts::Float64=time(),
    node_id::AbstractString="local",
    tenant_id::AbstractString=DEFAULT_TENANT,
)::Int
    inserted = 0
    svc_str = String(service)
    tid = String(tenant_id)
    lock(store.lock) do
        res = DBInterface.execute(
            store.db,
            """
            SELECT id, features_json, seq_json FROM decisions
            WHERE tenant_id = ? AND service = ? AND ip = ?
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (tid, svc_str, String(ip), max_decisions),
        )
        rows = [(Int64(r[:id]), String(r[:features_json]), ismissing(r[:seq_json]) ? "" : String(r[:seq_json])) for r in res]
        if !isempty(rows)
            for (did, fjson, sjson) in rows
                DBInterface.execute(
                    store.db,
                    """
                    INSERT INTO feedback (service, ip, decision_id, label, source, created_at, features_json, node_id, seq_json, tenant_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (svc_str, String(ip), did, label, String(source), now_ts, fjson, String(node_id), isempty(sjson) ? String(fallback_seq_json) : sjson, tid),
                )
                inserted += 1
            end
        elseif fallback_fv !== nothing
            fjson = _fv_to_json(fallback_fv)
            DBInterface.execute(
                store.db,
                """
                INSERT INTO feedback (service, ip, decision_id, label, source, created_at, features_json, node_id, seq_json, tenant_id)
                VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)
                """,
                (svc_str, String(ip), label, String(source), now_ts, fjson, String(node_id), String(fallback_seq_json), tid),
            )
            inserted += 1
        end
    end
    return inserted
end

function fetch_feedback_rows(
    store::SQLiteStore,
    service::Symbol;
    max_age_days::Float64=90.0,
    max_per_ip::Int=0,
    now_ts::Float64=time(),
    tenant_id::Union{AbstractString,Nothing}=nothing,
)::Vector{Tuple{FeatureVector,Int,Bool,Float64}}
    cutoff = now_ts - max_age_days * 86400.0
    out = Tuple{FeatureVector,Int,Bool,Float64}[]
    ip_lbl_counts = max_per_ip > 0 ? Dict{Tuple{String,Int},Int}() : nothing
    lock(store.lock) do
        res = if tenant_id === nothing
            DBInterface.execute(
                store.db,
                """
                SELECT ip, label, source, created_at, features_json
                FROM feedback
                WHERE service = ? AND created_at >= ?
                ORDER BY created_at DESC
                """,
                (String(service), cutoff),
            )
        else
            DBInterface.execute(
                store.db,
                """
                SELECT ip, label, source, created_at, features_json
                FROM feedback
                WHERE tenant_id = ? AND service = ? AND created_at >= ?
                ORDER BY created_at DESC
                """,
                (String(tenant_id), String(service), cutoff),
            )
        end
        for row in res
            fv = _json_to_fv(String(row[:features_json]))
            fv === nothing && continue
            lbl = Int(row[:label])
            if ip_lbl_counts !== nothing
                key = (String(row[:ip]), lbl)
                cnt = get(ip_lbl_counts, key, 0)
                cnt >= max_per_ip && continue
                ip_lbl_counts[key] = cnt + 1
            end
            src = String(row[:source])
            is_admin_fp = (lbl == 0) && (src == "admin_unban" || src == "fail2ban_unban")
            age_days = max(0.0, (now_ts - Float64(row[:created_at])) / 86400.0)
            push!(out, (fv, lbl, is_admin_fp, age_days))
        end
    end
    return out
end

"""
Fetch confirmed attack feature vectors (TP feedback and non-reverted bans)
to serve as a canary validation set during retraining.
Caps contribution to at most 4 samples per IP for diversity.
"""
function fetch_attack_canary(
    store::SQLiteStore,
    service::Symbol;
    limit::Int=256,
    max_per_ip::Int=4,
)::Vector{FeatureVector}
    out = FeatureVector[]
    ip_counts = Dict{String,Int}()
    svc_str = String(service)
    lock(store.lock) do
        # 1. Explicit TP feedback (label = 1)
        res_tp = DBInterface.execute(
            store.db,
            """
            SELECT ip, features_json
            FROM feedback
            WHERE service = ? AND label = 1
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (svc_str, limit),
        )
        for row in res_tp
            length(out) >= limit && break
            ip = String(row[:ip])
            cnt = get(ip_counts, ip, 0)
            cnt >= max_per_ip && continue
            fv = _json_to_fv(String(row[:features_json]))
            fv === nothing && continue
            ip_counts[ip] = cnt + 1
            push!(out, fv)
        end

        # 2. Recent ban/dry_ban decisions whose IP has not been subsequently marked FP (label = 0)
        if length(out) < limit
            res_ban = DBInterface.execute(
                store.db,
                """
                SELECT d.ip, d.features_json
                FROM decisions d
                WHERE d.service = ?
                  AND d.action IN ('ban', 'dry_ban')
                  AND NOT EXISTS (
                      SELECT 1 FROM feedback f
                      WHERE f.service = d.service
                        AND f.ip = d.ip
                        AND f.label = 0
                        AND f.created_at >= d.timestamp
                  )
                ORDER BY d.timestamp DESC
                LIMIT ?
                """,
                (svc_str, limit * 2),
            )
            for row in res_ban
                length(out) >= limit && break
                ip = String(row[:ip])
                cnt = get(ip_counts, ip, 0)
                cnt >= max_per_ip && continue
                fv = _json_to_fv(String(row[:features_json]))
                fv === nothing && continue
                ip_counts[ip] = cnt + 1
                push!(out, fv)
            end
        end
    end
    return out
end

function _json_to_seq(s::AbstractString)::Union{Matrix{Float32},Nothing}
    isempty(s) && return nothing
    parsed = try
        JSON3.read(s)
    catch
        return nothing
    end
    T = length(parsed)
    T < 2 && return nothing
    mat = Matrix{Float32}(undef, SEQ_DIM, T)
    @inbounds for t in 1:T
        row = parsed[t]
        length(row) == SEQ_DIM || return nothing
        for d in 1:SEQ_DIM
            mat[d, t] = Float32(row[d])
        end
    end
    return mat
end

function fetch_feedback_sequences(
    store::SQLiteStore,
    service::Symbol;
    max_age_days::Float64=90.0,
    max_per_ip::Int=8,
    now_ts::Float64=time(),
)::Vector{Tuple{Matrix{Float32},Int,Bool,Float64}}
    cutoff = now_ts - max_age_days * 86400.0
    out = Tuple{Matrix{Float32},Int,Bool,Float64}[]
    ip_lbl_counts = max_per_ip > 0 ? Dict{Tuple{String,Int},Int}() : nothing
    lock(store.lock) do
        res = DBInterface.execute(
            store.db,
            """
            SELECT ip, label, source, created_at, seq_json
            FROM feedback
            WHERE service = ? AND created_at >= ? AND seq_json != ''
            ORDER BY created_at DESC
            """,
            (String(service), cutoff),
        )
        for row in res
            sjson = ismissing(row[:seq_json]) ? "" : String(row[:seq_json])
            mat = _json_to_seq(sjson)
            mat === nothing && continue
            lbl = Int(row[:label])
            if ip_lbl_counts !== nothing
                key = (String(row[:ip]), lbl)
                cnt = get(ip_lbl_counts, key, 0)
                cnt >= max_per_ip && continue
                ip_lbl_counts[key] = cnt + 1
            end
            src = String(row[:source])
            is_admin_fp = (lbl == 0) && (src == "admin_unban" || src == "fail2ban_unban" || src == "crowdsec_unban")
            age_days = max(0.0, (now_ts - Float64(row[:created_at])) / 86400.0)
            push!(out, (mat, lbl, is_admin_fp, age_days))
        end
    end
    return out
end

function fetch_recent_decisions(
    store::SQLiteStore;
    service::Union{Symbol,Nothing}=nothing,
    node_id::Union{AbstractString,Nothing}=nothing,
    action::Union{AbstractString,Nothing}=nothing,
    tenant_id::Union{AbstractString,Nothing}=nothing,
    limit::Int=20,
    offset::Int=0,
)::Vector{Dict{String,Any}}
    out = Dict{String,Any}[]
    clauses = String[]
    params = Any[]
    if service !== nothing
        push!(clauses, "service = ?")
        push!(params, String(service))
    end
    if node_id !== nothing && !isempty(strip(node_id))
        push!(clauses, "node_id = ?")
        push!(params, strip(String(node_id)))
    end
    if action !== nothing && !isempty(strip(action))
        push!(clauses, "action = ?")
        push!(params, strip(String(action)))
    end
    if tenant_id !== nothing && !isempty(strip(tenant_id)) && strip(tenant_id) != "*"
        push!(clauses, "tenant_id = ?")
        push!(params, strip(String(tenant_id)))
    end
    where_sql = isempty(clauses) ? "" : ("WHERE " * join(clauses, " AND "))
    push!(params, max(1, limit))
    push!(params, max(0, offset))
    sql = """
        SELECT id, service, ip, timestamp, score_if, score_sup, score_seq, score_final, threshold_used, action, reason, member, country, asn, intel_feeds, node_id, tenant_id
        FROM decisions
        $(where_sql)
        ORDER BY timestamp DESC
        LIMIT ? OFFSET ?
    """
    lock(store.lock) do
        res = DBInterface.execute(store.db, sql, Tuple(params))
        for row in res
            feeds_s = ismissing(row[:intel_feeds]) ? "" : String(row[:intel_feeds])
            push!(out, Dict{String,Any}(
                "id" => Int64(row[:id]),
                "service" => String(row[:service]),
                "ip" => String(row[:ip]),
                "timestamp" => Float64(row[:timestamp]),
                "score_if" => Float64(row[:score_if]),
                "score_sup" => ismissing(row[:score_sup]) ? nothing : Float64(row[:score_sup]),
                "score_seq" => ismissing(row[:score_seq]) ? nothing : Float64(row[:score_seq]),
                "score_final" => Float64(row[:score_final]),
                "threshold_used" => Float64(row[:threshold_used]),
                "action" => String(row[:action]),
                "reason" => String(row[:reason]),
                "member" => ismissing(row[:member]) ? "hybrid" : String(row[:member]),
                "country" => ismissing(row[:country]) ? "" : String(row[:country]),
                "asn" => ismissing(row[:asn]) ? 0 : Int(row[:asn]),
                "intel_feeds" => isempty(feeds_s) ? String[] : String.(split(feeds_s, ",")),
                "node_id" => ismissing(row[:node_id]) ? "local" : String(row[:node_id]),
                "tenant_id" => ismissing(row[:tenant_id]) ? DEFAULT_TENANT : String(row[:tenant_id]),
            ))
        end
    end
    return out
end

function count_decisions(
    store::SQLiteStore;
    service::Union{Symbol,Nothing}=nothing,
    node_id::Union{AbstractString,Nothing}=nothing,
    action::Union{AbstractString,Nothing}=nothing,
    tenant_id::Union{AbstractString,Nothing}=nothing,
)::Int
    clauses = String[]
    params = Any[]
    if service !== nothing
        push!(clauses, "service = ?")
        push!(params, String(service))
    end
    if node_id !== nothing && !isempty(strip(node_id))
        push!(clauses, "node_id = ?")
        push!(params, strip(String(node_id)))
    end
    if action !== nothing && !isempty(strip(action))
        push!(clauses, "action = ?")
        push!(params, strip(String(action)))
    end
    if tenant_id !== nothing && !isempty(strip(tenant_id)) && strip(tenant_id) != "*"
        push!(clauses, "tenant_id = ?")
        push!(params, strip(String(tenant_id)))
    end
    where_sql = isempty(clauses) ? "" : ("WHERE " * join(clauses, " AND "))
    lock(store.lock) do
        res = DBInterface.execute(store.db, "SELECT COUNT(*) AS cnt FROM decisions $(where_sql)", Tuple(params))
        for row in res
            return Int(row[:cnt])
        end
        return 0
    end
end

"""
Fetch historical decisions and feedback entries for a specific `ip` (optionally scoped to `service`)
for `mlban explain <IP>`.
"""
function fetch_ip_history(
    store::SQLiteStore,
    ip::AbstractString;
    service::Union{Symbol,Nothing}=nothing,
    tenant_id::Union{AbstractString,Nothing}=nothing,
    limit::Int=10,
)::Dict{String,Any}
    decisions = Dict{String,Any}[]
    fb_entries = Dict{String,Any}[]
    tp_cnt = 0
    fp_cnt = 0
    ip_s = String(ip)
    t_filter = tenant_id !== nothing && !isempty(strip(tenant_id)) && strip(tenant_id) != "*"
    lock(store.lock) do
        d_clauses = String["ip = ?"]
        d_params = Any[ip_s]
        if service !== nothing
            push!(d_clauses, "service = ?")
            push!(d_params, String(service))
        end
        if t_filter
            push!(d_clauses, "tenant_id = ?")
            push!(d_params, strip(String(tenant_id)))
        end
        push!(d_params, limit)
        res_d = DBInterface.execute(
            store.db,
            """
            SELECT id, service, timestamp, score_if, score_sup, score_final, threshold_used, action, reason, features_json, member, country, asn, intel_feeds, tenant_id
            FROM decisions
            WHERE $(join(d_clauses, " AND "))
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            Tuple(d_params),
        )
        for row in res_d
            svc_sym = Symbol(String(row[:service]))
            fv = _json_to_fv(String(row[:features_json]))
            named_feats = Dict{String,Float64}()
            if fv !== nothing
                fnames = feature_names_for(svc_sym)
                for j in 1:NUM_FEATURES
                    named_feats[String(fnames[j])] = round(Float64(fv[j]); digits=4)
                end
            end
            feeds_s = ismissing(row[:intel_feeds]) ? "" : String(row[:intel_feeds])
            push!(decisions, Dict{String,Any}(
                "id" => Int64(row[:id]),
                "service" => String(row[:service]),
                "tenant_id" => ismissing(row[:tenant_id]) ? DEFAULT_TENANT : String(row[:tenant_id]),
                "timestamp" => Float64(row[:timestamp]),
                "score_if" => round(Float64(row[:score_if]); digits=4),
                "score_sup" => ismissing(row[:score_sup]) ? nothing : round(Float64(row[:score_sup]); digits=4),
                "score_final" => round(Float64(row[:score_final]); digits=4),
                "threshold_used" => round(Float64(row[:threshold_used]); digits=4),
                "action" => String(row[:action]),
                "reason" => String(row[:reason]),
                "member" => ismissing(row[:member]) ? "hybrid" : String(row[:member]),
                "country" => ismissing(row[:country]) ? "" : String(row[:country]),
                "asn" => ismissing(row[:asn]) ? 0 : Int(row[:asn]),
                "intel_feeds" => isempty(feeds_s) ? String[] : String.(split(feeds_s, ",")),
                "features" => named_feats,
            ))
        end

        f_clauses = String["ip = ?"]
        f_params = Any[ip_s]
        if service !== nothing
            push!(f_clauses, "service = ?")
            push!(f_params, String(service))
        end
        if t_filter
            push!(f_clauses, "tenant_id = ?")
            push!(f_params, strip(String(tenant_id)))
        end
        push!(f_params, limit)
        res_f = DBInterface.execute(
            store.db,
            """
            SELECT id, service, label, source, created_at
            FROM feedback
            WHERE $(join(f_clauses, " AND "))
            ORDER BY created_at DESC
            LIMIT ?
            """,
            Tuple(f_params),
        )
        for row in res_f
            lbl = Int(row[:label])
            lbl == 1 ? (tp_cnt += 1) : (fp_cnt += 1)
            push!(fb_entries, Dict{String,Any}(
                "id" => Int64(row[:id]),
                "service" => String(row[:service]),
                "label" => lbl == 1 ? "tp" : "fp",
                "source" => String(row[:source]),
                "created_at" => Float64(row[:created_at]),
            ))
        end
    end
    return Dict{String,Any}(
        "decisions" => decisions,
        "feedback_tp" => tp_cnt,
        "feedback_fp" => fp_cnt,
        "feedback" => fb_entries,
    )
end

function record_model_run!(store::SQLiteStore, m::ModelMetrics, model_path::AbstractString; tenant_id::AbstractString=DEFAULT_TENANT)
    lock(store.lock) do
        DBInterface.execute(
            store.db,
            """
            INSERT INTO model_runs (service, timestamp, mode, n_unsupervised, n_feedback_tp, n_feedback_fp, alpha, fp_suppression_rate, model_path, tenant_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                String(m.service),
                m.timestamp,
                String(m.mode),
                m.n_unsupervised,
                m.n_feedback_tp,
                m.n_feedback_fp,
                Float64(m.alpha),
                Float64(m.fp_suppression_rate),
                String(model_path),
                String(tenant_id),
            ),
        )
    end
end

function feedback_counts(
    store::SQLiteStore;
    service::Union{Symbol,Nothing}=nothing,
    tenant_id::Union{AbstractString,Nothing}=nothing,
)::NamedTuple{(:tp,:fp),Tuple{Int,Int}}
    clauses = String[]
    params = Any[]
    if service !== nothing
        push!(clauses, "service = ?")
        push!(params, String(service))
    end
    if tenant_id !== nothing && !isempty(strip(tenant_id)) && strip(tenant_id) != "*"
        push!(clauses, "tenant_id = ?")
        push!(params, strip(String(tenant_id)))
    end
    where_sql = isempty(clauses) ? "" : ("WHERE " * join(clauses, " AND "))
    lock(store.lock) do
        tp = 0
        fp = 0
        res = DBInterface.execute(store.db, "SELECT label, COUNT(*) AS cnt FROM feedback $(where_sql) GROUP BY label", Tuple(params))
        for row in res
            if Int(row[:label]) == 1
                tp = Int(row[:cnt])
            else
                fp = Int(row[:cnt])
            end
        end
        return (tp=tp, fp=fp)
    end
end

function last_ban_timestamp(store::SQLiteStore, service::Symbol, ip::AbstractString; tenant_id::AbstractString=DEFAULT_TENANT)::Union{Float64,Nothing}
    lock(store.lock) do
        res = DBInterface.execute(
            store.db,
            """
            SELECT timestamp FROM decisions
            WHERE tenant_id = ? AND service = ? AND ip = ? AND action IN ('ban', 'dry_ban')
            ORDER BY timestamp DESC
            LIMIT 1
            """,
            (String(tenant_id), String(service), String(ip)),
        )
        for row in res
            return Float64(row[:timestamp])
        end
        return nothing
    end
end

function services_with_decisions(store::SQLiteStore, ip::AbstractString; tenant_id::Union{AbstractString,Nothing}=nothing)::Vector{Symbol}
    out = Symbol[]
    lock(store.lock) do
        res = if tenant_id === nothing
            DBInterface.execute(store.db, "SELECT DISTINCT service FROM decisions WHERE ip = ?", (String(ip),))
        else
            DBInterface.execute(store.db, "SELECT DISTINCT service FROM decisions WHERE tenant_id = ? AND ip = ?", (String(tenant_id), String(ip)))
        end
        for row in res
            push!(out, Symbol(String(row[:service])))
        end
    end
    return out
end

# ---------------------------------------------------------------------------
# Multi-Host Cluster & WebUI Observability Queries
# ---------------------------------------------------------------------------

function upsert_cluster_node!(
    store::SQLiteStore,
    node_id::AbstractString,
    hostname::AbstractString,
    role::AbstractString,
    version::AbstractString,
    uptime_sec::Float64,
    status_json::AbstractString;
    now_ts::Float64=time(),
)
    lock(store.lock) do
        DBInterface.execute(
            store.db,
            """
            INSERT INTO cluster_nodes (node_id, hostname, role, version, last_seen, uptime_sec, status_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(node_id) DO UPDATE SET
                hostname = excluded.hostname,
                role = excluded.role,
                version = excluded.version,
                last_seen = excluded.last_seen,
                uptime_sec = excluded.uptime_sec,
                status_json = excluded.status_json
            """,
            (String(node_id), String(hostname), String(role), String(version), now_ts, uptime_sec, String(status_json)),
        )
    end
end

function fetch_cluster_nodes(
    store::SQLiteStore;
    now_ts::Float64=time(),
    stale_after_sec::Float64=30.0,
)::Vector{Dict{String,Any}}
    out = Dict{String,Any}[]
    lock(store.lock) do
        res = DBInterface.execute(
            store.db,
            "SELECT node_id, hostname, role, version, last_seen, uptime_sec, status_json FROM cluster_nodes ORDER BY last_seen DESC",
        )
        for row in res
            ls = Float64(row[:last_seen])
            age = max(0.0, now_ts - ls)
            st_obj = try
                JSON3.read(String(row[:status_json]), Dict{String,Any})
            catch
                Dict{String,Any}()
            end
            push!(out, Dict{String,Any}(
                "node_id" => String(row[:node_id]),
                "hostname" => String(row[:hostname]),
                "role" => String(row[:role]),
                "version" => String(row[:version]),
                "last_seen" => ls,
                "last_seen_ago_sec" => round(age; digits=1),
                "status" => age <= stale_after_sec ? "online" : (age <= stale_after_sec * 4.0 ? "stale" : "offline"),
                "uptime_sec" => round(Float64(row[:uptime_sec]); digits=1),
                "summary" => st_obj,
            ))
        end
    end
    return out
end

function record_cluster_policy!(
    store::SQLiteStore,
    kind::AbstractString,
    service::AbstractString,
    ip::AbstractString,
    origin_node::AbstractString,
    score::Float64,
    reason::AbstractString,
    ttl_sec::Float64;
    now_ts::Float64=time(),
)::Int64
    exp_ts = now_ts + max(ttl_sec, 10.0)
    lock(store.lock) do
        DBInterface.execute(
            store.db,
            """
            INSERT INTO cluster_policies (created_at, kind, service, ip, origin_node, score, reason, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (now_ts, String(kind), String(service), String(ip), String(origin_node), score, String(reason), exp_ts),
        )
        res = DBInterface.execute(store.db, "SELECT last_insert_rowid() AS id")
        for row in res
            return Int64(row[:id])
        end
        return Int64(0)
    end
end

function fetch_cluster_policies_since(
    store::SQLiteStore,
    cursor_id::Int64;
    limit::Int=200,
    now_ts::Float64=time(),
)::Vector{Dict{String,Any}}
    out = Dict{String,Any}[]
    lock(store.lock) do
        res = DBInterface.execute(
            store.db,
            """
            SELECT id, created_at, kind, service, ip, origin_node, score, reason, expires_at
            FROM cluster_policies
            WHERE id > ? AND expires_at > ?
            ORDER BY id ASC
            LIMIT ?
            """,
            (cursor_id, now_ts, limit),
        )
        for row in res
            push!(out, Dict{String,Any}(
                "id" => Int64(row[:id]),
                "created_at" => Float64(row[:created_at]),
                "kind" => String(row[:kind]),
                "service" => String(row[:service]),
                "ip" => String(row[:ip]),
                "origin_node" => String(row[:origin_node]),
                "score" => Float64(row[:score]),
                "reason" => String(row[:reason]),
                "expires_at" => Float64(row[:expires_at]),
            ))
        end
    end
    return out
end

function count_distinct_ban_nodes(
    store::SQLiteStore,
    service::AbstractString,
    ip::AbstractString,
    since_ts::Float64,
)::Int
    lock(store.lock) do
        res = DBInterface.execute(
            store.db,
            """
            SELECT COUNT(DISTINCT node_id) AS cnt
            FROM decisions
            WHERE service = ? AND ip = ? AND action IN ('ban', 'dry_ban') AND timestamp >= ?
            """,
            (String(service), String(ip), since_ts),
        )
        for row in res
            return Int(row[:cnt])
        end
        return 0
    end
end

function fetch_decisions_timeseries(
    store::SQLiteStore;
    window_sec::Float64=3600.0,
    bucket_sec::Float64=60.0,
    service::Union{Symbol,Nothing}=nothing,
    tenant_id::Union{AbstractString,Nothing}=nothing,
    now_ts::Float64=time(),
)::Vector{Dict{String,Any}}
    bsec = max(10.0, bucket_sec)
    cutoff = now_ts - max(60.0, window_sec)
    counts = Dict{Int64,Dict{String,Any}}()
    clauses = String["timestamp >= ?"]
    params = Any[cutoff]
    if service !== nothing
        push!(clauses, "service = ?")
        push!(params, String(service))
    end
    if tenant_id !== nothing && !isempty(strip(tenant_id)) && strip(tenant_id) != "*"
        push!(clauses, "tenant_id = ?")
        push!(params, strip(String(tenant_id)))
    end
    where_sql = join(clauses, " AND ")
    lock(store.lock) do
        res = DBInterface.execute(
            store.db,
            "SELECT timestamp, service, action FROM decisions WHERE $(where_sql) ORDER BY timestamp ASC",
            Tuple(params),
        )
        for row in res
            bk = floor(Int64, Float64(row[:timestamp]) / bsec) * Int64(round(bsec))
            entry = get!(counts, bk) do
                Dict{String,Any}("total" => 0, "ban" => 0, "dry_ban" => 0, "circuit_break" => 0, "services" => Dict{String,Int}())
            end
            entry["total"] = entry["total"]::Int + 1
            act = String(row[:action])
            if act == "ban" || act == "dry_ban" || act == "circuit_break"
                entry[act] = entry[act]::Int + 1
            end
            svcs = entry["services"]::Dict{String,Int}
            sn = String(row[:service])
            svcs[sn] = get(svcs, sn, 0) + 1
        end
    end
    out = Dict{String,Any}[]
    for bk in sort(collect(keys(counts)))
        c = counts[bk]
        push!(out, Dict{String,Any}(
            "ts" => Float64(bk),
            "total" => c["total"],
            "ban" => c["ban"],
            "dry_ban" => c["dry_ban"],
            "circuit_break" => c["circuit_break"],
            "services" => c["services"],
        ))
    end
    return out
end

function fetch_observability_summary(
    store::SQLiteStore;
    window_sec::Float64=86400.0,
    tenant_id::Union{AbstractString,Nothing}=nothing,
    now_ts::Float64=time(),
)::Dict{String,Any}
    cutoff = now_ts - max(60.0, window_sec)
    t_filter = tenant_id !== nothing && !isempty(strip(tenant_id)) && strip(tenant_id) != "*"
    t_clause = t_filter ? "AND tenant_id = ?" : ""
    base_params = t_filter ? (cutoff, strip(String(tenant_id))) : (cutoff,)
    by_member = Dict{String,Int}()
    by_country = Dict{String,Int}()
    by_service = Dict{String,Int}()
    lock(store.lock) do
        for row in DBInterface.execute(store.db, "SELECT member, COUNT(*) AS cnt FROM decisions WHERE timestamp >= ? $(t_clause) GROUP BY member", base_params)
            m = ismissing(row[:member]) ? "hybrid" : String(row[:member])
            by_member[m] = Int(row[:cnt])
        end
        for row in DBInterface.execute(store.db, "SELECT country, COUNT(*) AS cnt FROM decisions WHERE timestamp >= ? $(t_clause) AND country != '' GROUP BY country ORDER BY cnt DESC LIMIT 10", base_params)
            by_country[String(row[:country])] = Int(row[:cnt])
        end
        for row in DBInterface.execute(store.db, "SELECT service, COUNT(*) AS cnt FROM decisions WHERE timestamp >= ? $(t_clause) GROUP BY service", base_params)
            by_service[String(row[:service])] = Int(row[:cnt])
        end
    end
    return Dict{String,Any}(
        "window_sec" => window_sec,
        "by_member" => by_member,
        "by_country" => by_country,
        "by_service" => by_service,
    )
end

function fetch_score_histogram(
    store::SQLiteStore;
    tenant_id::Union{AbstractString,Nothing}=nothing,
    window_sec::Float64=86400.0,
    now_ts::Float64=time(),
)::Vector{Dict{String,Any}}
    cutoff = now_ts - max(60.0, window_sec)
    t_filter = tenant_id !== nothing && !isempty(strip(tenant_id)) && strip(tenant_id) != "*"
    t_clause = t_filter ? "AND tenant_id = ?" : ""
    params = t_filter ? (cutoff, strip(String(tenant_id))) : (cutoff,)
    edges = (0.0, 0.5, 0.7, 0.8, 0.9, 0.95, 1.01)
    labels = ("0.0-0.5", "0.5-0.7", "0.7-0.8", "0.8-0.9", "0.9-0.95", "0.95-1.0")
    counts = zeros(Int, length(labels))
    lock(store.lock) do
        for row in DBInterface.execute(store.db, "SELECT score_final FROM decisions WHERE timestamp >= ? $(t_clause)", params)
            s = clamp(Float64(row[:score_final]), 0.0, 1.0)
            for i in 1:length(labels)
                if s >= edges[i] && s < edges[i + 1]
                    counts[i] += 1
                    break
                end
            end
        end
    end
    return [Dict{String,Any}("bucket" => labels[i], "count" => counts[i]) for i in 1:length(labels)]
end

# ---------------------------------------------------------------------------
# Multi-Tenancy CRUD (tenants & tenant_whitelists)
# ---------------------------------------------------------------------------

function upsert_tenant!(
    store::SQLiteStore,
    id::AbstractString,
    display_name::AbstractString;
    enabled::Bool=true,
    config_json::AbstractString="{}",
    now_ts::Float64=time(),
)
    lock(store.lock) do
        DBInterface.execute(
            store.db,
            """
            INSERT INTO tenants (id, display_name, enabled, created_at, config_json)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                display_name = excluded.display_name,
                enabled = excluded.enabled,
                config_json = excluded.config_json
            """,
            (String(id), String(display_name), enabled ? 1 : 0, now_ts, String(config_json)),
        )
    end
end

function fetch_tenants(store::SQLiteStore; tenant_id::Union{AbstractString,Nothing}=nothing)::Vector{Dict{String,Any}}
    out = Dict{String,Any}[]
    lock(store.lock) do
        res = if tenant_id === nothing || strip(tenant_id) == "*" || isempty(strip(tenant_id))
            DBInterface.execute(store.db, "SELECT id, display_name, enabled, created_at, config_json FROM tenants ORDER BY created_at ASC")
        else
            DBInterface.execute(store.db, "SELECT id, display_name, enabled, created_at, config_json FROM tenants WHERE id = ?", (strip(String(tenant_id)),))
        end
        for row in res
            cfg_obj = try
                JSON3.read(String(row[:config_json]), Dict{String,Any})
            catch
                Dict{String,Any}()
            end
            push!(out, Dict{String,Any}(
                "id" => String(row[:id]),
                "display_name" => String(row[:display_name]),
                "enabled" => Int(row[:enabled]) != 0,
                "created_at" => Float64(row[:created_at]),
                "config" => cfg_obj,
            ))
        end
    end
    return out
end

function delete_tenant!(store::SQLiteStore, id::AbstractString)::Bool
    tid = strip(String(id))
    tid == DEFAULT_TENANT && return false
    lock(store.lock) do
        DBInterface.execute(store.db, "DELETE FROM tenant_whitelists WHERE tenant_id = ?", (tid,))
        DBInterface.execute(store.db, "DELETE FROM tenants WHERE id = ?", (tid,))
        res = DBInterface.execute(store.db, "SELECT changes() AS n")
        for row in res
            return Int(row[:n]) > 0
        end
        return false
    end
end

function add_whitelist_entry!(
    store::SQLiteStore,
    tenant_id::AbstractString,
    cidr::AbstractString;
    comment::AbstractString="",
    now_ts::Float64=time(),
)::Int64
    lock(store.lock) do
        DBInterface.execute(
            store.db,
            """
            INSERT OR IGNORE INTO tenant_whitelists (tenant_id, cidr, comment, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (String(tenant_id), String(cidr), String(comment), now_ts),
        )
        res = DBInterface.execute(
            store.db,
            "SELECT id FROM tenant_whitelists WHERE tenant_id = ? AND cidr = ?",
            (String(tenant_id), String(cidr)),
        )
        for row in res
            return Int64(row[:id])
        end
        return Int64(0)
    end
end

function fetch_whitelist_entries(store::SQLiteStore; tenant_id::Union{AbstractString,Nothing}=nothing)::Vector{Dict{String,Any}}
    out = Dict{String,Any}[]
    lock(store.lock) do
        res = if tenant_id === nothing || isempty(strip(tenant_id)) || strip(tenant_id) == "*"
            DBInterface.execute(store.db, "SELECT id, tenant_id, cidr, comment, created_at FROM tenant_whitelists ORDER BY id ASC")
        else
            DBInterface.execute(store.db, "SELECT id, tenant_id, cidr, comment, created_at FROM tenant_whitelists WHERE tenant_id = ? ORDER BY id ASC", (strip(String(tenant_id)),))
        end
        for row in res
            push!(out, Dict{String,Any}(
                "id" => Int64(row[:id]),
                "tenant_id" => String(row[:tenant_id]),
                "cidr" => String(row[:cidr]),
                "comment" => String(row[:comment]),
                "created_at" => Float64(row[:created_at]),
            ))
        end
    end
    return out
end

function delete_whitelist_entry!(store::SQLiteStore, entry_id::Int64; tenant_id::Union{AbstractString,Nothing}=nothing)::Union{Tuple{String,String},Nothing}
    lock(store.lock) do
        res = if tenant_id === nothing || isempty(strip(tenant_id)) || strip(tenant_id) == "*"
            DBInterface.execute(store.db, "SELECT tenant_id, cidr FROM tenant_whitelists WHERE id = ?", (entry_id,))
        else
            DBInterface.execute(store.db, "SELECT tenant_id, cidr FROM tenant_whitelists WHERE id = ? AND tenant_id = ?", (entry_id, strip(String(tenant_id))))
        end
        found = nothing
        for row in res
            found = (String(row[:tenant_id]), String(row[:cidr]))
            break
        end
        found === nothing && return nothing
        DBInterface.execute(store.db, "DELETE FROM tenant_whitelists WHERE id = ?", (entry_id,))
        return found
    end
end

end # module Storage
