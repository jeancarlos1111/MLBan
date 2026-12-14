module Storage

using SQLite
using DBInterface
using JSON3
using ..Types: FeatureVector, Decision, ModelMetrics, NUM_FEATURES, feature_names_for

export SQLiteStore, open_store, close_store!, record_decision!, record_feedback!,
       record_feedback_for_ip!, fetch_feedback_rows, fetch_attack_canary, fetch_recent_decisions,
       fetch_ip_history, record_model_run!, feedback_counts, last_ban_timestamp, services_with_decisions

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
    )
        try
            DBInterface.execute(db, alter_sql)
        catch
        end
    end
    DBInterface.execute(db, "CREATE INDEX IF NOT EXISTS idx_decisions_svc_ip_ts ON decisions(service, ip, timestamp DESC);")

    DBInterface.execute(db, """
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service TEXT NOT NULL,
            ip TEXT NOT NULL,
            decision_id INTEGER,
            label INTEGER NOT NULL,
            source TEXT NOT NULL,
            created_at REAL NOT NULL,
            features_json TEXT NOT NULL
        );
    """)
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
            model_path TEXT NOT NULL
        );
    """)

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

function record_decision!(store::SQLiteStore, dec::Decision)::Int64
    fjson = _fv_to_json(dec.features)
    sup_val = isnan(dec.score_sup) ? missing : Float64(dec.score_sup)
    lock(store.lock) do
        DBInterface.execute(
            store.db,
            """
            INSERT INTO decisions (service, ip, timestamp, score_if, score_sup, score_final, threshold_used, action, reason, features_json, member, country, asn, intel_feeds)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
)
    fjson = _fv_to_json(fv)
    lock(store.lock) do
        DBInterface.execute(
            store.db,
            """
            INSERT INTO feedback (service, ip, decision_id, label, source, created_at, features_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (String(service), String(ip), decision_id, label, String(source), now_ts, fjson),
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
    max_decisions::Int=3,
    now_ts::Float64=time(),
)::Int
    inserted = 0
    svc_str = String(service)
    lock(store.lock) do
        res = DBInterface.execute(
            store.db,
            """
            SELECT id, features_json FROM decisions
            WHERE service = ? AND ip = ?
            ORDER BY timestamp DESC
            LIMIT ?
            """,
            (svc_str, String(ip), max_decisions),
        )
        rows = [(Int64(r[:id]), String(r[:features_json])) for r in res]
        if !isempty(rows)
            for (did, fjson) in rows
                DBInterface.execute(
                    store.db,
                    """
                    INSERT INTO feedback (service, ip, decision_id, label, source, created_at, features_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (svc_str, String(ip), did, label, String(source), now_ts, fjson),
                )
                inserted += 1
            end
        elseif fallback_fv !== nothing
            fjson = _fv_to_json(fallback_fv)
            DBInterface.execute(
                store.db,
                """
                INSERT INTO feedback (service, ip, decision_id, label, source, created_at, features_json)
                VALUES (?, ?, NULL, ?, ?, ?, ?)
                """,
                (svc_str, String(ip), label, String(source), now_ts, fjson),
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
)::Vector{Tuple{FeatureVector,Int,Bool,Float64}}
    cutoff = now_ts - max_age_days * 86400.0
    out = Tuple{FeatureVector,Int,Bool,Float64}[]
    ip_lbl_counts = max_per_ip > 0 ? Dict{Tuple{String,Int},Int}() : nothing
    lock(store.lock) do
        res = DBInterface.execute(
            store.db,
            """
            SELECT ip, label, source, created_at, features_json
            FROM feedback
            WHERE service = ? AND created_at >= ?
            ORDER BY created_at DESC
            """,
            (String(service), cutoff),
        )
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

function fetch_recent_decisions(
    store::SQLiteStore;
    service::Union{Symbol,Nothing}=nothing,
    limit::Int=20,
)::Vector{Dict{String,Any}}
    out = Dict{String,Any}[]
    lock(store.lock) do
        res = if service === nothing
            DBInterface.execute(
                store.db,
                """
                SELECT id, service, ip, timestamp, score_if, score_sup, score_final, threshold_used, action, reason, member, country, asn, intel_feeds
                FROM decisions
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (limit,),
            )
        else
            DBInterface.execute(
                store.db,
                """
                SELECT id, service, ip, timestamp, score_if, score_sup, score_final, threshold_used, action, reason, member, country, asn, intel_feeds
                FROM decisions
                WHERE service = ?
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (String(service), limit),
            )
        end
        for row in res
            feeds_s = ismissing(row[:intel_feeds]) ? "" : String(row[:intel_feeds])
            push!(out, Dict{String,Any}(
                "id" => Int64(row[:id]),
                "service" => String(row[:service]),
                "ip" => String(row[:ip]),
                "timestamp" => Float64(row[:timestamp]),
                "score_if" => Float64(row[:score_if]),
                "score_sup" => ismissing(row[:score_sup]) ? nothing : Float64(row[:score_sup]),
                "score_final" => Float64(row[:score_final]),
                "threshold_used" => Float64(row[:threshold_used]),
                "action" => String(row[:action]),
                "reason" => String(row[:reason]),
                "member" => ismissing(row[:member]) ? "hybrid" : String(row[:member]),
                "country" => ismissing(row[:country]) ? "" : String(row[:country]),
                "asn" => ismissing(row[:asn]) ? 0 : Int(row[:asn]),
                "intel_feeds" => isempty(feeds_s) ? String[] : String.(split(feeds_s, ",")),
            ))
        end
    end
    return out
end

"""
Fetch historical decisions and feedback entries for a specific `ip` (optionally scoped to `service`)
for `mlban explain <IP>`.
"""
function fetch_ip_history(
    store::SQLiteStore,
    ip::AbstractString;
    service::Union{Symbol,Nothing}=nothing,
    limit::Int=10,
)::Dict{String,Any}
    decisions = Dict{String,Any}[]
    fb_entries = Dict{String,Any}[]
    tp_cnt = 0
    fp_cnt = 0
    ip_s = String(ip)
    lock(store.lock) do
        res_d = if service === nothing
            DBInterface.execute(
                store.db,
                """
                SELECT id, service, timestamp, score_if, score_sup, score_final, threshold_used, action, reason, features_json, member, country, asn, intel_feeds
                FROM decisions
                WHERE ip = ?
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (ip_s, limit),
            )
        else
            DBInterface.execute(
                store.db,
                """
                SELECT id, service, timestamp, score_if, score_sup, score_final, threshold_used, action, reason, features_json, member, country, asn, intel_feeds
                FROM decisions
                WHERE service = ? AND ip = ?
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (String(service), ip_s, limit),
            )
        end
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

        res_f = if service === nothing
            DBInterface.execute(
                store.db,
                """
                SELECT id, service, label, source, created_at
                FROM feedback
                WHERE ip = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (ip_s, limit),
            )
        else
            DBInterface.execute(
                store.db,
                """
                SELECT id, service, label, source, created_at
                FROM feedback
                WHERE service = ? AND ip = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (String(service), ip_s, limit),
            )
        end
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

function record_model_run!(store::SQLiteStore, m::ModelMetrics, model_path::AbstractString)
    lock(store.lock) do
        DBInterface.execute(
            store.db,
            """
            INSERT INTO model_runs (service, timestamp, mode, n_unsupervised, n_feedback_tp, n_feedback_fp, alpha, fp_suppression_rate, model_path)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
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
            ),
        )
    end
end

function feedback_counts(
    store::SQLiteStore;
    service::Union{Symbol,Nothing}=nothing,
)::NamedTuple{(:tp,:fp),Tuple{Int,Int}}
    lock(store.lock) do
        tp = 0
        fp = 0
        res = if service === nothing
            DBInterface.execute(store.db, "SELECT label, COUNT(*) AS cnt FROM feedback GROUP BY label")
        else
            DBInterface.execute(store.db, "SELECT label, COUNT(*) AS cnt FROM feedback WHERE service = ? GROUP BY label", (String(service),))
        end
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

function last_ban_timestamp(store::SQLiteStore, service::Symbol, ip::AbstractString)::Union{Float64,Nothing}
    lock(store.lock) do
        res = DBInterface.execute(
            store.db,
            """
            SELECT timestamp FROM decisions
            WHERE service = ? AND ip = ? AND action IN ('ban', 'dry_ban')
            ORDER BY timestamp DESC
            LIMIT 1
            """,
            (String(service), String(ip)),
        )
        for row in res
            return Float64(row[:timestamp])
        end
        return nothing
    end
end

function services_with_decisions(store::SQLiteStore, ip::AbstractString)::Vector{Symbol}
    out = Symbol[]
    lock(store.lock) do
        res = DBInterface.execute(
            store.db,
            "SELECT DISTINCT service FROM decisions WHERE ip = ?",
            (String(ip),),
        )
        for row in res
            push!(out, Symbol(String(row[:service])))
        end
    end
    return out
end

end # module Storage
