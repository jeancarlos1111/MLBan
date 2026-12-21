module HybridEngine

using Logging
using Random
using Serialization
using SHA
using ..Types: FeatureVector, RobustSignals, SubnetSignals, ZERO_ROBUST, ZERO_SUBNET,
               IPIntelContext, EMPTY_INTEL, Decision, ModelMetrics, NUM_FEATURES, feature_names_for
using ..Config: MLConfig, EnsembleConfig, default_ensemble_config
using ..TrainingBuffer: BoundedTrainingBuffer, offer!, buffer_snapshot, buffer_stats, clear_buffer!
import ..TrainingBuffer: purge_ip!
using ..IsolationForest: IsolationForestModel, fit_isolation_forest, anomaly_score, top_anomalous_features, scale_floors_for
using ..SupervisedModel: SupervisedDetector, fit_supervised, predict_attack_prob
using ..SequenceModel: SequenceDetector, SequenceScratch, fit_sequence_model, predict_sequence_prob!, synthetic_attack_sequences
using ..RobustDetector: score_robust, robust_reason
using ..SubnetDetector: score_subnet, subnet_reason

export HybridDetector, evaluate_ip!, inspect_ip, fit_cold_start!, retrain_hybrid!, save_engine, load_engine!,
       engine_mode, purge_ip!, normal_buffer_stats, offer_normal_sequence!

const MODEL_MAGIC = Vector{UInt8}(codeunits("MLBN2"))
const HMAC_LEN = 32
const ATTACK_FEATURE_SLOTS = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15)

mutable struct HybridDetector
    service::Symbol
    cfg::MLConfig
    ens_cfg::EnsembleConfig
    if_model::Union{IsolationForestModel,Nothing}
    sup_model::Union{SupervisedDetector,Nothing}
    seq_model::Union{SequenceDetector,Nothing}
    seq_scratch::SequenceScratch
    normal_seqs::Vector{Matrix{Float32}}
    normal_seq_ips::Vector{String}
    alpha::Float32
    warmup_buffer::BoundedTrainingBuffer
    warmup_rejected::Int
    normal_buf::BoundedTrainingBuffer
    anchor_set::Vector{FeatureVector}
    poison_rejected_retrains::Int
    last_guard_reason::String
    jitter_salt::UInt64
    bans_by_member::Dict{Symbol,Int}
    pred_buf::Matrix{Float32}
    lock::ReentrantLock
    last_metrics::Union{ModelMetrics,Nothing}
end

function HybridDetector(
    cfg::MLConfig;
    service::Symbol=:http,
    ensemble::EnsembleConfig=default_ensemble_config(service),
)
    # Warmup enforces per-IP quota strictly so 1 attacker cannot dominate startup,
    # while allowing single-subnet/NAT deployments to finish warmup cleanly.
    warmup_sub_cap = max(cfg.poison_per_subnet_cap, cfg.warmup_samples)
    warmup_buf = BoundedTrainingBuffer(cfg.warmup_samples, cfg.poison_per_ip_cap, warmup_sub_cap)
    normal_buf = BoundedTrainingBuffer(cfg.normal_buffer_size, cfg.poison_per_ip_cap, cfg.poison_per_subnet_cap)
    return HybridDetector(
        service,
        cfg,
        ensemble,
        nothing,
        nothing,
        nothing,
        SequenceScratch(ensemble.seq_hidden_dim, ensemble.seq_len),
        Matrix{Float32}[],
        String[],
        0.0f0,
        warmup_buf,
        0,
        normal_buf,
        FeatureVector[],
        0,
        "none",
        rand(RandomDevice(), UInt64),
        Dict{Symbol,Int}(:hybrid => 0, :sequence => 0, :robust => 0, :subnet => 0, :vote => 0, :cluster => 0),
        Matrix{Float32}(undef, 1, NUM_FEATURES),
        ReentrantLock(),
        nothing,
    )
end

"""
Filter blatantly malicious vectors during cold-start warmup per service protocol
so an ongoing flood, password spray, or Slowloris attack at daemon startup
cannot poison the initial Isolation Forest.
"""
@inline function _is_obvious_warmup_outlier(fv::FeatureVector, service::Symbol)::Bool
    if service === :ssh
        # Slots: 5=auth_fail_ratio, 6=invalid_user_ratio, 10=preauth_disconnect, 12=zero_success_flag, 15=banner_timeout
        (fv[6] >= 0.80f0) && return true
        (fv[5] >= 0.85f0 && fv[12] >= 0.5f0) && return true
        (fv[10] >= 0.85f0 && fv[12] >= 0.5f0) && return true
        (fv[15] >= 0.50f0) && return true
        return false
    elseif service === :smtp
        # Slots: 5=sasl_fail_ratio, 6=rcpt_reject_5xx, 10=lost_conn_preauth, 11=proto_abuse, 12=zero_success_flag, 15=timeout
        (fv[5] >= 0.85f0 && fv[12] >= 0.5f0) && return true
        (fv[6] >= 0.85f0 && fv[12] >= 0.5f0) && return true
        (fv[10] >= 0.85f0 && fv[12] >= 0.5f0) && return true
        (fv[11] >= 0.50f0 || fv[15] >= 0.50f0) && return true
        return false
    elseif service === :ftp
        # Slots: 5=auth_fail_ratio, 6=invalid_user_ratio, 10=preauth_disconnect, 11=proto_abuse, 12=zero_success_flag, 15=timeout
        (fv[6] >= 0.80f0) && return true
        (fv[5] >= 0.85f0 && fv[12] >= 0.5f0) && return true
        (fv[10] >= 0.85f0 && fv[12] >= 0.5f0) && return true
        (fv[11] >= 0.50f0 || fv[15] >= 0.50f0) && return true
        return false
    elseif service === :vpn
        # Slots: 5=handshake_fail, 6=auth_fail, 9=mac_tls_fail, 10=preauth_drop, 11=proto_anomaly, 12=zero_tunnel_flag, 15=timeout
        (fv[9] >= 0.70f0) && return true
        (fv[5] >= 0.85f0 && fv[12] >= 0.5f0) && return true
        (fv[6] >= 0.85f0 && fv[12] >= 0.5f0) && return true
        (fv[11] >= 0.50f0 || fv[15] >= 0.50f0) && return true
        return false
    else
        # HTTP
        (fv[5] >= 0.90f0 || fv[6] >= 0.80f0) && return true
        (fv[15] >= 0.50f0) && return true
        (fv[12] >= 0.90f0 && fv[1] >= 3.0f0) && return true
        return false
    end
end

"""
Protocol-specific synthetic attack canary vectors that any healthy detector
must continue to flag, preventing silent blindness after retraining.
"""
function _synthetic_attack_canaries(service::Symbol)::Vector{FeatureVector}
    if service === :ssh
        return FeatureVector[
            # Invalid-user password spray
            (1.5f0, 0.8f0, 2.5f0, 0.7f0, 0.95f0, 0.90f0, 0.95f0, 3.0f0, 0.4f0, 0.2f0, 0.6f0, 1.0f0, 80.0f0, 0.08f0, 0.0f0, 3.5f0),
            # Preauth disconnect flood
            (2.0f0, 1.0f0, 3.0f0, 0.8f0, 0.2f0, 0.0f0, 0.5f0, 1.5f0, 0.1f0, 0.95f0, 0.0f0, 1.0f0, 50.0f0, 0.05f0, 0.0f0, 4.0f0),
            # Banner timeout / SlowSSH
            (0.8f0, 0.4f0, 1.5f0, 0.5f0, 0.3f0, 0.0f0, 0.2f0, 0.5f0, 0.0f0, 0.5f0, 0.0f0, 1.0f0, 1000.0f0, 0.1f0, 0.90f0, 2.0f0),
        ]
    elseif service === :smtp
        return FeatureVector[
            # SASL brute-force
            (1.5f0, 0.8f0, 2.5f0, 0.7f0, 0.95f0, 0.0f0, 0.90f0, 2.8f0, 0.0f0, 0.2f0, 0.0f0, 1.0f0, 80.0f0, 0.08f0, 0.0f0, 0.0f0),
            # RCPT 5xx directory harvesting
            (1.5f0, 0.8f0, 2.5f0, 0.7f0, 0.0f0, 0.95f0, 0.95f0, 3.0f0, 0.0f0, 0.1f0, 0.0f0, 1.0f0, 100.0f0, 0.10f0, 0.0f0, 0.0f0),
            # Protocol abuse + preauth disconnect
            (1.2f0, 0.6f0, 2.0f0, 0.6f0, 0.2f0, 0.2f0, 0.5f0, 1.2f0, 0.1f0, 0.85f0, 0.80f0, 1.0f0, 120.0f0, 0.10f0, 0.5f0, 1.0f0),
        ]
    elseif service === :ftp
        return FeatureVector[
            # FTP credential stuffing / password spraying
            (1.5f0, 0.8f0, 2.5f0, 0.7f0, 0.95f0, 0.80f0, 0.90f0, 2.8f0, 0.5f0, 0.1f0, 0.1f0, 1.0f0, 80.0f0, 0.08f0, 0.0f0, 1.0f0),
            # FTP protocol abuse / bounce / traversal burst
            (1.2f0, 0.6f0, 2.0f0, 0.6f0, 0.3f0, 0.2f0, 0.4f0, 1.0f0, 0.2f0, 0.2f0, 0.90f0, 1.0f0, 100.0f0, 0.10f0, 0.0f0, 1.0f0),
            # FTP preauth / timeout flood
            (1.0f0, 0.5f0, 1.8f0, 0.5f0, 0.2f0, 0.0f0, 0.2f0, 0.5f0, 0.0f0, 0.85f0, 0.0f0, 1.0f0, 900.0f0, 0.08f0, 0.85f0, 1.0f0),
        ]
    elseif service === :vpn
        return FeatureVector[
            # WireGuard / OpenVPN invalid MAC1 / tls-crypt key probe flood
            (1.5f0, 0.8f0, 2.5f0, 0.7f0, 0.95f0, 0.0f0, 0.0f0, 0.0f0, 0.95f0, 0.1f0, 0.0f0, 1.0f0, 80.0f0, 0.08f0, 0.0f0, 3.0f0),
            # OpenVPN AUTH_FAILED credential spraying across users
            (1.2f0, 0.6f0, 2.0f0, 0.6f0, 0.2f0, 0.95f0, 0.90f0, 2.8f0, 0.0f0, 0.1f0, 0.0f0, 1.0f0, 120.0f0, 0.10f0, 0.0f0, 2.5f0),
            # VPN handshake timeout / replay anomaly flood
            (1.0f0, 0.5f0, 1.8f0, 0.5f0, 0.85f0, 0.0f0, 0.2f0, 0.5f0, 0.1f0, 0.4f0, 0.80f0, 1.0f0, 800.0f0, 0.08f0, 0.85f0, 2.0f0),
        ]
    else
        return FeatureVector[
            # HTTP 404 cache-busting flood with empty UA
            (12.0f0, 8.0f0, 4.0f0, 0.8f0, 0.95f0, 0.0f0, 0.95f0, 4.5f0, 80.0f0, 0.4f0, 0.0f0, 1.0f0, 15.0f0, 0.05f0, 0.0f0, 4.0f0),
            # HTTP Slowloris (408/499 slow timeouts, 0 bytes, empty UA)
            (1.5f0, 1.0f0, 1.5f0, 0.5f0, 0.85f0, 0.0f0, 0.2f0, 0.5f0, 0.0f0, 0.90f0, 0.0f0, 1.0f0, 900.0f0, 0.05f0, 0.95f0, 0.0f0),
            # HTTP 5xx exploit scanner
            (8.0f0, 5.0f0, 3.0f0, 0.7f0, 0.15f0, 0.85f0, 0.90f0, 4.0f0, 120.0f0, 0.7f0, 0.5f0, 0.5f0, 30.0f0, 0.08f0, 0.0f0, 5.0f0),
        ]
    end
end

function _cap_anchor(samples::AbstractVector{FeatureVector}, max_n::Int)::Vector{FeatureVector}
    n = length(samples)
    n <= max_n && return collect(FeatureVector, samples)
    step = n / max_n
    out = Vector{FeatureVector}(undef, max_n)
    for i in 1:max_n
        idx = clamp(round(Int, (i - 0.5) * step), 1, n)
        out[i] = samples[idx]
    end
    return out
end

function engine_mode(det::HybridDetector)::Symbol
    lock(det.lock) do
        det.if_model === nothing && return :warming_up
        det.sup_model === nothing && return :cold_start
        return :hybrid
    end
end

function purge_ip!(det::HybridDetector, ip::AbstractString)::Int
    lock(det.lock) do
        r1 = purge_ip!(det.normal_buf, ip)
        r2 = purge_ip!(det.warmup_buffer, ip)
        ip_s = String(ip)
        r3 = 0
        if !isempty(det.normal_seq_ips)
            keep = findall(x -> x != ip_s, det.normal_seq_ips)
            r3 = length(det.normal_seq_ips) - length(keep)
            if r3 > 0
                det.normal_seqs = det.normal_seqs[keep]
                det.normal_seq_ips = det.normal_seq_ips[keep]
            end
        end
        return r1 + r2 + r3
    end
end

function offer_normal_sequence!(det::HybridDetector, ip::AbstractString, seq::AbstractMatrix{Float32}, valid_len::Int)
    valid_len >= 4 || return false
    max_cap = 256
    lock(det.lock) do
        ip_s = String(ip)
        # Cap per-IP sequence samples to 4 to prevent buffer domination
        ip_cnt = count(==(ip_s), det.normal_seq_ips)
        ip_cnt >= 4 && return false
        mat = copy(view(seq, :, 1:valid_len))
        if length(det.normal_seqs) < max_cap
            push!(det.normal_seqs, mat)
            push!(det.normal_seq_ips, ip_s)
        else
            idx = rand(1:max_cap)
            det.normal_seqs[idx] = mat
            det.normal_seq_ips[idx] = ip_s
        end
        return true
    end
end

function normal_buffer_stats(det::HybridDetector)
    lock(det.lock) do
        return buffer_stats(det.normal_buf)
    end
end

function fit_cold_start!(det::HybridDetector, samples::AbstractVector{FeatureVector})::ModelMetrics
    sub_k = det.ens_cfg.enabled ? det.ens_cfg.subspace_k : NUM_FEATURES
    model = fit_isolation_forest(
        samples;
        service=det.service,
        n_trees=det.cfg.if_n_trees,
        sample_size=det.cfg.if_sample_size,
        contamination=det.cfg.if_contamination,
        subspace_k=sub_k,
    )
    metrics = ModelMetrics(det.service, time(), :cold_start, length(samples), 0, 0, 0.0f0, 0.0f0)
    anchor_cap = max(det.cfg.warmup_samples, 256)
    lock(det.lock) do
        det.if_model = model
        det.anchor_set = _cap_anchor(samples, anchor_cap)
        det.last_metrics = metrics
    end
    return metrics
end

"""
Validate a candidate IsolationForest against the current baseline:
1. Median drift on attack-relevant feature slots must not exceed `cfg.max_retrain_drift`.
2. Canary recall on known + synthetic attacks must not collapse below `cfg.canary_min_recall`.
"""
function _validate_if_candidate(
    old_if::IsolationForestModel,
    new_if::IsolationForestModel,
    canaries::AbstractVector{FeatureVector},
    cfg::MLConfig,
)::Tuple{Bool,String}
    floors = scale_floors_for(old_if.service)
    max_drift = 0.0f0
    worst_slot = 0
    for j in ATTACK_FEATURE_SLOTS
        scale = max(old_if.feature_stds[j], floors[j])
        d = abs(new_if.feature_medians[j] - old_if.feature_medians[j]) / scale
        if d > max_drift
            max_drift = d
            worst_slot = j
        end
    end
    if max_drift > cfg.max_retrain_drift
        return (false, "drift_exceeded(slot=$(worst_slot),drift=$(round(max_drift; digits=2))>$(cfg.max_retrain_drift))")
    end

    if !isempty(canaries)
        thr = cfg.ban_threshold
        old_hits = count(fv -> anomaly_score(old_if, fv) >= thr, canaries)
        new_hits = count(fv -> anomaly_score(new_if, fv) >= thr, canaries)
        recall_old = Float32(old_hits / length(canaries))
        recall_new = Float32(new_hits / length(canaries))
        if recall_new < cfg.canary_min_recall && recall_new < (recall_old - 0.05f0)
            return (false, "canary_if_recall_drop($(round(recall_new; digits=2))<$(cfg.canary_min_recall),was=$(round(recall_old; digits=2)))")
        end
    end

    return (true, "ok")
end

function retrain_hybrid!(
    det::HybridDetector,
    feedback_rows::AbstractVector{Tuple{FeatureVector,Int,Bool,Float64}};
    extra_normal::AbstractVector{FeatureVector}=FeatureVector[],
    canary::AbstractVector{FeatureVector}=FeatureVector[],
    feedback_seqs::AbstractVector{Tuple{Matrix{Float32},Int,Bool,Float64}}=Tuple{Matrix{Float32},Int,Bool,Float64}[],
    force::Bool=false,
)::ModelMetrics
    old_if, old_sup, old_seq, old_alpha, buf_snap, anchor_snap, norm_seqs_snap = lock(det.lock) do
        (det.if_model, det.sup_model, det.seq_model, det.alpha, buffer_snapshot(det.normal_buf), copy(det.anchor_set), copy(det.normal_seqs))
    end

    normal_pool = vcat(buf_snap, extra_normal)
    for (fv, lbl, _, _) in feedback_rows
        if lbl == 0
            push!(normal_pool, fv)
        end
    end

    # Mix in anchor set (unless admin explicitly forced a baseline reset)
    if !force && !isempty(anchor_snap) && det.cfg.anchor_fraction > 0.0f0 && !isempty(normal_pool)
        target_anchor = max(1, round(Int, length(normal_pool) * (det.cfg.anchor_fraction / max(1.0f0 - det.cfg.anchor_fraction, 0.1f0))))
        if target_anchor >= length(anchor_snap)
            append!(normal_pool, anchor_snap)
        else
            append!(normal_pool, _cap_anchor(anchor_snap, target_anchor))
        end
    end

    # Trim top anomalous tail scored by the current trusted model before refitting
    if !force && old_if !== nothing && det.cfg.retrain_trim_fraction > 0.0f0 && length(normal_pool) >= 32
        n_pool = length(normal_pool)
        n_drop = min(floor(Int, n_pool * det.cfg.retrain_trim_fraction), n_pool - 16)
        if n_drop > 0
            sc = Float32[anomaly_score(old_if, fv) for fv in normal_pool]
            ord = sortperm(sc)
            normal_pool = normal_pool[ord[1:(n_pool - n_drop)]]
        end
    end

    sub_k = det.ens_cfg.enabled ? det.ens_cfg.subspace_k : NUM_FEATURES
    new_if = if length(normal_pool) >= 16
        fit_isolation_forest(
            normal_pool;
            service=det.service,
            n_trees=det.cfg.if_n_trees,
            sample_size=det.cfg.if_sample_size,
            contamination=det.cfg.if_contamination,
            subspace_k=sub_k,
        )
    else
        old_if
    end

    # Assemble attack canary set: external DB canaries + TP feedback + synthetic protocol attacks
    canary_all = FeatureVector[]
    append!(canary_all, canary)
    for (fv, lbl, _, _) in feedback_rows
        lbl == 1 && push!(canary_all, fv)
    end
    append!(canary_all, _synthetic_attack_canaries(det.service))

    n_labels = length(feedback_rows)
    n_tp = count(r -> r[2] == 1, feedback_rows)
    n_fp = n_labels - n_tp

    # Poisoning guard on candidate Isolation Forest
    if !force && old_if !== nothing && new_if !== nothing && new_if !== old_if
        ok_if, reason_if = _validate_if_candidate(old_if, new_if, canary_all, det.cfg)
        if !ok_if
            @warn "Retrain rejected by anti-poisoning guard; keeping previous model" service=det.service reason=reason_if
            metrics = ModelMetrics(det.service, time(), :rejected_poison_guard, length(normal_pool), n_tp, n_fp, old_alpha, 0.0f0)
            lock(det.lock) do
                det.poison_rejected_retrains += 1
                det.last_guard_reason = reason_if
                det.last_metrics = metrics
            end
            return metrics
        end
    end

    new_sup = nothing
    new_alpha = 0.0f0
    fp_suppression = 0.0f0
    guard_reason = force ? "forced_ok" : "ok"

    if n_labels >= det.cfg.min_feedback_for_supervised && n_tp >= 2 && n_fp >= 2
        X = Matrix{Float32}(undef, n_labels, NUM_FEATURES)
        y = Vector{Float32}(undef, n_labels)
        w = Vector{Float32}(undef, n_labels)
        for (i, (fv, lbl, is_admin_fp, age_days)) in enumerate(feedback_rows)
            for j in 1:NUM_FEATURES
                X[i, j] = fv[j]
            end
            y[i] = Float32(lbl)
            decay = Float32(exp(-0.05 * max(age_days, 0.0)))
            base_w = (lbl == 0 && is_admin_fp) ? det.cfg.fp_sample_weight : 1.0f0
            w[i] = max(base_w * decay, 0.1f0)
        end
        cand_sup = fit_supervised(X, y, w; fp_weight=det.cfg.fp_sample_weight)
        cand_alpha = max(0.50f0, min(0.80f0, Float32(n_labels) / 500.0f0))

        # Validate combined (IF + Supervised) model against attack canaries
        sup_ok = true
        if !force && new_if !== nothing && !isempty(canary_all)
            buf = Matrix{Float32}(undef, 1, NUM_FEATURES)
            thr = det.cfg.ban_threshold
            if_hits = count(fv -> anomaly_score(new_if, fv) >= thr, canary_all)
            comb_hits = count(canary_all) do fv
                s_i = anomaly_score(new_if, fv)
                s_s = predict_attack_prob(cand_sup, fv, buf)
                ((1.0f0 - cand_alpha) * s_i + cand_alpha * s_s) >= thr
            end
            rec_if = Float32(if_hits / length(canary_all))
            rec_comb = Float32(comb_hits / length(canary_all))
            if rec_comb < det.cfg.canary_min_recall && rec_comb < (rec_if - 0.05f0)
                sup_ok = false
                guard_reason = "canary_sup_recall_drop($(round(rec_comb; digits=2))<$(det.cfg.canary_min_recall))"
                @warn "Supervised candidate rejected by canary guard; keeping safe IF/previous supervised model" service=det.service reason=guard_reason
            end
        end

        if sup_ok
            new_sup = cand_sup
            new_alpha = cand_alpha
            if new_if !== nothing && n_fp > 0
                buf = Matrix{Float32}(undef, 1, NUM_FEATURES)
                suppressed = 0
                for (fv, lbl, _, _) in feedback_rows
                    lbl == 0 || continue
                    s_if = anomaly_score(new_if, fv)
                    s_sup = predict_attack_prob(new_sup, fv, buf)
                    s_comb = (1.0f0 - new_alpha) * s_if + new_alpha * s_sup
                    if s_comb < det.cfg.ban_threshold
                        suppressed += 1
                    end
                end
                fp_suppression = Float32(suppressed / n_fp)
            end
        else
            new_sup = old_sup
            new_alpha = old_sup === nothing ? 0.0f0 : old_alpha
            lock(det.lock) do
                det.poison_rejected_retrains += 1
            end
        end
    end

    # Train or refresh GRU/LSTM SequenceDetector when enabled and enough normal sequences exist
    new_seq = old_seq
    if det.ens_cfg.enabled && det.ens_cfg.seq_enabled
        train_seqs = Matrix{Float32}[]
        train_lbls = Float32[]
        train_wts  = Float32[]

        for s in norm_seqs_snap
            push!(train_seqs, s)
            push!(train_lbls, 0.0f0)
            push!(train_wts, 1.0f0)
        end
        for (s, lbl, is_admin_fp, age_days) in feedback_seqs
            push!(train_seqs, s)
            push!(train_lbls, Float32(lbl))
            decay = Float32(exp(-0.05 * max(age_days, 0.0)))
            base_w = (lbl == 0 && is_admin_fp) ? det.cfg.fp_sample_weight : 1.5f0
            push!(train_wts, max(base_w * decay, 0.1f0))
        end

        n_neg_seq = count(v -> v < 0.5f0, train_lbls)
        n_pos_seq = length(train_lbls) - n_neg_seq
        if n_neg_seq >= det.ens_cfg.seq_min_samples
            # Always include protocol-specific synthetic temporal attack sequences so
            # alternating-dilution & bimodal-IAT bots are detected even before manual TP labels accumulate.
            synth = synthetic_attack_sequences(det.service, det.ens_cfg.seq_len; n_per_pattern=max(4, min(10, n_neg_seq ÷ 4)))
            for s in synth
                push!(train_seqs, s)
                push!(train_lbls, 1.0f0)
                push!(train_wts, 1.0f0)
            end
            try
                cand_seq = fit_sequence_model(
                    train_seqs,
                    train_lbls,
                    train_wts;
                    arch=det.ens_cfg.seq_arch,
                    hidden_dim=det.ens_cfg.seq_hidden_dim,
                    max_seq_len=det.ens_cfg.seq_len,
                    epochs=24,
                )
                new_seq = cand_seq
            catch e
                @warn "SequenceDetector retraining failed; keeping previous sequence model" service=det.service exception=e
            end
        elseif n_neg_seq >= 4 && n_pos_seq >= 4
            try
                new_seq = fit_sequence_model(
                    train_seqs,
                    train_lbls,
                    train_wts;
                    arch=det.ens_cfg.seq_arch,
                    hidden_dim=det.ens_cfg.seq_hidden_dim,
                    max_seq_len=det.ens_cfg.seq_len,
                    epochs=24,
                )
            catch e
                @warn "SequenceDetector retraining failed" service=det.service exception=e
            end
        end
    end

    mode = new_sup === nothing ? :cold_start : :hybrid
    metrics = ModelMetrics(det.service, time(), mode, length(normal_pool), n_tp, n_fp, new_alpha, fp_suppression)
    anchor_cap = max(det.cfg.warmup_samples, 256)

    lock(det.lock) do
        if new_if !== nothing
            det.if_model = new_if
            if force || isempty(det.anchor_set)
                det.anchor_set = _cap_anchor(normal_pool, anchor_cap)
            end
        end
        det.sup_model = new_sup
        det.seq_model = new_seq
        det.alpha = new_alpha
        det.last_guard_reason = guard_reason
        det.last_metrics = metrics
    end
    return metrics
end

function evaluate_ip!(
    det::HybridDetector,
    ip::AbstractString,
    fv::FeatureVector,
    now_ts::Float64;
    flash_crowd::Bool=false,
    robust::RobustSignals=ZERO_ROBUST,
    subnet::SubnetSignals=ZERO_SUBNET,
    intel::IPIntelContext=EMPTY_INTEL,
    seq_buf::Union{AbstractMatrix{Float32},Nothing}=nothing,
    seq_len::Int=0,
)::Decision
    feeds_str = isempty(intel.feeds) ? "" : join(intel.feeds, ",")
    lock(det.lock) do
        # Direct policy ban from Threat Intel or GeoIP (when configured)
        if intel.force_ban && intel.policy_member !== :none
            det.bans_by_member[intel.policy_member] = get(det.bans_by_member, intel.policy_member, 0) + 1
            purge_ip!(det.normal_buf, ip)
            reason = "member=$(intel.policy_member): $(intel.policy_reason)"
            return Decision(det.service, String(ip), now_ts, 1.0f0, NaN32, 1.0f0, det.cfg.ban_threshold, :ban, reason, fv, robust, intel.policy_member, intel.country, intel.asn, feeds_str, NaN32, "")
        end

        if det.if_model === nothing
            if _is_obvious_warmup_outlier(fv, det.service)
                det.warmup_rejected += 1
                return Decision(det.service, String(ip), now_ts, 0.0f0, NaN32, 0.0f0, det.cfg.ban_threshold, :allow, "warming_up_outlier_skipped", fv, robust, :warmup, intel.country, intel.asn, feeds_str, NaN32, "")
            end
            offer!(det.warmup_buffer, ip, fv)
            if seq_buf !== nothing && seq_len >= 4 && det.ens_cfg.seq_enabled && length(det.normal_seqs) < 256
                push!(det.normal_seqs, copy(view(seq_buf, :, 1:seq_len)))
                push!(det.normal_seq_ips, String(ip))
            end
            if length(det.warmup_buffer) >= det.cfg.warmup_samples
                snap = buffer_snapshot(det.warmup_buffer)
                sub_k = det.ens_cfg.enabled ? det.ens_cfg.subspace_k : NUM_FEATURES
                det.if_model = fit_isolation_forest(
                    snap;
                    service=det.service,
                    n_trees=det.cfg.if_n_trees,
                    sample_size=det.cfg.if_sample_size,
                    contamination=det.cfg.if_contamination,
                    subspace_k=sub_k,
                )
                det.anchor_set = _cap_anchor(snap, max(det.cfg.warmup_samples, 256))
                det.last_metrics = ModelMetrics(det.service, now_ts, :cold_start, length(snap), 0, 0, 0.0f0, 0.0f0)
                clear_buffer!(det.warmup_buffer)
            else
                return Decision(det.service, String(ip), now_ts, 0.0f0, NaN32, 0.0f0, det.cfg.ban_threshold, :allow, "warming_up", fv, robust, :warmup, intel.country, intel.asn, feeds_str, NaN32, "")
            end
        end

        if_m = det.if_model::IsolationForestModel
        s_if = anomaly_score(if_m, fv)
        ens = det.ens_cfg

        # Office-NAT / authenticated-session guard for SSH, SMTP, FTP & VPN (hardened against E5 NAT abuse):
        # Only dampen when verified logins/tunnels exist AND absolute failure volume stays within nat_guard_max_fails
        # and distinct failed accounts/peers <= 2.
        if (det.service === :ssh || det.service === :smtp || det.service === :ftp || det.service === :vpn) && fv[12] < 0.5f0
            bad_ratio_sum = fv[5] + fv[6] + fv[10] + fv[11] + fv[15]
            nat_abs_ok = !ens.enabled || (robust[2] <= 2.0f0 && robust[1] <= Float32(ens.nat_guard_max_fails))
            if bad_ratio_sum < 0.50f0 && nat_abs_ok
                s_if *= 0.55f0
            end
        end

        s_sup = NaN32
        s_hybrid = s_if
        if det.sup_model !== nothing
            s_sup = predict_attack_prob(det.sup_model::SupervisedDetector, fv, det.pred_buf)
            s_comb = (1.0f0 - det.alpha) * s_if + det.alpha * s_sup
            # Bounded supervised veto (E6): EvoTrees can suppress moderate-IF FPs but cannot erase an extreme IF score
            s_hybrid = ens.enabled ? max(s_comb, s_if - ens.max_sup_suppression) : s_comb
        end

        if intel.score_boost > 0.0f0
            s_hybrid = clamp(s_hybrid + intel.score_boost, 0.0f0, 1.0f0)
        end

        s_seq = NaN32
        if ens.enabled && ens.seq_enabled && det.seq_model !== nothing && seq_buf !== nothing && seq_len >= 4
            s_seq = predict_sequence_prob!(det.seq_model::SequenceDetector, seq_buf, seq_len, det.seq_scratch)
        end

        threshold = det.cfg.ban_threshold
        if flash_crowd
            is_healthy_visitor = (fv[4] < 0.15f0) && (fv[5] < 0.20f0) && (fv[6] < 0.10f0) && (fv[15] < 0.10f0)
            threshold = is_healthy_visitor ? 0.995f0 : min(0.99f0, det.cfg.ban_threshold + det.cfg.flash_crowd_threshold_boost)
        elseif ens.enabled && ens.threshold_jitter > 0.0f0
            # Anti-oracle deterministic per-IP threshold jitter (E9)
            h = hash(ip, det.jitter_salt)
            u = Float32((h & UInt64(0xffff)) / 65535.0) * 2.0f0 - 1.0f0
            threshold = clamp(threshold + u * ens.threshold_jitter, 0.50f0, 0.99f0)
        end

        s_robust = ens.enabled ? score_robust(robust, det.service, ens) : 0.0f0
        s_subnet = ens.enabled ? score_subnet(subnet, robust, det.service, ens) : 0.0f0
        s_seq_eff = isnan(s_seq) ? 0.0f0 : s_seq
        s_final = max(s_hybrid, s_seq_eff, s_robust, s_subnet)

        hit_hybrid = s_hybrid >= threshold
        hit_seq    = ens.enabled && ens.seq_enabled && !isnan(s_seq) && (s_seq >= ens.seq_threshold)
        hit_robust = ens.enabled && (s_robust >= ens.robust_threshold)
        hit_subnet = ens.enabled && (s_subnet >= ens.subnet_threshold)
        votes = ens.enabled ? (
            Int(s_hybrid >= ens.vote_threshold) +
            Int(!isnan(s_seq) && s_seq >= ens.vote_threshold) +
            Int(s_robust >= ens.vote_threshold) +
            Int(s_subnet >= ens.vote_threshold)
        ) : 0
        hit_vote = ens.enabled && (votes >= ens.vote_k)
        is_ban = hit_hybrid || hit_seq || hit_robust || hit_subnet || hit_vote

        # Strict anti-poisoning admission: only clearly normal non-flash-crowd traffic enters the bounded buffer
        if !is_ban && s_final < det.cfg.poison_admit_score && !flash_crowd && intel.score_boost == 0.0f0
            offer!(det.normal_buf, ip, fv)
            if seq_buf !== nothing && seq_len >= 4 && ens.seq_enabled
                ip_s = String(ip)
                ip_cnt = count(==(ip_s), det.normal_seq_ips)
                if ip_cnt < 4
                    mat = copy(view(seq_buf, :, 1:seq_len))
                    if length(det.normal_seqs) < 256
                        push!(det.normal_seqs, mat)
                        push!(det.normal_seq_ips, ip_s)
                    else
                        idx = rand(1:256)
                        det.normal_seqs[idx] = mat
                        det.normal_seq_ips[idx] = ip_s
                    end
                end
            end
        end

        if is_ban
            # Purge any prior "normal" samples from this IP so a boiling-frog attacker cannot leave residue
            purge_ip!(det.normal_buf, ip)
            ip_s = String(ip)
            if !isempty(det.normal_seq_ips)
                keep = findall(x -> x != ip_s, det.normal_seq_ips)
                if length(keep) < length(det.normal_seq_ips)
                    det.normal_seqs = det.normal_seqs[keep]
                    det.normal_seq_ips = det.normal_seq_ips[keep]
                end
            end
            member, detail = if hit_hybrid
                (:hybrid, top_anomalous_features(if_m, fv; k=2))
            elseif hit_seq
                (:sequence, "$(ens.seq_arch)_temporal_prob=$(round(s_seq; digits=3)) (T=$(seq_len))")
            elseif hit_robust
                (:robust, robust_reason(robust, det.service, ens))
            elseif hit_subnet
                (:subnet, subnet_reason(subnet))
            else
                (:vote, "vote($(votes)/4): $(top_anomalous_features(if_m, fv; k=1)), $(robust_reason(robust, det.service, ens))")
            end
            det.bans_by_member[member] = get(det.bans_by_member, member, 0) + 1
            reason = ens.enabled ? "member=$(member): $(detail)" : detail
            if intel.score_boost > 0.0f0 && !isempty(intel.policy_reason)
                reason *= " ($(intel.policy_reason))"
            end
            if flash_crowd
                reason *= " (flash_crowd_guard)"
            end
            return Decision(det.service, String(ip), now_ts, s_if, s_sup, s_final, threshold, :ban, reason, fv, robust, member, intel.country, intel.asn, feeds_str, s_seq, "")
        else
            return Decision(det.service, String(ip), now_ts, s_if, s_sup, s_final, threshold, :allow, "normal", fv, robust, :allow, intel.country, intel.asn, feeds_str, s_seq, "")
        end
    end
end

"""
Pure read-only forensic inspection of `ip` against the current `HybridDetector` state.
Never mutates `warmup_buffer`, `normal_buf`, or `bans_by_member`.
Used by `mlban explain <IP>`.
"""
function inspect_ip(
    det::HybridDetector,
    ip::AbstractString,
    fv::FeatureVector;
    flash_crowd::Bool=false,
    robust::RobustSignals=ZERO_ROBUST,
    subnet::SubnetSignals=ZERO_SUBNET,
    intel::IPIntelContext=EMPTY_INTEL,
    seq_buf::Union{AbstractMatrix{Float32},Nothing}=nothing,
    seq_len::Int=0,
)::Dict{String,Any}
    lock(det.lock) do
        names = feature_names_for(det.service)
        mode = det.if_model === nothing ? :warming_up : (det.sup_model === nothing ? :cold_start : :hybrid)
        ens = det.ens_cfg

        if det.if_model === nothing
            feats_list = [Dict{String,Any}(
                "name" => String(names[j]),
                "value" => round(Float64(fv[j]); digits=4),
                "median" => nothing,
                "envelope_min" => nothing,
                "envelope_max" => nothing,
                "z_score" => nothing,
                "status" => "warming_up",
            ) for j in 1:NUM_FEATURES]
            return Dict{String,Any}(
                "engine_mode" => String(mode),
                "warmup_progress" => "$(length(det.warmup_buffer))/$(det.cfg.warmup_samples)",
                "would_action" => intel.force_ban ? "ban" : "allow",
                "winning_member" => intel.force_ban ? String(intel.policy_member) : "warmup",
                "scores" => Dict{String,Any}(
                    "if" => nothing,
                    "supervised" => nothing,
                    "hybrid" => nothing,
                    "robust" => ens.enabled ? round(Float64(score_robust(robust, det.service, ens)); digits=4) : 0.0,
                    "subnet" => ens.enabled ? round(Float64(score_subnet(subnet, robust, det.service, ens)); digits=4) : 0.0,
                    "intel_boost" => round(Float64(intel.score_boost); digits=4),
                    "final" => intel.force_ban ? 1.0 : 0.0,
                    "threshold" => round(Float64(det.cfg.ban_threshold); digits=4),
                    "alpha" => Float64(det.alpha),
                ),
                "top_features" => String[],
                "features" => feats_list,
            )
        end

        if_m = det.if_model::IsolationForestModel
        s_if_raw = anomaly_score(if_m, fv)
        s_if = s_if_raw
        nat_dampened = false
        if (det.service === :ssh || det.service === :smtp || det.service === :ftp || det.service === :vpn) && fv[12] < 0.5f0
            bad_ratio_sum = fv[5] + fv[6] + fv[10] + fv[11] + fv[15]
            nat_abs_ok = !ens.enabled || (robust[2] <= 2.0f0 && robust[1] <= Float32(ens.nat_guard_max_fails))
            if bad_ratio_sum < 0.50f0 && nat_abs_ok
                s_if *= 0.55f0
                nat_dampened = true
            end
        end

        s_sup = NaN32
        s_hybrid = s_if
        if det.sup_model !== nothing
            s_sup = predict_attack_prob(det.sup_model::SupervisedDetector, fv, det.pred_buf)
            s_comb = (1.0f0 - det.alpha) * s_if + det.alpha * s_sup
            s_hybrid = ens.enabled ? max(s_comb, s_if - ens.max_sup_suppression) : s_comb
        end
        if intel.score_boost > 0.0f0
            s_hybrid = clamp(s_hybrid + intel.score_boost, 0.0f0, 1.0f0)
        end

        s_seq = NaN32
        if ens.enabled && ens.seq_enabled && det.seq_model !== nothing && seq_buf !== nothing && seq_len >= 4
            s_seq = predict_sequence_prob!(det.seq_model::SequenceDetector, seq_buf, seq_len, det.seq_scratch)
        end

        threshold = det.cfg.ban_threshold
        if flash_crowd
            is_healthy_visitor = (fv[4] < 0.15f0) && (fv[5] < 0.20f0) && (fv[6] < 0.10f0) && (fv[15] < 0.10f0)
            threshold = is_healthy_visitor ? 0.995f0 : min(0.99f0, det.cfg.ban_threshold + det.cfg.flash_crowd_threshold_boost)
        elseif ens.enabled && ens.threshold_jitter > 0.0f0
            h = hash(ip, det.jitter_salt)
            u = Float32((h & UInt64(0xffff)) / 65535.0) * 2.0f0 - 1.0f0
            threshold = clamp(threshold + u * ens.threshold_jitter, 0.50f0, 0.99f0)
        end

        s_robust = ens.enabled ? score_robust(robust, det.service, ens) : 0.0f0
        s_subnet = ens.enabled ? score_subnet(subnet, robust, det.service, ens) : 0.0f0
        s_seq_eff = isnan(s_seq) ? 0.0f0 : s_seq
        s_final = intel.force_ban ? 1.0f0 : max(s_hybrid, s_seq_eff, s_robust, s_subnet)

        hit_hybrid = s_hybrid >= threshold
        hit_seq    = ens.enabled && ens.seq_enabled && !isnan(s_seq) && (s_seq >= ens.seq_threshold)
        hit_robust = ens.enabled && (s_robust >= ens.robust_threshold)
        hit_subnet = ens.enabled && (s_subnet >= ens.subnet_threshold)
        votes = ens.enabled ? (
            Int(s_hybrid >= ens.vote_threshold) +
            Int(!isnan(s_seq) && s_seq >= ens.vote_threshold) +
            Int(s_robust >= ens.vote_threshold) +
            Int(s_subnet >= ens.vote_threshold)
        ) : 0
        hit_vote = ens.enabled && (votes >= ens.vote_k)
        is_ban = intel.force_ban || hit_hybrid || hit_seq || hit_robust || hit_subnet || hit_vote

        member = if intel.force_ban
            intel.policy_member
        elseif hit_hybrid
            :hybrid
        elseif hit_seq
            :sequence
        elseif hit_robust
            :robust
        elseif hit_subnet
            :subnet
        elseif hit_vote
            :vote
        else
            :allow
        end

        floors = scale_floors_for(det.service)
        is_http = det.service === :http
        feats_list = Vector{Dict{String,Any}}(undef, NUM_FEATURES)
        z_scores = Vector{Float64}(undef, NUM_FEATURES)
        for j in 1:NUM_FEATURES
            v = fv[j]
            mn = if_m.feature_mins[j]
            mx = if_m.feature_maxs[j]
            med = if_m.feature_medians[j]
            scale = max(if_m.feature_stds[j], floors[j])
            z = Float64((v - med) / scale)
            z_scores[j] = ((j == 13 || j == 14) && v >= med) ? 0.0 : abs(z)
            out_hi = (v > mx && j != 13 && j != 14 && j != 16)
            out_lo = (v < mn && (j == 14 || (is_http && j == 16)))
            status = (out_hi || out_lo) ? "out_of_envelope" : (z_scores[j] >= 1.5 ? "elevated" : "ok")
            feats_list[j] = Dict{String,Any}(
                "name" => String(names[j]),
                "value" => round(Float64(v); digits=4),
                "median" => round(Float64(med); digits=4),
                "envelope_min" => round(Float64(mn); digits=4),
                "envelope_max" => round(Float64(mx); digits=4),
                "z_score" => round(z; digits=2),
                "status" => status,
            )
        end
        perm = sortperm(z_scores; rev=true)
        top_feats = String["$(names[idx])=$(round(fv[idx]; digits=2)) (z=$(round(z_scores[idx]; digits=1)))" for idx in perm[1:min(4, NUM_FEATURES)] if z_scores[idx] > 0.5]

        return Dict{String,Any}(
            "engine_mode" => String(mode),
            "nat_guard_dampened" => nat_dampened,
            "flash_crowd" => flash_crowd,
            "would_action" => is_ban ? "ban" : "allow",
            "winning_member" => String(member),
            "scores" => Dict{String,Any}(
                "if" => round(Float64(s_if); digits=4),
                "if_raw" => round(Float64(s_if_raw); digits=4),
                "supervised" => isnan(s_sup) ? nothing : round(Float64(s_sup); digits=4),
                "sequence" => isnan(s_seq) ? nothing : round(Float64(s_seq); digits=4),
                "sequence_arch" => det.seq_model === nothing ? nothing : String(det.seq_model.arch),
                "hybrid" => round(Float64(s_hybrid); digits=4),
                "robust" => round(Float64(s_robust); digits=4),
                "subnet" => round(Float64(s_subnet); digits=4),
                "intel_boost" => round(Float64(intel.score_boost); digits=4),
                "final" => round(Float64(s_final); digits=4),
                "threshold" => round(Float64(threshold); digits=4),
                "seq_threshold" => round(Float64(ens.seq_threshold); digits=4),
                "robust_threshold" => round(Float64(ens.robust_threshold); digits=4),
                "subnet_threshold" => round(Float64(ens.subnet_threshold); digits=4),
                "votes" => votes,
                "vote_k" => ens.vote_k,
                "alpha" => round(Float64(det.alpha); digits=3),
            ),
            "top_features" => top_feats,
            "features" => feats_list,
        )
    end
end

# ---------------------------------------------------------------------------
# Authenticated Model Persistence (HMAC-SHA256 verified BEFORE deserialize)
# ---------------------------------------------------------------------------

function _hmac_key_path(model_path::AbstractString)::String
    return joinpath(dirname(abspath(model_path)), ".mlban_hmac.key")
end

function _load_or_create_hmac_key(model_path::AbstractString; create::Bool)::Union{Vector{UInt8},Nothing}
    env_key = get(ENV, "MLBAN_HMAC_KEY", "")
    if !isempty(env_key)
        return Vector{UInt8}(codeunits(env_key))
    end
    kpath = _hmac_key_path(model_path)
    if isfile(kpath)
        key = read(kpath)
        return length(key) >= 16 ? key : nothing
    end
    create || return nothing
    mkpath(dirname(kpath))
    key = rand(RandomDevice(), UInt8, 32)
    tmp = kpath * ".tmp"
    write(tmp, key)
    try
        chmod(tmp, 0o600)
    catch
    end
    mv(tmp, kpath; force=true)
    return key
end

@inline function _const_time_eq(a::AbstractVector{UInt8}, b::AbstractVector{UInt8})::Bool
    length(a) == length(b) || return false
    diff = UInt8(0)
    @inbounds for i in eachindex(a, b)
        diff |= xor(a[i], b[i])
    end
    return diff == UInt8(0)
end

function save_engine(det::HybridDetector, path::AbstractString)
    mkpath(dirname(abspath(path)))
    key = _load_or_create_hmac_key(path; create=true)::Vector{UInt8}
    state = lock(det.lock) do
        (
            service=det.service,
            if_model=det.if_model,
            sup_model=det.sup_model,
            seq_model=det.seq_model,
            alpha=det.alpha,
            last_metrics=det.last_metrics,
            anchor_set=copy(det.anchor_set),
        )
    end
    io = IOBuffer()
    serialize(io, state)
    payload = take!(io)
    mac = SHA.hmac_sha256(key, payload)

    tmp = path * ".tmp"
    open(tmp, "w") do fh
        write(fh, MODEL_MAGIC)
        write(fh, mac)
        write(fh, payload)
    end
    try
        chmod(tmp, 0o600)
    catch
    end
    mv(tmp, path; force=true)
end

function load_engine!(det::HybridDetector, path::AbstractString)::Bool
    isfile(path) || return false
    key = _load_or_create_hmac_key(path; create=false)
    if key === nothing
        @warn "Missing HMAC key for persisted model; discarding untrusted/legacy model (will re-warmup)" path=path
        return false
    end

    raw = try
        read(path)
    catch e
        @warn "Failed to read persisted model" path=path exception=e
        return false
    end

    header_len = length(MODEL_MAGIC) + HMAC_LEN
    if length(raw) <= header_len || @view(raw[1:length(MODEL_MAGIC)]) != MODEL_MAGIC
        @warn "Persisted model lacks valid signed header (legacy or corrupted); discarding for re-warmup" path=path
        return false
    end

    stored_mac = @view raw[(length(MODEL_MAGIC) + 1):header_len]
    payload = @view raw[(header_len + 1):end]
    expected_mac = SHA.hmac_sha256(key, payload)
    if !_const_time_eq(stored_mac, expected_mac)
        @warn "Persisted model HMAC-SHA256 verification failed (tampered or wrong key); refusing to deserialize" path=path
        return false
    end

    state = try
        deserialize(IOBuffer(payload))
    catch e
        @warn "Verified model schema incompatible with current version; discarding for re-warmup" path=path exception=e
        return false
    end

    lock(det.lock) do
        det.if_model = state.if_model
        det.sup_model = state.sup_model
        det.seq_model = hasproperty(state, :seq_model) ? state.seq_model : nothing
        det.alpha = state.alpha
        det.last_metrics = state.last_metrics
        det.anchor_set = hasproperty(state, :anchor_set) ? collect(FeatureVector, state.anchor_set) : FeatureVector[]
    end
    return true
end

end # module HybridEngine
