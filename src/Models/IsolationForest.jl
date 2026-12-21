module IsolationForest

using Random
using Statistics
using ..Types: FeatureVector, NUM_FEATURES, feature_names_for

export IsolationForestModel, fit_isolation_forest, anomaly_score, raw_anomaly_score, top_anomalous_features, scale_floors_for

const EULER_GAMMA = 0.5772156649015329

@inline function _c_factor(n::Int)::Float64
    n <= 1 && return 0.0
    n == 2 && return 1.0
    return 2.0 * (log(Float64(n - 1)) + EULER_GAMMA) - (2.0 * (n - 1) / n)
end

"""
Flat-array Isolation Tree for cache-friendly, zero-allocation inference.
"""
struct IsoTree
    feature::Vector{Int32}
    threshold::Vector{Float32}
    left::Vector{Int32}
    right::Vector{Int32}
    leaf_size::Vector{Int32}
end

struct IsolationForestModel
    service::Symbol
    trees::Vector{IsoTree}
    sample_size::Int
    c_norm::Float64
    q50::Float64
    q_hi::Float64
    feature_means::NTuple{NUM_FEATURES,Float32}
    feature_medians::NTuple{NUM_FEATURES,Float32}
    feature_stds::NTuple{NUM_FEATURES,Float32}
    feature_mins::NTuple{NUM_FEATURES,Float32}
    feature_maxs::NTuple{NUM_FEATURES,Float32}
end

const HTTP_SCALE_FLOORS = (
    2.0f0,   # 1: req_rate_10s
    1.0f0,   # 2: req_rate_60s
    1.5f0,   # 3: burst_ratio
    0.5f0,   # 4: ip_vs_global_rate_ratio
    0.25f0,  # 5: err_4xx_ratio
    0.20f0,  # 6: err_5xx_ratio
    0.30f0,  # 7: unique_path_ratio
    1.5f0,   # 8: path_entropy
    30.0f0,  # 9: avg_query_length
    0.35f0,  # 10: post_head_ratio
    0.30f0,  # 11: ua_diversity
    0.30f0,  # 12: empty_ua_ratio
    200.0f0, # 13: iat_mean_ms
    0.30f0,  # 14: iat_cv
    0.20f0,  # 15: slow_req_ratio
    2.0f0,   # 16: bytes_per_req_log
)

const SSH_SCALE_FLOORS = (
    0.30f0,  # 1: event_rate_short
    0.05f0,  # 2: event_rate_med (catches slow spraying)
    1.5f0,   # 3: burst_ratio
    0.5f0,   # 4: ip_vs_global_rate_ratio
    0.25f0,  # 5: auth_fail_ratio
    0.20f0,  # 6: invalid_user_ratio
    0.25f0,  # 7: unique_user_ratio
    0.80f0,  # 8: user_entropy
    0.25f0,  # 9: root_target_ratio
    0.25f0,  # 10: preauth_disconnect_ratio
    0.20f0,  # 11: max_tries_exceeded_ratio
    0.35f0,  # 12: zero_success_flag
    500.0f0, # 13: iat_mean_ms
    0.30f0,  # 14: iat_cv
    0.20f0,  # 15: banner_timeout_ratio
    1.5f0,   # 16: port_churn_log
)

const SMTP_SCALE_FLOORS = (
    0.30f0,  # 1: event_rate_short
    0.05f0,  # 2: event_rate_med
    1.5f0,   # 3: burst_ratio
    0.5f0,   # 4: ip_vs_global_rate_ratio
    0.25f0,  # 5: sasl_auth_fail_ratio
    0.25f0,  # 6: rcpt_reject_5xx_ratio
    0.25f0,  # 7: unique_account_ratio
    0.80f0,  # 8: account_entropy
    0.30f0,  # 9: tempfail_4xx_ratio
    0.25f0,  # 10: lost_conn_preauth_ratio
    0.20f0,  # 11: protocol_abuse_ratio
    0.35f0,  # 12: zero_success_flag
    500.0f0, # 13: iat_mean_ms
    0.30f0,  # 14: iat_cv
    0.20f0,  # 15: slow_timeout_ratio
    0.50f0,  # 16: multi_proto_flag
)

const FTP_SCALE_FLOORS = (
    0.30f0,  # 1: event_rate_short
    0.05f0,  # 2: event_rate_med
    1.5f0,   # 3: burst_ratio
    0.5f0,   # 4: ip_vs_global_rate_ratio
    0.25f0,  # 5: auth_fail_ratio
    0.20f0,  # 6: invalid_user_ratio
    0.25f0,  # 7: unique_user_ratio
    0.80f0,  # 8: user_entropy
    0.25f0,  # 9: priv_anon_target_ratio
    0.25f0,  # 10: preauth_disconnect_ratio
    0.20f0,  # 11: protocol_abuse_ratio
    0.35f0,  # 12: zero_success_flag
    500.0f0, # 13: iat_mean_ms
    0.30f0,  # 14: iat_cv
    0.20f0,  # 15: timeout_ratio
    1.5f0,   # 16: port_churn_log
)

const VPN_SCALE_FLOORS = (
    0.30f0,  # 1: event_rate_short
    0.05f0,  # 2: event_rate_med
    1.5f0,   # 3: burst_ratio
    0.5f0,   # 4: ip_vs_global_rate_ratio
    0.25f0,  # 5: handshake_fail_ratio
    0.25f0,  # 6: auth_fail_ratio
    0.25f0,  # 7: unique_peer_ratio
    0.80f0,  # 8: peer_entropy
    0.20f0,  # 9: tls_crypt_mac_fail_ratio
    0.25f0,  # 10: preauth_drop_ratio
    0.20f0,  # 11: proto_anomaly_ratio
    0.35f0,  # 12: zero_tunnel_flag
    500.0f0, # 13: iat_mean_ms
    0.30f0,  # 14: iat_cv
    0.20f0,  # 15: handshake_timeout_ratio
    1.5f0,   # 16: port_proto_churn_log
)

@inline function scale_floors_for(service::Symbol)::NTuple{NUM_FEATURES,Float32}
    service === :ssh && return SSH_SCALE_FLOORS
    service === :smtp && return SMTP_SCALE_FLOORS
    service === :ftp && return FTP_SCALE_FLOORS
    service === :vpn && return VPN_SCALE_FLOORS
    return HTTP_SCALE_FLOORS
end

@inline _scale_floors(service::Symbol) = scale_floors_for(service)

function _build_tree(
    X::Matrix{Float32},
    indices::Vector{Int},
    max_depth::Int,
    rng::AbstractRNG,
    allowed_features::Vector{Int},
)::IsoTree
    cap = max(2 * length(indices), 8)
    feat = Int32[]
    thresh = Float32[]
    left = Int32[]
    right = Int32[]
    lsize = Int32[]
    sizehint!(feat, cap)
    sizehint!(thresh, cap)
    sizehint!(left, cap)
    sizehint!(right, cap)
    sizehint!(lsize, cap)
    n_allowed = length(allowed_features)

    function build_node(idxs::Vector{Int}, depth::Int)::Int32
        node_id = Int32(length(feat) + 1)
        push!(feat, Int32(0))
        push!(thresh, 0.0f0)
        push!(left, Int32(0))
        push!(right, Int32(0))
        push!(lsize, Int32(length(idxs)))

        if depth >= max_depth || length(idxs) <= 1
            return node_id
        end

        chosen_f = 0
        min_v = 0.0f0
        max_v = 0.0f0
        for _ in 1:n_allowed
            f = allowed_features[rand(rng, 1:n_allowed)]
            mn = X[idxs[1], f]
            mx = mn
            @inbounds for k in 2:length(idxs)
                v = X[idxs[k], f]
                if v < mn
                    mn = v
                elseif v > mx
                    mx = v
                end
            end
            if mx > mn + 1.0f-7
                chosen_f = f
                min_v = mn
                max_v = mx
                break
            end
        end

        chosen_f == 0 && return node_id

        split_v = min_v + rand(rng, Float32) * (max_v - min_v)
        left_idxs = Int[]
        right_idxs = Int[]
        sizehint!(left_idxs, length(idxs) ÷ 2 + 1)
        sizehint!(right_idxs, length(idxs) ÷ 2 + 1)
        @inbounds for idx in idxs
            if X[idx, chosen_f] < split_v
                push!(left_idxs, idx)
            else
                push!(right_idxs, idx)
            end
        end

        if isempty(left_idxs) || isempty(right_idxs)
            return node_id
        end

        feat[node_id] = Int32(chosen_f)
        thresh[node_id] = split_v
        left[node_id] = build_node(left_idxs, depth + 1)
        right[node_id] = build_node(right_idxs, depth + 1)
        return node_id
    end

    build_node(indices, 0)
    return IsoTree(feat, thresh, left, right, lsize)
end

@inline function _path_length(tree::IsoTree, fv::FeatureVector)::Float64
    node = Int32(1)
    depth = 0
    @inbounds while tree.left[node] != 0
        f = tree.feature[node]
        if fv[f] < tree.threshold[node]
            node = tree.left[node]
        else
            node = tree.right[node]
        end
        depth += 1
    end
    @inbounds sz = Int(tree.leaf_size[node])
    return Float64(depth) + _c_factor(sz)
end

function raw_anomaly_score(model::IsolationForestModel, fv::FeatureVector)::Float64
    total_path = 0.0
    @inbounds for t in model.trees
        total_path += _path_length(t, fv)
    end
    avg_path = total_path / length(model.trees)
    return 2.0^(-avg_path / model.c_norm)
end

"""
Calibrated anomaly score in (0, 1) aligned with conservative ban thresholds (~0.90–0.92).
Combines Isolation Forest path-length score with protocol-aware directional out-of-envelope deviation.
"""
@inline function anomaly_score(model::IsolationForestModel, fv::FeatureVector)::Float32
    s_raw = raw_anomaly_score(model, fv)
    spread = max(model.q_hi - model.q50, 0.03)
    z = (s_raw - model.q_hi) / spread
    s_if = 1.0 / (1.0 + exp(-2.2 * (z + 0.6)))

    floors = _scale_floors(model.service)
    is_http = model.service === :http
    excess_sq = 0.0
    @inbounds for j in 1:NUM_FEATURES
        v = fv[j]
        mn = model.feature_mins[j]
        mx = model.feature_maxs[j]
        # Slots 1..12 and 15 are attack-increasing across HTTP, SSH, and SMTP
        if v > mx && j != 13 && j != 14 && j != 16
            scale = max(mx - mn, floors[j])
            d = (v - mx) / scale
            excess_sq += min(d * d, 25.0)
        elseif v < mn && (j == 14 || (is_http && j == 16))
            scale = max(mx - mn, floors[j])
            d = (mn - v) / scale
            excess_sq += min(d * d, 25.0)
        end
    end
    if excess_sq > 0.0
        eff_dev = sqrt(excess_sq / 4.0)
        s_env = 1.0 / (1.0 + exp(-2.5 * (eff_dev - 1.5)))
        return Float32(max(s_if, s_env))
    end
    return Float32(s_if)
end

function fit_isolation_forest(
    X::Matrix{Float32};
    service::Symbol=:http,
    n_trees::Int=128,
    sample_size::Int=256,
    contamination::Float32=0.01f0,
    subspace_k::Int=NUM_FEATURES,
    rng::AbstractRNG=Random.MersenneTwister(42),
)::IsolationForestModel
    n_rows, n_cols = size(X)
    n_cols == NUM_FEATURES || throw(ArgumentError("Expected $NUM_FEATURES columns, got $n_cols"))
    n_rows >= 8 || throw(ArgumentError("Need at least 8 samples to fit IsolationForest"))

    psi = min(sample_size, n_rows)
    max_depth = max(1, ceil(Int, log2(psi)))
    c_norm = max(_c_factor(psi), 1.0)
    k_sub = clamp(subspace_k, 1, NUM_FEATURES)
    all_feats = collect(1:NUM_FEATURES)

    trees = Vector{IsoTree}(undef, n_trees)
    all_idxs = collect(1:n_rows)
    for i in 1:n_trees
        sub = psi == n_rows ? copy(all_idxs) : randperm(rng, n_rows)[1:psi]
        feats = k_sub == NUM_FEATURES ? all_feats : randperm(rng, NUM_FEATURES)[1:k_sub]
        trees[i] = _build_tree(X, sub, max_depth, rng, feats)
    end

    means = ntuple(j -> Float32(mean(@view X[:, j])), NUM_FEATURES)
    medians = ntuple(j -> Float32(median(@view X[:, j])), NUM_FEATURES)
    stds = ntuple(j -> max(Float32(std(@view X[:, j])), 1.0f-3), NUM_FEATURES)
    # Robust quantile envelope: prevents a few injected outliers from stretching mins/maxs
    if n_rows >= 200
        mins = ntuple(j -> Float32(quantile(@view(X[:, j]), 0.005)), NUM_FEATURES)
        maxs = ntuple(j -> Float32(quantile(@view(X[:, j]), 0.995)), NUM_FEATURES)
    elseif n_rows >= 50
        mins = ntuple(j -> Float32(quantile(@view(X[:, j]), 0.01)), NUM_FEATURES)
        maxs = ntuple(j -> Float32(quantile(@view(X[:, j]), 0.99)), NUM_FEATURES)
    else
        mins = ntuple(j -> Float32(minimum(@view X[:, j])), NUM_FEATURES)
        maxs = ntuple(j -> Float32(maximum(@view X[:, j])), NUM_FEATURES)
    end

    tmp = IsolationForestModel(service, trees, psi, c_norm, 0.45, 0.60, means, medians, stds, mins, maxs)
    scores = Vector{Float64}(undef, n_rows)
    for i in 1:n_rows
        fv = ntuple(j -> X[i, j], NUM_FEATURES)
        scores[i] = raw_anomaly_score(tmp, fv)
    end
    q50 = quantile(scores, 0.50)
    q_hi = max(quantile(scores, clamp(1.0 - Float64(contamination), 0.80, 0.999)), q50 + 0.05)

    return IsolationForestModel(service, trees, psi, c_norm, q50, q_hi, means, medians, stds, mins, maxs)
end

function fit_isolation_forest(
    samples::AbstractVector{FeatureVector};
    kwargs...,
)::IsolationForestModel
    n = length(samples)
    X = Matrix{Float32}(undef, n, NUM_FEATURES)
    @inbounds for i in 1:n
        fv = samples[i]
        for j in 1:NUM_FEATURES
            X[i, j] = fv[j]
        end
    end
    return fit_isolation_forest(X; kwargs...)
end

"""
Return human-readable explanation of top `k` most deviating protocol-specific features.
"""
function top_anomalous_features(model::IsolationForestModel, fv::FeatureVector; k::Int=2)::String
    names = feature_names_for(model.service)
    best_z = Vector{Float32}(undef, NUM_FEATURES)
    @inbounds for j in 1:NUM_FEATURES
        # Ignore benign upper deviations on iat_mean_ms (13) and iat_cv (14) when picking attack reasons
        if (j == 13 || j == 14) && fv[j] >= model.feature_means[j]
            best_z[j] = 0.0f0
        else
            best_z[j] = abs(fv[j] - model.feature_means[j]) / model.feature_stds[j]
        end
    end
    perm = sortperm(best_z; rev=true)
    parts = String[]
    for idx in perm[1:min(k, NUM_FEATURES)]
        name = names[idx]
        val = round(fv[idx]; digits=2)
        push!(parts, "$(name)=$(val)")
    end
    return join(parts, ", ")
end

end # module IsolationForest
