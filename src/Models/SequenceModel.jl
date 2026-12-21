module SequenceModel

using LinearAlgebra
using Random
using ..Types: SEQ_DIM

export SequenceDetector, SequenceScratch,
       fit_sequence_model, predict_sequence_prob!, predict_sequence_prob,
       synthetic_attack_sequences, encode_seq_json, decode_seq_json

@inline _sigmoid(x::Float32)::Float32 = 1.0f0 / (1.0f0 + exp(-clamp(x, -30.0f0, 30.0f0)))

"""
Lightweight pure-Julia GRU or LSTM sequence classifier (`Float32`, stdlib `LinearAlgebra` only).
Operates on ordered event sequences of shape `(SEQ_DIM, T)` extracted from `CompactEvent` ring buffers.
"""
struct SequenceDetector
    arch::Symbol                 # :gru or :lstm
    input_dim::Int
    hidden_dim::Int
    max_seq_len::Int
    Wx::Matrix{Float32}          # (3H, D) for GRU; (4H, D) for LSTM
    Wh::Matrix{Float32}          # (3H, H) for GRU; (4H, H) for LSTM
    b::Vector{Float32}           # (3H,)   for GRU; (4H,)   for LSTM
    w_out::Vector{Float32}       # (2H,)   concatenation [h_last; h_max]
    b_out::Float32
    n_pos::Int
    n_neg::Int
end

"""
Preallocated per-pipeline scratch buffers for zero-allocation GRU/LSTM inference.
"""
mutable struct SequenceScratch
    hidden_dim::Int
    max_seq_len::Int
    seq_buf::Matrix{Float32}     # (SEQ_DIM, max_seq_len)
    gx::Vector{Float32}          # (4H,)
    gh::Vector{Float32}          # (4H,)
    h::Vector{Float32}           # (H,)
    h_prev::Vector{Float32}      # (H,)
    rh::Vector{Float32}          # (H,)
    c::Vector{Float32}           # (H,)
    h_max::Vector{Float32}       # (H,)
end

function SequenceScratch(hidden_dim::Int=16, max_seq_len::Int=24)
    H = max(hidden_dim, 4)
    T = max(max_seq_len, 4)
    return SequenceScratch(
        H,
        T,
        zeros(Float32, SEQ_DIM, T),
        zeros(Float32, 4 * H),
        zeros(Float32, 4 * H),
        zeros(Float32, H),
        zeros(Float32, H),
        zeros(Float32, H),
        zeros(Float32, H),
        zeros(Float32, H),
    )
end

function _ensure_scratch!(sc::SequenceScratch, H::Int, T::Int)
    if sc.hidden_dim < H
        sc.hidden_dim = H
        sc.gx = zeros(Float32, 4 * H)
        sc.gh = zeros(Float32, 4 * H)
        sc.h = zeros(Float32, H)
        sc.h_prev = zeros(Float32, H)
        sc.rh = zeros(Float32, H)
        sc.c = zeros(Float32, H)
        sc.h_max = zeros(Float32, H)
    end
    if sc.max_seq_len < T
        sc.max_seq_len = T
        sc.seq_buf = zeros(Float32, SEQ_DIM, T)
    end
    return sc
end

"""
Zero-allocation forward inference over `seq[:, 1:T]` using preallocated `SequenceScratch`.
Returns attack probability in `[0.0f0, 1.0f0]`.
"""
function predict_sequence_prob!(
    det::SequenceDetector,
    seq::AbstractMatrix{Float32},
    valid_len::Int,
    sc::SequenceScratch,
)::Float32
    T = min(valid_len, size(seq, 2), det.max_seq_len)
    T < 2 && return 0.0f0
    H = det.hidden_dim
    _ensure_scratch!(sc, H, T)

    h = sc.h
    h_prev = sc.h_prev
    rh = sc.rh
    c = sc.c
    h_max = sc.h_max
    gx = sc.gx
    gh = sc.gh
    Wx = det.Wx
    Wh = det.Wh
    b = det.b

    @inbounds for j in 1:H
        h[j] = 0.0f0
        h_prev[j] = 0.0f0
        c[j] = 0.0f0
        h_max[j] = -Inf32
    end

    if det.arch === :gru
        gx3 = view(gx, 1:(3 * H))
        gh2 = view(gh, 1:(2 * H))
        ghn = view(gh, (2 * H + 1):(3 * H))
        Wh_zr = view(Wh, 1:(2 * H), :)
        Wh_n = view(Wh, (2 * H + 1):(3 * H), :)

        @inbounds for t in 1:T
            x_t = view(seq, :, t)
            mul!(gx3, Wx, x_t)
            mul!(gh2, Wh_zr, h_prev)
            for j in 1:H
                r_j = _sigmoid(gx3[H + j] + gh2[H + j] + b[H + j])
                rh[j] = r_j * h_prev[j]
            end
            mul!(ghn, Wh_n, rh)
            for j in 1:H
                z_j = _sigmoid(gx3[j] + gh2[j] + b[j])
                n_j = tanh(gx3[2 * H + j] + ghn[j] + b[2 * H + j])
                hj = (1.0f0 - z_j) * n_j + z_j * h_prev[j]
                h[j] = hj
                h_prev[j] = hj
                hj > h_max[j] && (h_max[j] = hj)
            end
        end
    else
        # LSTM
        gx4 = view(gx, 1:(4 * H))
        gh4 = view(gh, 1:(4 * H))
        @inbounds for t in 1:T
            x_t = view(seq, :, t)
            mul!(gx4, Wx, x_t)
            mul!(gh4, Wh, h_prev)
            for j in 1:H
                i_j = _sigmoid(gx4[j] + gh4[j] + b[j])
                f_j = _sigmoid(gx4[H + j] + gh4[H + j] + b[H + j])
                g_j = tanh(gx4[2 * H + j] + gh4[2 * H + j] + b[2 * H + j])
                o_j = _sigmoid(gx4[3 * H + j] + gh4[3 * H + j] + b[3 * H + j])
                cj = f_j * c[j] + i_j * g_j
                hj = o_j * tanh(cj)
                c[j] = cj
                h[j] = hj
                h_prev[j] = hj
                hj > h_max[j] && (h_max[j] = hj)
            end
        end
    end

    logit = det.b_out
    w_out = det.w_out
    @inbounds for j in 1:H
        logit += w_out[j] * h[j] + w_out[H + j] * h_max[j]
    end
    return clamp(_sigmoid(logit), 0.0f0, 1.0f0)
end

function predict_sequence_prob(det::SequenceDetector, seq::AbstractMatrix{Float32})::Float32
    sc = SequenceScratch(det.hidden_dim, max(det.max_seq_len, size(seq, 2)))
    return predict_sequence_prob!(det, seq, size(seq, 2), sc)
end

# ---------------------------------------------------------------------------
# Analytical BPTT + AdamW Training (GRU & LSTM)
# ---------------------------------------------------------------------------

function _init_params(arch::Symbol, D::Int, H::Int, rng::AbstractRNG)
    n_gates = arch === :gru ? 3 : 4
    scale_x = Float32(sqrt(2.0 / (D + H)))
    scale_h = Float32(sqrt(1.0 / H))
    Wx = randn(rng, Float32, n_gates * H, D) .* scale_x
    Wh = randn(rng, Float32, n_gates * H, H) .* scale_h
    b = zeros(Float32, n_gates * H)
    if arch === :lstm
        # Forget gate bias = +1.0 improves gradient flow over longer sequences
        b[(H + 1):(2 * H)] .= 1.0f0
    end
    w_out = randn(rng, Float32, 2 * H) .* Float32(sqrt(1.0 / (2 * H)))
    b_out = 0.0f0
    return Wx, Wh, b, w_out, b_out
end

"""
Compute weighted binary cross-entropy loss and accumulate analytical BPTT gradients
for a single sequence `seq` (D x T) with label `y ∈ {0, 1}` and weight `w`.
"""
function _bptt_accumulate!(
    dWx::Matrix{Float32},
    dWh::Matrix{Float32},
    db::Vector{Float32},
    dw_out::Vector{Float32},
    db_out::Ref{Float32},
    arch::Symbol,
    Wx::Matrix{Float32},
    Wh::Matrix{Float32},
    b::Vector{Float32},
    w_out::Vector{Float32},
    b_out::Float32,
    seq::AbstractMatrix{Float32},
    y::Float32,
    w::Float32,
)::Float32
    D, T = size(seq)
    H = size(Wh, 2)
    T < 1 && return 0.0f0

    hs = zeros(Float32, H, T + 1) # column t+1 holds h_t; col 1 is h_0 = 0
    h_max = fill(-Inf32, H)
    h_argmax = ones(Int, H)

    if arch === :gru
        zs = Matrix{Float32}(undef, H, T)
        rs = Matrix{Float32}(undef, H, T)
        ns = Matrix{Float32}(undef, H, T)
        rhs = Matrix{Float32}(undef, H, T)
        Wh_zr = view(Wh, 1:(2 * H), :)
        Wh_n = view(Wh, (2 * H + 1):(3 * H), :)

        gx = Vector{Float32}(undef, 3 * H)
        gh2 = Vector{Float32}(undef, 2 * H)
        ghn = Vector{Float32}(undef, H)

        @inbounds for t in 1:T
            h_prev = view(hs, :, t)
            x_t = view(seq, :, t)
            mul!(gx, Wx, x_t)
            mul!(gh2, Wh_zr, h_prev)
            for j in 1:H
                r_j = _sigmoid(gx[H + j] + gh2[H + j] + b[H + j])
                rs[j, t] = r_j
                rhs[j, t] = r_j * h_prev[j]
            end
            mul!(ghn, Wh_n, view(rhs, :, t))
            for j in 1:H
                z_j = _sigmoid(gx[j] + gh2[j] + b[j])
                n_j = tanh(gx[2 * H + j] + ghn[j] + b[2 * H + j])
                hj = (1.0f0 - z_j) * n_j + z_j * h_prev[j]
                zs[j, t] = z_j
                ns[j, t] = n_j
                hs[j, t + 1] = hj
                if hj > h_max[j]
                    h_max[j] = hj
                    h_argmax[j] = t
                end
            end
        end

        logit = b_out
        @inbounds for j in 1:H
            logit += w_out[j] * hs[j, T + 1] + w_out[H + j] * h_max[j]
        end
        p = _sigmoid(logit)
        eps = 1.0f-6
        loss = -w * (y * log(max(p, eps)) + (1.0f0 - y) * log(max(1.0f0 - p, eps)))

        dlogit = w * (p - y)
        db_out[] += dlogit
        dh_next = zeros(Float32, H)
        @inbounds for j in 1:H
            dw_out[j] += dlogit * hs[j, T + 1]
            dw_out[H + j] += dlogit * h_max[j]
            dh_next[j] = dlogit * w_out[j]
        end

        dh_pool = zeros(Float32, H, T)
        @inbounds for j in 1:H
            dh_pool[j, h_argmax[j]] += dlogit * w_out[H + j]
        end

        da = Vector{Float32}(undef, 3 * H)
        drh = Vector{Float32}(undef, H)
        @inbounds for t in T:-1:1
            h_prev = view(hs, :, t)
            for j in 1:H
                dh = dh_next[j] + dh_pool[j, t]
                z_j = zs[j, t]
                n_j = ns[j, t]
                da_z = dh * (h_prev[j] - n_j) * z_j * (1.0f0 - z_j)
                da_n = dh * (1.0f0 - z_j) * (1.0f0 - n_j * n_j)
                da[j] = da_z
                da[2 * H + j] = da_n
                dh_next[j] = dh * z_j
            end
            # Gradient through Wh_n * (r ⊙ h_prev)
            mul!(drh, transpose(Wh_n), view(da, (2 * H + 1):(3 * H)))
            for j in 1:H
                r_j = rs[j, t]
                da[H + j] = drh[j] * h_prev[j] * r_j * (1.0f0 - r_j)
                dh_next[j] += drh[j] * r_j
            end
            # Gradient through Wh_zr * h_prev
            da_zr = view(da, 1:(2 * H))
            mul!(dh_next, transpose(Wh_zr), da_zr, 1.0f0, 1.0f0)

            # Parameter gradients
            x_t = view(seq, :, t)
            for k in 1:(3 * H)
                dak = da[k]
                db[k] += dak
                for d in 1:D
                    dWx[k, d] += dak * x_t[d]
                end
            end
            for k in 1:(2 * H)
                dak = da[k]
                for j in 1:H
                    dWh[k, j] += dak * h_prev[j]
                end
            end
            for k in 1:H
                dak = da[2 * H + k]
                for j in 1:H
                    dWh[2 * H + k, j] += dak * rhs[j, t]
                end
            end
        end
        return loss
    else
        # LSTM
        cs = zeros(Float32, H, T + 1)
        is_g = Matrix{Float32}(undef, H, T)
        fs_g = Matrix{Float32}(undef, H, T)
        gs_g = Matrix{Float32}(undef, H, T)
        os_g = Matrix{Float32}(undef, H, T)
        tanh_c = Matrix{Float32}(undef, H, T)

        gx = Vector{Float32}(undef, 4 * H)
        gh = Vector{Float32}(undef, 4 * H)

        @inbounds for t in 1:T
            h_prev = view(hs, :, t)
            x_t = view(seq, :, t)
            mul!(gx, Wx, x_t)
            mul!(gh, Wh, h_prev)
            for j in 1:H
                i_j = _sigmoid(gx[j] + gh[j] + b[j])
                f_j = _sigmoid(gx[H + j] + gh[H + j] + b[H + j])
                g_j = tanh(gx[2 * H + j] + gh[2 * H + j] + b[2 * H + j])
                o_j = _sigmoid(gx[3 * H + j] + gh[3 * H + j] + b[3 * H + j])
                cj = f_j * cs[j, t] + i_j * g_j
                tc = tanh(cj)
                hj = o_j * tc
                is_g[j, t] = i_j
                fs_g[j, t] = f_j
                gs_g[j, t] = g_j
                os_g[j, t] = o_j
                tanh_c[j, t] = tc
                cs[j, t + 1] = cj
                hs[j, t + 1] = hj
                if hj > h_max[j]
                    h_max[j] = hj
                    h_argmax[j] = t
                end
            end
        end

        logit = b_out
        @inbounds for j in 1:H
            logit += w_out[j] * hs[j, T + 1] + w_out[H + j] * h_max[j]
        end
        p = _sigmoid(logit)
        eps = 1.0f-6
        loss = -w * (y * log(max(p, eps)) + (1.0f0 - y) * log(max(1.0f0 - p, eps)))

        dlogit = w * (p - y)
        db_out[] += dlogit
        dh_next = zeros(Float32, H)
        dc_next = zeros(Float32, H)
        @inbounds for j in 1:H
            dw_out[j] += dlogit * hs[j, T + 1]
            dw_out[H + j] += dlogit * h_max[j]
            dh_next[j] = dlogit * w_out[j]
        end

        dh_pool = zeros(Float32, H, T)
        @inbounds for j in 1:H
            dh_pool[j, h_argmax[j]] += dlogit * w_out[H + j]
        end

        da = Vector{Float32}(undef, 4 * H)
        @inbounds for t in T:-1:1
            h_prev = view(hs, :, t)
            c_prev = view(cs, :, t)
            for j in 1:H
                dh = dh_next[j] + dh_pool[j, t]
                i_j = is_g[j, t]
                f_j = fs_g[j, t]
                g_j = gs_g[j, t]
                o_j = os_g[j, t]
                tc = tanh_c[j, t]

                do_j = dh * tc * o_j * (1.0f0 - o_j)
                dc = dc_next[j] + dh * o_j * (1.0f0 - tc * tc)
                di_j = dc * g_j * i_j * (1.0f0 - i_j)
                df_j = dc * c_prev[j] * f_j * (1.0f0 - f_j)
                dg_j = dc * i_j * (1.0f0 - g_j * g_j)

                da[j] = di_j
                da[H + j] = df_j
                da[2 * H + j] = dg_j
                da[3 * H + j] = do_j
                dc_next[j] = dc * f_j
            end

            mul!(dh_next, transpose(Wh), da)

            x_t = view(seq, :, t)
            for k in 1:(4 * H)
                dak = da[k]
                db[k] += dak
                for d in 1:D
                    dWx[k, d] += dak * x_t[d]
                end
                for j in 1:H
                    dWh[k, j] += dak * h_prev[j]
                end
            end
        end
        return loss
    end
end

function _adamw_step!(
    param::AbstractArray{Float32},
    grad::AbstractArray{Float32},
    m::AbstractArray{Float32},
    v::AbstractArray{Float32},
    lr::Float32,
    wd::Float32,
    beta1::Float32,
    beta2::Float32,
    bc1::Float32,
    bc2::Float32,
    decay::Bool,
)
    eps = 1.0f-8
    @inbounds for i in eachindex(param, grad, m, v)
        g = grad[i]
        mi = beta1 * m[i] + (1.0f0 - beta1) * g
        vi = beta2 * v[i] + (1.0f0 - beta2) * (g * g)
        m[i] = mi
        v[i] = vi
        mhat = mi / bc1
        vhat = vi / bc2
        p = param[i]
        if decay
            p -= lr * wd * p
        end
        param[i] = p - lr * mhat / (sqrt(vhat) + eps)
    end
end

"""
Train a pure-Julia GRU or LSTM `SequenceDetector` on labeled event sequences.
Each element of `seqs` is a `Matrix{Float32}` of shape `(SEQ_DIM, T)` (`T >= 2`).
"""
function fit_sequence_model(
    seqs::AbstractVector{Matrix{Float32}},
    labels::AbstractVector{Float32},
    weights::AbstractVector{Float32};
    arch::Symbol=:gru,
    hidden_dim::Int=16,
    max_seq_len::Int=24,
    epochs::Int=28,
    batch_size::Int=32,
    lr::Float32=0.01f0,
    weight_decay::Float32=1.0f-4,
    rng::AbstractRNG=Random.MersenneTwister(42),
)::SequenceDetector
    (arch === :gru || arch === :lstm) || throw(ArgumentError("Unsupported sequence arch: $arch (expected :gru or :lstm)"))
    n = length(seqs)
    n == length(labels) == length(weights) || throw(ArgumentError("Mismatched seqs/labels/weights lengths"))
    n_pos = count(v -> v >= 0.5f0, labels)
    n_neg = n - n_pos
    (n_pos >= 2 && n_neg >= 2) || throw(ArgumentError("Need at least 2 positive and 2 negative sequences"))

    D = SEQ_DIM
    H = max(hidden_dim, 4)
    Wx, Wh, b, w_out, b_out = _init_params(arch, D, H, rng)

    dWx = zero(Wx); dWh = zero(Wh); db = zero(b); dw_out = zero(w_out)
    mWx = zero(Wx); vWx = zero(Wx)
    mWh = zero(Wh); vWh = zero(Wh)
    mb = zero(b); vb = zero(b)
    mw = zero(w_out); vw = zero(w_out)
    mb_out = 0.0f0; vb_out = 0.0f0

    beta1 = 0.9f0
    beta2 = 0.999f0
    step = 0
    idxs = collect(1:n)
    bs = clamp(batch_size, 4, n)

    for _ in 1:epochs
        shuffle!(rng, idxs)
        pos = 1
        while pos <= n
            stop = min(pos + bs - 1, n)
            fill!(dWx, 0.0f0)
            fill!(dWh, 0.0f0)
            fill!(db, 0.0f0)
            fill!(dw_out, 0.0f0)
            db_out_ref = Ref(0.0f0)

            w_sum = 0.0f0
            for k in pos:stop
                idx = idxs[k]
                seq = seqs[idx]
                size(seq, 1) == D || continue
                size(seq, 2) >= 2 || continue
                T_use = min(size(seq, 2), max_seq_len)
                sub_seq = T_use == size(seq, 2) ? seq : view(seq, :, (size(seq, 2) - T_use + 1):size(seq, 2))
                wk = max(weights[idx], 0.05f0)
                w_sum += wk
                _bptt_accumulate!(dWx, dWh, db, dw_out, db_out_ref, arch, Wx, Wh, b, w_out, b_out, sub_seq, labels[idx], wk)
            end

            if w_sum > 0.0f0
                inv_w = 1.0f0 / w_sum
                dWx .*= inv_w
                dWh .*= inv_w
                db .*= inv_w
                dw_out .*= inv_w
                db_out_val = db_out_ref[] * inv_w

                # Global L2 gradient clipping
                gnorm = sqrt(sum(abs2, dWx) + sum(abs2, dWh) + sum(abs2, db) + sum(abs2, dw_out) + db_out_val * db_out_val)
                if gnorm > 5.0f0
                    sc_g = 5.0f0 / gnorm
                    dWx .*= sc_g
                    dWh .*= sc_g
                    db .*= sc_g
                    dw_out .*= sc_g
                    db_out_val *= sc_g
                end

                step += 1
                bc1 = 1.0f0 - beta1^step
                bc2 = 1.0f0 - beta2^step
                _adamw_step!(Wx, dWx, mWx, vWx, lr, weight_decay, beta1, beta2, bc1, bc2, true)
                _adamw_step!(Wh, dWh, mWh, vWh, lr, weight_decay, beta1, beta2, bc1, bc2, true)
                _adamw_step!(b, db, mb, vb, lr, weight_decay, beta1, beta2, bc1, bc2, false)
                _adamw_step!(w_out, dw_out, mw, vw, lr, weight_decay, beta1, beta2, bc1, bc2, true)

                mb_out = beta1 * mb_out + (1.0f0 - beta1) * db_out_val
                vb_out = beta2 * vb_out + (1.0f0 - beta2) * (db_out_val * db_out_val)
                b_out -= lr * (mb_out / bc1) / (sqrt(vb_out / bc2) + 1.0f-8)
            end
            pos = stop + 1
        end
    end

    return SequenceDetector(arch, D, H, max_seq_len, Wx, Wh, b, w_out, b_out, n_pos, n_neg)
end

"""
Generate protocol-aware synthetic attack sequences (alternating dilution probes,
bimodal-IAT bots, and multi-stage recon-to-spray patterns) for cold-start / canary
training of `SequenceDetector`.
"""
function synthetic_attack_sequences(service::Symbol, seq_len::Int=24; n_per_pattern::Int=6, rng::AbstractRNG=Random.MersenneTwister(1337))::Vector{Matrix{Float32}}
    T = clamp(seq_len, 8, 64)
    out = Matrix{Float32}[]

    for _ in 1:n_per_pattern
        # Pattern 1: Alternating benign/probe dilution (`ok -> fail -> ok -> fail`)
        m1 = zeros(Float32, SEQ_DIM, T)
        for t in 1:T
            dt = Float32(log1p(250.0 + rand(rng) * 80.0) / 10.0)
            m1[1, t] = t == 1 ? 0.0f0 : dt
            if iseven(t)
                m1[2, t] = 1.0f0
                m1[3, t] = 1.0f0
                m1[7, t] = 1.0f0
                m1[8, t] = service === :http ? 0.65f0 : 1.0f0
            end
        end
        push!(out, m1)

        # Pattern 2: Bimodal-IAT robotic spray (evades simple IAT CV with alternating fast/slow intervals)
        m2 = zeros(Float32, SEQ_DIM, T)
        for t in 1:T
            dt_ms = isodd(t) ? (80.0 + rand(rng) * 15.0) : (2400.0 + rand(rng) * 120.0)
            m2[1, t] = t == 1 ? 0.0f0 : Float32(log1p(dt_ms) / 10.0)
            m2[2, t] = 1.0f0
            m2[3, t] = 1.0f0
            m2[4, t] = (t % 3 == 0) ? 1.0f0 : 0.0f0
            m2[7, t] = 1.0f0
            m2[8, t] = 1.0f0
        end
        push!(out, m2)

        # Pattern 3: Multi-stage escalation (preauth/timeout recon followed by auth/proto burst)
        m3 = zeros(Float32, SEQ_DIM, T)
        half = T ÷ 2
        for t in 1:T
            dt_ms = t <= half ? (1200.0 + rand(rng) * 200.0) : (40.0 + rand(rng) * 25.0)
            m3[1, t] = t == 1 ? 0.0f0 : Float32(log1p(dt_ms) / 10.0)
            m3[2, t] = 1.0f0
            if t <= half
                m3[5, t] = 1.0f0
                m3[6, t] = iseven(t) ? 1.0f0 : 0.0f0
            else
                m3[3, t] = 1.0f0
                m3[4, t] = 1.0f0
                m3[7, t] = 1.0f0
                m3[8, t] = 1.0f0
            end
        end
        push!(out, m3)
    end
    return out
end

function encode_seq_json(seq::AbstractMatrix{Float32}, valid_len::Int=size(seq, 2))::String
    T = min(valid_len, size(seq, 2))
    T < 2 && return ""
    io = IOBuffer()
    write(io, '[')
    @inbounds for t in 1:T
        t > 1 && write(io, ',')
        write(io, '[')
        for d in 1:SEQ_DIM
            d > 1 && write(io, ',')
            print(io, round(seq[d, t]; digits=4))
        end
        write(io, ']')
    end
    write(io, ']')
    return String(take!(io))
end

function decode_seq_json(raw::AbstractString, parsed_rows::Any)::Union{Matrix{Float32},Nothing}
    (isempty(raw) || parsed_rows === nothing) && return nothing
    T = length(parsed_rows)
    T < 2 && return nothing
    mat = Matrix{Float32}(undef, SEQ_DIM, T)
    @inbounds for t in 1:T
        row = parsed_rows[t]
        length(row) == SEQ_DIM || return nothing
        for d in 1:SEQ_DIM
            mat[d, t] = Float32(row[d])
        end
    end
    return mat
end

end # module SequenceModel
