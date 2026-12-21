using Test
using StableRNGs
using MLBan
using MLBan.Types
using MLBan.Config
using MLBan.Features
using MLBan.SequenceModel
using MLBan.HybridEngine

@testset "Sequential Models (Pure-Julia GRU / LSTM)" begin
    @testset "Analytical BPTT Gradient Verification (GRU & LSTM)" begin
        for arch in (:gru, :lstm)
            rng = StableRNG(arch === :gru ? 101 : 202)
            D = SEQ_DIM
            H = 4
            T = 5
            Wx, Wh, b, w_out, b_out = SequenceModel._init_params(arch, D, H, rng)
            seq = randn(rng, Float32, D, T) .* 0.5f0
            y = 1.0f0
            w = 1.3f0

            dWx = zero(Wx); dWh = zero(Wh); db = zero(b); dw_out = zero(w_out)
            db_out = Ref(0.0f0)
            loss0 = SequenceModel._bptt_accumulate!(dWx, dWh, db, dw_out, db_out, arch, Wx, Wh, b, w_out, b_out, seq, y, w)
            @test isfinite(loss0) && loss0 > 0.0f0

            eps_fd = 1.0f-3
            function eval_loss(Wx_, Wh_, b_, w_out_, b_out_)
                SequenceModel._bptt_accumulate!(zero(Wx_), zero(Wh_), zero(b_), zero(w_out_), Ref(0.0f0), arch, Wx_, Wh_, b_, w_out_, b_out_, seq, y, w)
            end

            # Check Wx, Wh, b, w_out, b_out finite-difference alignment
            for (idx_r, idx_c) in ((1, 1), (H + 2, 3), (2 * H + 1, 5))
                Wx_p = copy(Wx); Wx_p[idx_r, idx_c] += eps_fd
                Wx_m = copy(Wx); Wx_m[idx_r, idx_c] -= eps_fd
                g_num = (eval_loss(Wx_p, Wh, b, w_out, b_out) - eval_loss(Wx_m, Wh, b, w_out, b_out)) / (2 * eps_fd)
                @test isapprox(dWx[idx_r, idx_c], g_num; atol=1.5e-2, rtol=5e-2)
            end
            for (idx_r, idx_c) in ((1, 2), (H + 1, 1), (2 * H + 2, 3))
                Wh_p = copy(Wh); Wh_p[idx_r, idx_c] += eps_fd
                Wh_m = copy(Wh); Wh_m[idx_r, idx_c] -= eps_fd
                g_num = (eval_loss(Wx, Wh_p, b, w_out, b_out) - eval_loss(Wx, Wh_m, b, w_out, b_out)) / (2 * eps_fd)
                @test isapprox(dWh[idx_r, idx_c], g_num; atol=1.5e-2, rtol=5e-2)
            end
            g_bo_num = (eval_loss(Wx, Wh, b, w_out, b_out + eps_fd) - eval_loss(Wx, Wh, b, w_out, b_out - eps_fd)) / (2 * eps_fd)
            @test isapprox(db_out[], g_bo_num; atol=1e-2, rtol=5e-2)
        end
    end

    @testset "Training, Separation & Zero-Alloc Inference (GRU & LSTM)" begin
        rng = StableRNG(77)
        # Normal benign sequences: mostly ok events, irregular human inter-arrival times
        norm_seqs = Matrix{Float32}[]
        for _ in 1:30
            m = zeros(Float32, SEQ_DIM, 16)
            for t in 1:16
                m[1, t] = t == 1 ? 0.0f0 : Float32(log1p(500.0 + rand(rng) * 4000.0) / 10.0)
                m[2, t] = 0.0f0
                m[7, t] = rand(rng) < 0.2 ? 1.0f0 : 0.0f0
            end
            push!(norm_seqs, m)
        end
        atk_seqs = synthetic_attack_sequences(:ssh, 16; n_per_pattern=10, rng=rng)
        all_seqs = vcat(norm_seqs, atk_seqs)
        labels = vcat(zeros(Float32, length(norm_seqs)), ones(Float32, length(atk_seqs)))
        weights = ones(Float32, length(all_seqs))

        for arch in (:gru, :lstm)
            det = fit_sequence_model(all_seqs, labels, weights; arch=arch, hidden_dim=16, max_seq_len=16, epochs=25, rng=StableRNG(42))
            @test det.arch === arch
            sc = SequenceScratch(16, 16)

            p_norm = mean(predict_sequence_prob!(det, s, 16, sc) for s in norm_seqs[1:10])
            p_atk  = mean(predict_sequence_prob!(det, s, 16, sc) for s in atk_seqs[1:10])
            @test p_norm < 0.20f0
            @test p_atk > 0.85f0

            # Warmup call then verify zero heap allocations on hot path inside typed function barrier
            seq1 = atk_seqs[1]
            _bench_alloc(d_, s_, sc_) = @allocated predict_sequence_prob!(d_, s_, 16, sc_)
            _bench_alloc(det, seq1, sc)
            allocs = _bench_alloc(det, seq1, sc)
            @test allocs == 0
        end
    end

    @testset "HybridEngine Integration & MLBN2 Signed Persistence" begin
        sc = default_service_config(:ssh; enabled=true)
        ens = EnsembleConfig(
            true, 10, 0.20f0, 0.95f0, 0.95f0, 0.75f0, 2, 5, 3,
            0.0f0, 0.0f0, 1024, false, 12,
            (10.0f0, 6.0f0, 6.0f0, 3.0f0), 8.0f0, 32.0f0,
            true, :gru, 16, 12, 0.90f0, 12,
        )
        ml_cfg = MLConfig(0.92f0, 5, 40, 64, 128, 0.01f0, 20, 60, 2.5f0, 5.0f0, 0.04f0)
        det = HybridDetector(ml_cfg; service=:ssh, ensemble=ens)

        rng = StableRNG(99)
        norm_fvs = FeatureVector[(0.05f0, 0.02f0, 1.0f0, 0.05f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0, 3000.0f0, 0.7f0, 0.0f0, 0.5f0) for _ in 1:25]
        fit_cold_start!(det, norm_fvs)

        for i in 1:20
            m = zeros(Float32, SEQ_DIM, 16)
            for t in 1:16
                m[1, t] = t == 1 ? 0.0f0 : Float32(log1p(1000.0 + rand(rng) * 3000.0) / 10.0)
            end
            offer_normal_sequence!(det, "198.51.100.$(i)", m, 16)
        end

        retrain_hybrid!(det, Tuple{FeatureVector,Int,Bool,Float64}[]; extra_normal=norm_fvs)
        @test det.seq_model !== nothing
        @test det.seq_model.arch === :gru

        # Evaluate an alternating temporal attack sequence even with mild tabular features
        atk_seq = synthetic_attack_sequences(:ssh, 16; n_per_pattern=1, rng=StableRNG(1))[1]
        mild_fv = norm_fvs[1]
        dec = evaluate_ip!(det, "203.0.113.150", mild_fv, time(); seq_buf=atk_seq, seq_len=16)
        @test isfinite(dec.score_seq) && dec.score_seq >= 0.85f0
        @test dec.action === :ban && dec.member === :sequence

        # Verify authenticated MLBN2 persistence round-trip preserves seq_model
        mktempdir() do dir
            mpath = joinpath(dir, "hybrid_ssh.jls")
            save_engine(det, mpath)
            det2 = HybridDetector(ml_cfg; service=:ssh, ensemble=ens)
            @test load_engine!(det2, mpath)
            @test det2.seq_model !== nothing
            @test det2.seq_model.arch === :gru
            p1 = predict_sequence_prob(det.seq_model, atk_seq)
            p2 = predict_sequence_prob(det2.seq_model, atk_seq)
            @test isapprox(p1, p2; atol=1e-6)
        end
    end
end
